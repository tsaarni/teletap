package fault

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"teletap/internal/netns"
	"teletap/internal/pods"
)

// Reject faults are nftables rules in table "inet teletap" inside the pod netns,
// in chains "egress" (output hook) and "ingress" (input hook). TCP is rejected
// with a reset, everything else with ICMP port unreachable. Only traffic on
// eth0 is affected. Each rule carries its fault name as user data.
const nftTable = "teletap"

// nftEntry is one reject fault on one side of a pod.
type nftEntry struct {
	Fault  string
	Egress bool
	Match  pods.Match
}

// nftNS is the nftables table teletap manages in one pod netns.
type nftNS struct {
	pid       int
	pod       string
	installed []nftEntry
}

func nftConn(pid int) (*nftables.Conn, func(), error) {
	ns, err := netns.Open(pid)
	if err != nil {
		return nil, nil, err
	}
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	if err != nil {
		ns.Close()
		return nil, nil, err
	}
	return c, func() { ns.Close() }, nil
}

func nftSignature(es []nftEntry) string {
	var b strings.Builder
	for _, e := range es {
		fmt.Fprintf(&b, "%s %v %s\n", e.Fault, e.Egress, e.Match)
	}
	return b.String()
}

// apply replaces the table with the given entries in one atomic transaction.
func (n *nftNS) apply(want []nftEntry) error {
	if nftSignature(want) == nftSignature(n.installed) && (len(want) > 0) == (n.installed != nil) {
		return nil
	}
	c, done, err := nftConn(n.pid)
	if err != nil {
		return err
	}
	defer done()
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable}
	c.AddTable(t) // add+delete: start from an empty table whether or not it exists
	c.DelTable(t)
	if len(want) > 0 {
		c.AddTable(t)
		egress := c.AddChain(&nftables.Chain{Name: Egress, Table: t, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter})
		ingress := c.AddChain(&nftables.Chain{Name: Ingress, Table: t, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter})
		for _, e := range want {
			ch := ingress
			if e.Egress {
				ch = egress
			}
			for _, exprs := range rejectRules(e.Match, e.Egress) {
				c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: exprs, UserData: []byte(e.Fault)})
			}
		}
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	n.installed = want
	if len(want) == 0 {
		n.installed = nil
	}
	return nil
}

// stats returns the installs per fault, with the number of rejected packets.
func (n *nftNS) stats() map[string][]Install {
	out := map[string][]Install{}
	if len(n.installed) == 0 {
		return out
	}
	c, done, err := nftConn(n.pid)
	if err != nil {
		return out
	}
	defer done()
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable}
	for _, chain := range []string{Egress, Ingress} {
		rules, _ := c.GetRules(t, &nftables.Chain{Name: chain, Table: t})
		per := map[string]*Install{}
		var order []string
		for _, r := range rules {
			fault := string(r.UserData)
			st := per[fault]
			if st == nil {
				st = &Install{Pod: n.pod, Interface: "eth0", Direction: chain}
				per[fault] = st
				order = append(order, fault)
			}
			for _, e := range r.Exprs {
				if cnt, ok := e.(*expr.Counter); ok {
					st.Packets += cnt.Packets
					st.Bytes += cnt.Bytes
				}
			}
		}
		for _, f := range order {
			out[f] = append(out[f], *per[f])
		}
	}
	return out
}

func cleanupNft(pid int) {
	c, done, err := nftConn(pid)
	if err != nil {
		return
	}
	defer done()
	tables, _ := c.ListTablesOfFamily(nftables.TableFamilyINet)
	for _, t := range tables {
		if t.Name == nftTable {
			slog.Info("removing stale nftables table", "pid", pid)
			c.DelTable(t)
			c.Flush()
		}
	}
}

// rejectRules builds the rules of one chain. On egress the peer is the
// destination, on ingress the source.
func rejectRules(mt pods.Match, egress bool) [][]expr.Any {
	ifKey, peerOff4, peerOff6 := expr.MetaKeyIIFNAME, uint32(12), uint32(8)
	if egress {
		ifKey, peerOff4, peerOff6 = expr.MetaKeyOIFNAME, 16, 24
	}
	base := []expr.Any{
		&expr.Meta{Key: ifKey, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname("eth0")},
	}
	var addrMatches [][]expr.Any
	if len(mt.Nets) == 0 {
		addrMatches = append(addrMatches, nil)
	}
	for _, n := range mt.Nets {
		proto, off := byte(unix.NFPROTO_IPV4), peerOff4
		if len(n.IP) == 16 {
			proto, off = unix.NFPROTO_IPV6, peerOff6
		}
		size := uint32(len(n.IP))
		addrMatches = append(addrMatches, []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: size},
			&expr.Bitwise{
				SourceRegister: 1, DestRegister: 1, Len: size,
				Mask: n.Mask, Xor: make([]byte, size),
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: n.IP.Mask(n.Mask)},
		})
	}
	l4 := func(p byte) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{p}},
		}
	}
	portMatches := [][]expr.Any{nil}
	if len(mt.Ports) > 0 {
		portMatches = nil
		for _, p := range mt.Ports {
			for _, off := range []uint32{0, 2} { // source, destination port
				portMatches = append(portMatches, []expr.Any{
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: off, Len: 2},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, p)},
				})
			}
		}
	}
	rejectTCP := []expr.Any{&expr.Counter{}, &expr.Reject{Type: unix.NFT_REJECT_TCP_RST}}
	unreachable := &expr.Reject{
		Type: unix.NFT_REJECT_ICMPX_UNREACH,
		Code: unix.NFT_REJECT_ICMPX_PORT_UNREACH,
	}
	rejectOther := []expr.Any{&expr.Counter{}, unreachable}

	var rules [][]expr.Any
	for _, am := range addrMatches {
		for _, pm := range portMatches {
			// TCP first, then everything left (UDP only, when ports are given).
			rules = append(rules, concat(base, am, l4(unix.IPPROTO_TCP), pm, rejectTCP))
			if pm != nil {
				rules = append(rules, concat(base, am, l4(unix.IPPROTO_UDP), pm, rejectOther))
			} else {
				rules = append(rules, concat(base, am, rejectOther))
			}
		}
	}
	return rules
}

func concat(parts ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func ifname(s string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, s)
	return b
}
