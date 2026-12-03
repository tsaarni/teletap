package inspect

import (
	"net"
	"net/netip"
	"slices"

	"github.com/ti-mo/conntrack"

	"teletap/internal/netinfo"
	"teletap/internal/pods"
)

// ConntrackRow is one connection tracking entry of the node, where kube-proxy
// translates Service addresses.
type ConntrackRow struct {
	Pods     []string      `json:"pods"` // local pods taking part
	Proto    string        `json:"proto"`
	State    string        `json:"state,omitempty"`
	Original netinfo.Flow  `json:"original"`       // as sent by the initiator
	Reply    netinfo.Flow  `json:"reply"`          // as the answers are sent
	DNAT     *netinfo.Addr `json:"dnat,omitempty"` // the destination was translated to this
	SNAT     *netinfo.Addr `json:"snat,omitempty"` // the source was translated to this
	TimeoutS uint32        `json:"timeout_s"`
	Packets  Directions    `json:"packets"` // needs nf_conntrack_acct
	Bytes    Directions    `json:"bytes"`
}

// Directions are counters of both directions of a connection.
type Directions struct {
	Original uint64 `json:"original"`
	Reply    uint64 `json:"reply"`
}

// Conntrack TCP states as in include/uapi/linux/netfilter/nf_conntrack_tcp.h.
var conntrackTCPStates = []string{"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT",
	"CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"}

// Conntrack lists the node's conntrack entries, or deletes them if del is
// set. Deleting makes the next packets of a connection go through load
// balancing again, or fail if the connection was established through a NAT
// that no longer exists.
//
// Entries are labelled with the pods among ps taking part. If onlyPods, other
// entries are skipped. mt filters by address (any of the four) and port.
func Conntrack(ps []*pods.Pod, onlyPods bool, mt pods.Match, del bool) ([]ConntrackRow, error) {
	podByIP := map[netip.Addr]string{}
	for _, p := range ps {
		for _, ip := range p.IPs {
			if a, err := netip.ParseAddr(ip); err == nil {
				podByIP[a] = p.Ref()
			}
		}
	}
	c, err := conntrack.Dial(nil) // node netns: we run with hostNetwork
	if err != nil {
		return nil, err
	}
	defer c.Close()
	flows, err := c.Dump(nil)
	if err != nil {
		return nil, err
	}
	rows := []ConntrackRow{}
	for _, f := range flows {
		o, rp := f.TupleOrig, f.TupleReply
		addrs := []netip.Addr{
			o.IP.SourceAddress, o.IP.DestinationAddress,
			rp.IP.SourceAddress, rp.IP.DestinationAddress,
		}
		var involved []string
		for _, a := range addrs {
			if p, ok := podByIP[a.Unmap()]; ok && !slices.Contains(involved, p) {
				involved = append(involved, p)
			}
		}
		if onlyPods && len(involved) == 0 {
			continue
		}
		peer := func(a netip.Addr) bool { return mt.MatchesAddr(net.IP(a.Unmap().AsSlice())) }
		if !slices.ContainsFunc(addrs, peer) {
			continue
		}
		ports := []uint16{
			o.Proto.SourcePort, o.Proto.DestinationPort,
			rp.Proto.SourcePort, rp.Proto.DestinationPort,
		}
		if !mt.MatchesPorts(ports...) {
			continue
		}
		if del {
			if err := c.Delete(f); err != nil {
				continue // already gone
			}
		}
		rows = append(rows, conntrackRow(f, involved))
	}
	return rows, nil
}

func conntrackRow(f conntrack.Flow, pods []string) ConntrackRow {
	o, rp := f.TupleOrig, f.TupleReply
	row := ConntrackRow{
		Pods:  pods,
		Proto: netinfo.ProtoName(o.Proto.Protocol),
		Original: netinfo.Flow{
			Src: netinfo.AddrFrom(o.IP.SourceAddress, o.Proto.SourcePort),
			Dst: netinfo.AddrFrom(o.IP.DestinationAddress, o.Proto.DestinationPort),
		},
		Reply: netinfo.Flow{
			Src: netinfo.AddrFrom(rp.IP.SourceAddress, rp.Proto.SourcePort),
			Dst: netinfo.AddrFrom(rp.IP.DestinationAddress, rp.Proto.DestinationPort),
		},
		TimeoutS: f.Timeout,
		Packets:  Directions{f.CountersOrig.Packets, f.CountersReply.Packets},
		Bytes:    Directions{f.CountersOrig.Bytes, f.CountersReply.Bytes},
	}
	if row.Pods == nil {
		row.Pods = []string{}
	}
	if f.ProtoInfo.TCP != nil && int(f.ProtoInfo.TCP.State) < len(conntrackTCPStates) {
		row.State = conntrackTCPStates[f.ProtoInfo.TCP.State]
	}
	// The reply comes from where the original was really sent to, and goes
	// to where it really came from.
	if row.Original.Dst != row.Reply.Src {
		a := row.Reply.Src
		row.DNAT = &a
	}
	if row.Original.Src != row.Reply.Dst {
		a := row.Reply.Dst
		row.SNAT = &a
	}
	return row
}
