package fault

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"teletap/internal/netns"
	"teletap/internal/pods"
)

// Netem faults are qdiscs on the pod's interfaces:
//
//	root prio qdisc 7474: with 16 bands. The priomap sends everything to
//	class 7474:1 (normal traffic). Each fault gets its own class 7474:2..16
//	with a netem child qdisc, and u32 filters steer matching traffic into it.
//
// egress  = pod's eth0 inside the pod netns.
// ingress = pod's host-side veth in the node netns. Its egress is the pod's
// ingress, so the peer is the source of the packets.
//
// Both directions are installed around the same pod, so the peer can run on
// any node.
const (
	rootMajor  = 0x7474 // "tt"
	netemMajor = 0x5000
	minBand    = 2
	maxBand    = 16

	// Filter priority = band*4 + family, so fault order decides first.
	prioV4  = 0
	prioV6  = 1
	prioAll = 2
)

var rootHandle = netlink.MakeHandle(rootMajor, 0)

type NetemSpec struct {
	DelayMs      float64 `json:"delay_ms,omitempty"`
	JitterMs     float64 `json:"jitter_ms,omitempty"`
	LossPct      float64 `json:"loss_pct,omitempty"`
	LossBurst    float64 `json:"loss_burst,omitempty"` // mean packets per loss burst, 1 = independent
	DuplicatePct float64 `json:"duplicate_pct,omitempty"`
	CorruptPct   float64 `json:"corrupt_pct,omitempty"`
	ReorderPct   float64 `json:"reorder_pct,omitempty"`
	RateKbit     uint64  `json:"rate_kbit,omitempty"`
	Limit        uint32  `json:"limit,omitempty"` // queue length in packets, default sized from delay
}

func (n NetemSpec) validate() error {
	for _, p := range []float64{n.LossPct, n.DuplicatePct, n.CorruptPct, n.ReorderPct} {
		if p < 0 || p > 100 {
			return errors.New("percentages must be within 0..100")
		}
	}
	switch {
	case n == (NetemSpec{Limit: n.Limit}):
		return errors.New("no impairment given")
	case n.DelayMs < 0 || n.JitterMs < 0:
		return errors.New("delay_ms and jitter_ms must be positive")
	case n.JitterMs > 0 && n.DelayMs == 0:
		return errors.New("jitter_ms requires delay_ms")
	case n.ReorderPct > 0 && n.DelayMs == 0:
		return errors.New("reorder_pct requires delay_ms: reordered packets skip the delay")
	case n.LossBurst != 0 && n.LossBurst < 1:
		return errors.New("loss_burst must be at least 1")
	case n.LossBurst > 1 && (n.LossPct == 0 || n.LossPct == 100):
		return errors.New("loss_burst requires loss_pct between 0 and 100")
	}
	return nil
}

// tcEntry is one fault installed on an interface, in priority order.
type tcEntry struct {
	Fault string
	Match pods.Match
	Netem NetemSpec
	Prog  *ebpf.Program // packet condition, nil if none
}

func entryFaults(es []tcEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Fault)
	}
	return out
}

// tcIface is the qdisc tree teletap manages on one interface.
type tcIface struct {
	pid       int // netns of the interface, 0 = node
	dev       string
	pod       string
	direction string // ingress: the host-side veth, where peers are packet sources
	installed []tcEntry
}

// apply makes the interface carry exactly the given entries. If only netem
// parameters changed, the netem qdiscs are changed in place without dropping
// queued packets. Otherwise the tree is rebuilt.
func (t *tcIface) apply(want []tcEntry) error {
	if len(want) > maxBand-minBand+1 {
		return fmt.Errorf("at most %d netem faults per interface", maxBand-minBand+1)
	}
	same, sameShape := len(want) == len(t.installed), len(want) == len(t.installed)
	for i := 0; same && i < len(want); i++ {
		w, in := want[i], t.installed[i]
		if w.Fault != in.Fault || w.Match.String() != in.Match.String() || w.Prog != in.Prog {
			same, sameShape = false, false
		} else if want[i].Netem != t.installed[i].Netem {
			same = false
		}
	}
	if same {
		return nil
	}
	h, err := netns.Handle(t.pid)
	if err != nil {
		return err
	}
	defer h.Close()
	link, err := h.LinkByName(t.dev)
	if err != nil {
		return err
	}
	idx := link.Attrs().Index

	if sameShape {
		for i, e := range want {
			if e.Netem != t.installed[i].Netem {
				band := uint16(minBand + i)
				class := netlink.MakeHandle(rootMajor, band)
				handle := netlink.MakeHandle(netemMajor+band, 0)
				if err := netemQdisc(t.pid, idx, class, handle, e.Netem, true); err != nil {
					return fmt.Errorf("change netem: %w", err)
				}
				t.installed[i].Netem = e.Netem
			}
		}
		return nil
	}

	root := netlink.QdiscAttrs{LinkIndex: idx, Handle: rootHandle, Parent: netlink.HANDLE_ROOT}
	if len(t.installed) > 0 {
		h.QdiscDel(&netlink.Prio{QdiscAttrs: root})
		t.installed = nil
	}
	if len(want) == 0 {
		return nil
	}
	prio := &netlink.Prio{
		QdiscAttrs: root,
		Bands:      16, // zero PriorityMap: unmatched traffic to class :1
	}
	if err := h.QdiscReplace(prio); err != nil {
		return fmt.Errorf("add root prio qdisc: %w", err)
	}
	fail := func(err error) error {
		h.QdiscDel(prio)
		return err
	}
	for i, e := range want {
		band := uint16(minBand + i)
		class := netlink.MakeHandle(rootMajor, band)
		if e.Netem != (NetemSpec{}) { // none for DNS answers: matching queries never pass
			handle := netlink.MakeHandle(netemMajor+band, 0)
			if err := netemQdisc(t.pid, idx, class, handle, e.Netem, false); err != nil {
				return fail(fmt.Errorf("add netem: %w", err))
			}
		}
		var actions []netlink.Action
		if e.Prog != nil {
			actions = []netlink.Action{&netlink.BpfAction{
				ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_PIPE},
				Fd:          e.Prog.FD(),
				Name:        "teletap-" + e.Fault,
			}}
		}
		// Filter priority follows fault order, so the first fault wins.
		for _, f := range u32Filters(e.Match, t.direction == Ingress) {
			err := h.FilterAdd(&netlink.U32{
				FilterAttrs: netlink.FilterAttrs{
					LinkIndex: idx,
					Parent:    rootHandle,
					Priority:  band*4 + f.prio,
					Protocol:  f.proto,
				},
				ClassId: class,
				Sel:     f.sel, // nil = match all
				Actions: actions,
			})
			if err != nil {
				return fail(fmt.Errorf("add u32 filter: %w", err))
			}
		}
	}
	t.installed = want
	return nil
}

// stats returns the installs per fault, with netem counters.
func (t *tcIface) stats() map[string][]Install {
	out := map[string][]Install{}
	if len(t.installed) == 0 {
		return out
	}
	h, err := netns.Handle(t.pid)
	if err != nil {
		return out
	}
	defer h.Close()
	link, err := h.LinkByName(t.dev)
	if err != nil {
		return out
	}
	qdiscs, _ := h.QdiscList(link)
	for i, e := range t.installed {
		st := Install{Pod: t.pod, Interface: t.dev, Direction: t.direction}
		handle := netlink.MakeHandle(netemMajor+uint16(minBand+i), 0)
		for _, q := range qdiscs {
			a := q.Attrs()
			if a.Handle != handle || a.Statistics == nil {
				continue
			}
			if b := a.Statistics.Basic; b != nil {
				st.Packets, st.Bytes = uint64(b.Packets), b.Bytes
			}
			if qs := a.Statistics.Queue; qs != nil {
				st.Drops, st.Queued = uint64(qs.Drops), qs.Qlen
			}
		}
		out[e.Fault] = append(out[e.Fault], st)
	}
	return out
}

func cleanupTC(pid int) {
	h, err := netns.Handle(pid)
	if err != nil {
		return
	}
	defer h.Close()
	qdiscs, _ := h.QdiscList(nil)
	for _, q := range qdiscs {
		if q.Attrs().Handle == rootHandle && q.Attrs().Parent == netlink.HANDLE_ROOT {
			slog.Info("removing stale qdisc", "pid", pid, "ifindex", q.Attrs().LinkIndex)
			h.QdiscDel(q)
		}
	}
}

type u32Filter struct {
	proto uint16
	prio  uint16
	sel   *netlink.TcU32Sel
}

// u32Filters returns filters matching the peer networks and ports. Keys within
// one filter are ANDed, the filters are ORed. Values are in host byte order,
// the netlink library converts them. Ports assume IPv4 headers without
// options and IPv6 headers without extension headers.
func u32Filters(mt pods.Match, peerIsSrc bool) []u32Filter {
	if len(mt.Nets) == 0 && len(mt.Ports) == 0 {
		return []u32Filter{{proto: unix.ETH_P_ALL, prio: prioAll}}
	}
	type family struct {
		proto          uint16
		prio           uint16
		srcOff, dstOff int32
		l4Off          int32
		nextHdr        func(p uint8) netlink.TcU32Key
		extra          []netlink.TcU32Key
		addrLen        int
		nets           []*net.IPNet
		matchesAllNets bool
	}
	v4 := &family{proto: unix.ETH_P_IP, prio: prioV4, srcOff: 12, dstOff: 16, l4Off: 20, addrLen: 4,
		nextHdr: func(p uint8) netlink.TcU32Key {
			return netlink.TcU32Key{Mask: 0x00ff0000, Val: uint32(p) << 16, Off: 8}
		},
		extra: []netlink.TcU32Key{{Mask: 0x0f000000, Val: 0x05000000, Off: 0}}, // IHL = 5
	}
	v6 := &family{proto: unix.ETH_P_IPV6, prio: prioV6, srcOff: 8, dstOff: 24, l4Off: 40, addrLen: 16,
		nextHdr: func(p uint8) netlink.TcU32Key {
			return netlink.TcU32Key{Mask: 0x0000ff00, Val: uint32(p) << 8, Off: 4}
		},
	}
	for _, n := range mt.Nets {
		if len(n.IP) == 4 {
			v4.nets = append(v4.nets, n)
		} else {
			v6.nets = append(v6.nets, n)
		}
	}
	if len(mt.Nets) == 0 {
		v4.matchesAllNets, v6.matchesAllNets = true, true
	}

	var out []u32Filter
	for _, fam := range []*family{v4, v6} {
		addrKeys := [][]netlink.TcU32Key{}
		if fam.matchesAllNets {
			addrKeys = append(addrKeys, nil)
		}
		for _, n := range fam.nets {
			off := fam.dstOff
			if peerIsSrc {
				off = fam.srcOff
			}
			addrKeys = append(addrKeys, ipKeys(n, off))
		}
		for _, ak := range addrKeys {
			if len(mt.Ports) == 0 {
				out = append(out, u32Filter{fam.proto, fam.prio, u32Sel(ak)})
				continue
			}
			for _, l4 := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
				for _, port := range mt.Ports {
					for _, pk := range []netlink.TcU32Key{
						{Mask: 0xffff0000, Val: uint32(port) << 16, Off: fam.l4Off}, // source port
						{Mask: 0x0000ffff, Val: uint32(port), Off: fam.l4Off},       // destination port
					} {
						keys := append(append(append([]netlink.TcU32Key{}, ak...), fam.extra...), fam.nextHdr(l4), pk)
						out = append(out, u32Filter{fam.proto, fam.prio, u32Sel(keys)})
					}
				}
			}
		}
	}
	return out
}

func u32Sel(keys []netlink.TcU32Key) *netlink.TcU32Sel {
	if len(keys) == 0 {
		keys = []netlink.TcU32Key{{}} // match everything of the protocol
	}
	return &netlink.TcU32Sel{Flags: netlink.TC_U32_TERMINAL, Keys: keys}
}

// ipKeys matches an address at off in the IP header, one key per 32-bit word.
func ipKeys(n *net.IPNet, off int32) []netlink.TcU32Key {
	var keys []netlink.TcU32Key
	for i := 0; i < len(n.IP); i += 4 {
		mask := binary.BigEndian.Uint32(n.Mask[i:])
		if mask != 0 {
			val := binary.BigEndian.Uint32(n.IP[i:]) & mask
			keys = append(keys, netlink.TcU32Key{Mask: mask, Val: val, Off: off + int32(i)})
		}
	}
	return keys
}

// Netem attributes missing from the netlink library.
const (
	tcaNetemLatency64 = 10
	tcaNetemJitter64  = 11
	netemLossGE       = 2
)

// netemQdisc creates or changes a netem qdisc with a hand-built netlink
// message, since the netlink library supports neither loss models nor 64-bit
// latencies.
func netemQdisc(pid, ifindex int, parent, handle uint32, n NetemSpec, change bool) error {
	flags := unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK
	if change {
		flags = unix.NLM_F_ACK
	}
	return netns.Do(pid, func() error {
		req := nl.NewNetlinkRequest(unix.RTM_NEWQDISC, flags)
		msg := &nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(ifindex), Handle: handle, Parent: parent}
		req.AddData(msg)
		req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("netem")))
		req.AddData(netemOptions(n))
		_, err := req.Execute(unix.NETLINK_ROUTE, 0)
		return err
	})
}

func netemOptions(n NetemSpec) *nl.RtAttr {
	qopt := nl.TcNetemQopt{
		Limit:     n.Limit,
		Duplicate: prob(n.DuplicatePct),
	}
	if qopt.Limit == 0 {
		qopt.Limit = 1000
		// Every delayed packet occupies the queue: allow for ~100k packets/s.
		if n.RateKbit == 0 {
			qopt.Limit = max(qopt.Limit, uint32((n.DelayMs+n.JitterMs)*100))
		}
	}
	if n.ReorderPct > 0 {
		qopt.Gap = 1 // reordering does nothing with gap 0
	}
	burst := n.LossBurst > 1
	if !burst {
		qopt.Loss = prob(n.LossPct)
	}
	opts := nl.NewRtAttr(nl.TCA_OPTIONS, qopt.Serialize())
	if n.DelayMs > 0 {
		opts.AddRtAttr(tcaNetemLatency64, nl.Uint64Attr(uint64(n.DelayMs*1e6)))
	}
	if n.JitterMs > 0 {
		opts.AddRtAttr(tcaNetemJitter64, nl.Uint64Attr(uint64(n.JitterMs*1e6)))
	}
	if n.CorruptPct > 0 {
		c := nl.TcNetemCorrupt{Probability: prob(n.CorruptPct)}
		opts.AddRtAttr(nl.TCA_NETEM_CORRUPT, c.Serialize())
	}
	if n.ReorderPct > 0 {
		r := nl.TcNetemReorder{Probability: prob(n.ReorderPct)}
		opts.AddRtAttr(nl.TCA_NETEM_REORDER, r.Serialize())
	}
	if n.RateKbit > 0 {
		bps := n.RateKbit * 1000 / 8
		r := nl.TcNetemRate{Rate: uint32(min(bps, math.MaxUint32))}
		opts.AddRtAttr(nl.TCA_NETEM_RATE, r.Serialize())
		if bps >= math.MaxUint32 {
			opts.AddRtAttr(nl.TCA_NETEM_RATE64, nl.Uint64Attr(bps))
		}
	}
	if burst {
		// Simple Gilbert model: all packets lost in the bad state, none in
		// the good one. Loss rate = p/(p+r), mean burst length = 1/r.
		loss := n.LossPct / 100
		r := 1 / n.LossBurst
		p := loss * r / (1 - loss)
		ge := make([]byte, 16) // struct tc_netem_gemodel {p, r, h, k1}
		binary.NativeEndian.PutUint32(ge[0:], prob(p*100))
		binary.NativeEndian.PutUint32(ge[4:], prob(r*100))
		// h = 0: lost when bad. k1 = 0: never lost when good.
		lossAttr := opts.AddRtAttr(nl.TCA_NETEM_LOSS, nil)
		lossAttr.AddRtAttr(netemLossGE, ge)
	}
	return opts
}

// prob scales a percentage to netem's 32-bit probability.
func prob(pct float64) uint32 {
	if pct <= 0 {
		return 0
	}
	if pct >= 100 {
		return math.MaxUint32
	}
	return uint32(pct / 100 * math.MaxUint32)
}
