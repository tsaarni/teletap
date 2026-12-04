package fault

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"teletap/internal/netns"
	"teletap/internal/pods"
)

// Netem faults are qdiscs on the pod's interfaces:
//
//	root prio qdisc 7474: with 16 bands. The priomap sends everything to
//	class 7474:1 (normal traffic). Each shaping fault gets its own class
//	7474:2..16 with a netem child qdisc, and the classifier steers matching
//	traffic into it by setting skb->priority to the class.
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
	Fault     string
	ID        uint32 // fault id: key of its counters and flow state in the classifier
	Match     pods.Match
	Netem     NetemSpec // zero: no shaping (dns_answer, close)
	Cond      *PacketMatch
	Close     string
	DNSAnswer string
}

// classKey is what the classifier depends on: everything but netem
// parameters, which change in place.
func (e tcEntry) classKey() string {
	cond, _ := json.Marshal(e.Cond)
	return fmt.Sprintf("%s|%d|%s|%t|%s|%s|%s", e.Fault, e.ID, e.Match.String(),
		e.Netem != (NetemSpec{}), cond, e.Close, e.DNSAnswer)
}

func entryFaults(es []tcEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Fault)
	}
	return out
}

// tcIface is what teletap manages on one interface: the root prio qdisc with
// a netem per shaping fault, and the classifier (classify.c) attached with
// TCX, which steers packets into the netem classes and makes DNS answers and
// resets.
type tcIface struct {
	pid       int // netns of the interface, 0 = node
	dev       string
	pod       string
	direction string // ingress: the host-side veth, where peers are packet sources
	installed []tcEntry
	objs      *classifyObjects
	link      link.Link
	state     *classifyState
}

// apply makes the interface carry exactly the given entries. Netem
// parameters change in place without dropping queued packets; the qdisc
// tree is rebuilt only when faults gain or lose shaping, and a changed
// classifier is swapped in atomically.
func (t *tcIface) apply(want []tcEntry) error {
	if len(want) > maxBand-minBand+1 {
		return fmt.Errorf("at most %d tc faults per interface", maxBand-minBand+1)
	}
	if len(want) == 0 {
		t.teardown()
		return nil
	}
	h, err := netns.Handle(t.pid)
	if err != nil {
		return err
	}
	defer h.Close()
	l, err := h.LinkByName(t.dev)
	if err != nil {
		return err
	}
	idx := l.Attrs().Index
	if err := t.applyQdiscs(h, idx, want); err != nil {
		return err
	}
	if !slices.EqualFunc(want, t.installed, func(a, b tcEntry) bool { return a.classKey() == b.classKey() }) ||
		t.link == nil {
		if err := t.applyClassifier(idx, want); err != nil {
			return err
		}
	}
	t.installed = want
	return nil
}

// applyQdiscs sets up the root prio qdisc with a netem child in class
// 7474:(2+i) of each shaping entry i.
func (t *tcIface) applyQdiscs(h *netlink.Handle, idx int, want []tcEntry) error {
	shape := func(es []tcEntry) []bool {
		out := make([]bool, len(es))
		for i, e := range es {
			out[i] = e.Netem != (NetemSpec{})
		}
		return out
	}
	root := netlink.QdiscAttrs{LinkIndex: idx, Handle: rootHandle, Parent: netlink.HANDLE_ROOT}
	if slices.Equal(shape(want), shape(t.installed)) {
		for i, e := range want {
			if e.Netem != (NetemSpec{}) && e.Netem != t.installed[i].Netem {
				band := uint16(minBand + i)
				class := netlink.MakeHandle(rootMajor, band)
				handle := netlink.MakeHandle(netemMajor+band, 0)
				if err := netemQdisc(t.pid, idx, class, handle, e.Netem, true); err != nil {
					return fmt.Errorf("change netem: %w", err)
				}
			}
		}
		return nil
	}
	h.QdiscDel(&netlink.Prio{QdiscAttrs: root})
	if !slices.Contains(shape(want), true) {
		return nil // nothing to shape: no qdiscs needed
	}
	prio := &netlink.Prio{
		QdiscAttrs: root,
		Bands:      16, // zero PriorityMap: unclassified traffic to class :1
	}
	if err := h.QdiscReplace(prio); err != nil {
		return fmt.Errorf("add root prio qdisc: %w", err)
	}
	for i, e := range want {
		if e.Netem == (NetemSpec{}) {
			continue
		}
		band := uint16(minBand + i)
		class := netlink.MakeHandle(rootMajor, band)
		handle := netlink.MakeHandle(netemMajor+band, 0)
		if err := netemQdisc(t.pid, idx, class, handle, e.Netem, false); err != nil {
			h.QdiscDel(prio)
			return fmt.Errorf("add netem: %w", err)
		}
	}
	return nil
}

// applyClassifier loads a classifier for the entries and attaches it, or
// swaps it in for the current one.
func (t *tcIface) applyClassifier(idx int, want []tcEntry) error {
	objs, st, err := newClassifier(want, t.direction == Ingress, t.state)
	if err != nil {
		return err
	}
	if t.link != nil {
		if err := t.link.Update(objs.Classify); err != nil {
			objs.Close()
			return fmt.Errorf("update tcx link: %w", err)
		}
		t.objs.Close()
	} else {
		err := netns.Do(t.pid, func() error {
			l, err := link.AttachTCX(link.TCXOptions{
				Interface: idx, Program: objs.Classify, Attach: ebpf.AttachTCXEgress,
			})
			t.link = l
			return err
		})
		if err != nil {
			objs.Close()
			if t.state == nil {
				st.close()
			}
			return fmt.Errorf("attach tcx: %w", err)
		}
	}
	t.objs, t.state = objs, st
	return nil
}

// teardown removes the classifier and the qdiscs (errors expected if the
// pod is gone).
func (t *tcIface) teardown() {
	if t.link != nil {
		t.link.Close()
	}
	if t.objs != nil {
		t.objs.Close()
	}
	t.state.close()
	if len(t.installed) > 0 {
		if h, err := netns.Handle(t.pid); err == nil {
			if l, err := h.LinkByName(t.dev); err == nil {
				h.QdiscDel(&netlink.Prio{QdiscAttrs: netlink.QdiscAttrs{
					LinkIndex: l.Attrs().Index, Handle: rootHandle, Parent: netlink.HANDLE_ROOT,
				}})
			}
			h.Close()
		}
	}
	t.link, t.objs, t.state, t.installed = nil, nil, nil, nil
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
	l, err := h.LinkByName(t.dev)
	if err != nil {
		return out
	}
	qdiscs, _ := h.QdiscList(l)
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
