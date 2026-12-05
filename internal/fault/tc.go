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

	"github.com/tsaarni/teletap/internal/netns"
	"github.com/tsaarni/teletap/internal/pods"
)

const (
	rootMajor  = 0x7474
	netemMajor = 0x5000
	minBand    = 2
	maxBand    = 16
)

var rootHandle = netlink.MakeHandle(rootMajor, 0)

// NetemSpec holds Linux netem parameters. Zero fields are not applied.
type NetemSpec struct {
	DelayMs      float64 `json:"delay_ms,omitempty"`
	JitterMs     float64 `json:"jitter_ms,omitempty"`
	LossPct      float64 `json:"loss_pct,omitempty"`
	LossBurst    float64 `json:"loss_burst,omitempty"`
	DuplicatePct float64 `json:"duplicate_pct,omitempty"`
	CorruptPct   float64 `json:"corrupt_pct,omitempty"`
	ReorderPct   float64 `json:"reorder_pct,omitempty"`
	RateKbit     uint64  `json:"rate_kbit,omitempty"`
	Limit        uint32  `json:"limit,omitempty"`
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

type tcEntry struct {
	Fault     string
	ID        uint32
	Match     pods.Match
	Netem     NetemSpec
	Cond      *PacketMatch
	Close     string
	DNSAnswer string
}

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

type tcIface struct {
	pid       int
	dev       string
	pod       string
	direction string
	installed []tcEntry
	objs      *classifyObjects
	link      link.Link
	state     *classifyState
}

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
		return nil
	}
	prio := &netlink.Prio{
		QdiscAttrs: root,
		Bands:      16,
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

const (
	tcaNetemLatency64 = 10
	tcaNetemJitter64  = 11
	netemLossGE       = 2
)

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
		if n.RateKbit == 0 {
			qopt.Limit = max(qopt.Limit, uint32((n.DelayMs+n.JitterMs)*100))
		}
	}
	if n.ReorderPct > 0 {
		qopt.Gap = 1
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
		loss := n.LossPct / 100
		r := 1 / n.LossBurst
		p := loss * r / (1 - loss)
		ge := make([]byte, 16)
		binary.NativeEndian.PutUint32(ge[0:], prob(p*100))
		binary.NativeEndian.PutUint32(ge[4:], prob(r*100))
		lossAttr := opts.AddRtAttr(nl.TCA_NETEM_LOSS, nil)
		lossAttr.AddRtAttr(netemLossGE, ge)
	}
	return opts
}

func prob(pct float64) uint32 {
	if pct <= 0 {
		return 0
	}
	if pct >= 100 {
		return math.MaxUint32
	}
	return uint32(pct / 100 * math.MaxUint32)
}
