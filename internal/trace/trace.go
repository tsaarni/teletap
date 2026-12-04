// Package trace reports TCP events and packet drops of the pods on this node,
// from BPF programs on kernel tracepoints. Only pods' network namespaces are
// traced, filtered in the kernel.
package trace

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type event trace trace.c -- -I/tmp/bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"teletap/internal/netinfo"
	"teletap/internal/pods"
)

// Event is a TCP event or packet drop in a pod, from the BPF tracing programs.
//
// Types: connect (SYN_SENT -> ESTABLISHED, with connect_ms), state (other
// TCP state changes), retransmit, reset_sent, reset_received, drop (with the
// kernel's drop reason). For socket events src is the local end.
type Event struct {
	Time      time.Time     `json:"time"`
	Pod       string        `json:"pod"`
	Type      string        `json:"type"`
	Proto     string        `json:"proto,omitempty"`
	Src       *netinfo.Addr `json:"src"` // for sockets the pod's end, no port if not bound yet
	Dst       *netinfo.Addr `json:"dst"`
	State     string        `json:"state,omitempty"`
	OldState  string        `json:"old_state,omitempty"`
	ConnectMs float64       `json:"connect_ms,omitempty"`
	Reason    string        `json:"reason,omitempty"`

	src, dst     net.IP
	sport, dport uint16
}

// Counters are per-pod totals since teletap started.
type Counters struct {
	Pod            string            `json:"pod"`
	Connects       uint64            `json:"connects"`
	Retransmits    uint64            `json:"retransmits"`
	ResetsSent     uint64            `json:"resets_sent"`
	ResetsReceived uint64            `json:"resets_received"`
	Drops          map[string]uint64 `json:"drops"`
}

// Tracer loads and attaches the BPF programs and fans events out to
// subscribers.
type Tracer struct {
	objs    traceObjects
	links   []link.Link
	reasons map[uint32]string // skb_drop_reason value -> name

	mu       sync.Mutex
	pods     map[uint32]string // netns inode -> pod
	subs     map[chan *Event]struct{}
	counters map[string]*Counters
	bootTime time.Time
}

// New loads and attaches the tracing programs.
func New() (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	t := &Tracer{
		pods:     map[uint32]string{},
		subs:     map[chan *Event]struct{}{},
		counters: map[string]*Counters{},
	}
	if err := loadTraceObjects(&t.objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	for _, p := range []*ebpf.Program{
		t.objs.OnState, t.objs.OnRetransmit, t.objs.OnSendReset, t.objs.OnReceiveReset, t.objs.OnDrop,
	} {
		l, err := link.AttachTracing(link.TracingOptions{Program: p, AttachType: ebpf.AttachTraceRawTp})
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach %s: %w", p, err)
		}
		t.links = append(t.links, l)
	}
	t.reasons = dropReasons()
	t.bootTime = bootTime()
	return t, nil
}

// Close detaches the programs.
func (t *Tracer) Close() {
	for _, l := range t.links {
		l.Close()
	}
	t.objs.Close()
}

// dropReasons reads the names of enum skb_drop_reason from the kernel's BTF,
// so they match whatever kernel we run on.
func dropReasons() map[uint32]string {
	out := map[uint32]string{}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return out
	}
	var enum *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &enum); err != nil {
		return out
	}
	for _, v := range enum.Values {
		out[uint32(v.Value)] = strings.TrimPrefix(strings.TrimPrefix(v.Name, "SKB_DROP_REASON_"), "SKB_")
	}
	return out
}

// bootTime converts bpf_ktime_get_ns (monotonic since boot) to wall clock.
func bootTime() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return time.Now()
	}
	return time.Now().Add(-time.Duration(ts.Nano()))
}

// Watch sets the network namespaces to trace: those of the local pods.
func (t *Tracer) Watch(local []*pods.Pod) {
	want := map[uint32]string{}
	for _, p := range local {
		if p.HostNetwork {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Stat(fmt.Sprintf("/proc/%d/ns/net", p.PID), &st); err == nil {
			want[uint32(st.Ino)] = p.Ref()
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	one := uint8(1)
	for ns := range want {
		if _, ok := t.pods[ns]; !ok {
			t.objs.Watched.Put(ns, one)
		}
	}
	for ns := range t.pods {
		if _, ok := want[ns]; !ok {
			t.objs.Watched.Delete(ns)
		}
	}
	t.pods = want
}

// WatchPod adds a single pod's network namespace to the watched BPF map
// immediately (called synchronously from NRI RunPodSandbox so /events and
// /counters capture the pod's very first connections).
func (t *Tracer) WatchPod(p *pods.Pod) {
	if p == nil || p.HostNetwork || p.PID == 0 {
		return
	}
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/ns/net", p.PID), &st); err != nil {
		return
	}
	ns := uint32(st.Ino)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.pods[ns]; !ok {
		one := uint8(1)
		t.objs.Watched.Put(ns, one)
	}
	t.pods[ns] = p.Ref()
}

// Run reads events from the ring buffer until the Tracer is closed.
func (t *Tracer) Run() {
	rd, err := ringbuf.NewReader(t.objs.Events)
	if err != nil {
		slog.Error("ringbuf reader", "err", err)
		return
	}
	defer rd.Close()
	var raw traceEvent
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			continue
		}
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}
		t.dispatch(t.decode(&raw))
	}
}

var eventTypes = map[uint8]string{2: "retransmit", 3: "reset_sent", 4: "reset_received", 5: "drop"}

func (t *Tracer) decode(r *traceEvent) *Event {
	e := &Event{Time: t.bootTime.Add(time.Duration(r.Ts)), sport: r.Sport, dport: r.Dport}
	switch r.Family {
	case 2:
		e.src, e.dst = net.IP(append([]byte{}, r.Saddr[:4]...)), net.IP(append([]byte{}, r.Daddr[:4]...))
	case 10:
		e.src, e.dst = net.IP(append([]byte{}, r.Saddr[:]...)), net.IP(append([]byte{}, r.Daddr[:]...))
	}
	e.Src, e.Dst = netinfo.NewAddr(e.src, r.Sport), netinfo.NewAddr(e.dst, r.Dport)
	e.Proto = netinfo.ProtoName(r.Proto)
	if r.NewState >= 0 {
		e.State = netinfo.TCPStates[uint8(r.NewState)]
	}
	switch r.Type {
	case 1:
		e.Type, e.OldState = "state", netinfo.TCPStates[uint8(r.OldState)]
		if r.OldState == 2 && r.NewState == 1 {
			e.Type, e.OldState = "connect", ""
			e.ConnectMs = float64(r.DurationNs) / 1e6
		}
	case 5:
		e.Type, e.Reason = "drop", t.reasons[r.Reason]
		if e.Reason == "" {
			e.Reason = strconv.Itoa(int(r.Reason))
		}
	default:
		e.Type = eventTypes[r.Type]
	}
	t.mu.Lock()
	e.Pod = t.pods[r.Netns]
	t.mu.Unlock()
	return e
}

func (t *Tracer) dispatch(e *Event) {
	if e.Pod == "" {
		return // pod went away
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.counters[e.Pod]
	if c == nil {
		c = &Counters{Pod: e.Pod, Drops: map[string]uint64{}}
		t.counters[e.Pod] = c
	}
	switch e.Type {
	case "connect":
		c.Connects++
	case "retransmit":
		c.Retransmits++
	case "reset_sent":
		c.ResetsSent++
	case "reset_received":
		c.ResetsReceived++
	case "drop":
		c.Drops[e.Reason]++
	}
	for ch := range t.subs {
		select {
		case ch <- e:
		default: // slow reader: drop rather than block tracing
		}
	}
}

// Subscribe returns a channel receiving all events. Events are dropped for
// a subscriber that falls behind.
func (t *Tracer) Subscribe() chan *Event {
	ch := make(chan *Event, 1024)
	t.mu.Lock()
	t.subs[ch] = struct{}{}
	t.mu.Unlock()
	return ch
}

func (t *Tracer) Unsubscribe(ch chan *Event) {
	t.mu.Lock()
	delete(t.subs, ch)
	t.mu.Unlock()
}

// Matches reports whether the event involves an address and port selected
// by mt, on either end.
func (e *Event) Matches(mt pods.Match) bool {
	return mt.Matches(e.dst, e.sport, e.dport) || mt.Matches(e.src, e.sport, e.dport)
}

// Counters returns per-pod totals of the traced pods. If pods is not nil,
// only of the pods it names.
func (t *Tracer) Counters(pods map[string]bool) []Counters {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []Counters{}
	for _, ref := range t.pods {
		if pods != nil && !pods[ref] {
			continue
		}
		c := Counters{Pod: ref, Drops: map[string]uint64{}}
		if have := t.counters[ref]; have != nil {
			c = *have
			c.Drops = maps.Clone(have.Drops)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pod < out[j].Pod })
	return out
}
