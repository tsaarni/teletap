// Package trace uses BPF to follow TCP events and socket owners in pod network namespaces.
package trace

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type event -type owner_key -type owner trace trace.c -- -I/tmp/bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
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

	"github.com/tsaarni/teletap/internal/netinfo"
	"github.com/tsaarni/teletap/internal/pods"
)

// Event is a TCP event or packet drop in a pod, named like the capture journal fields. In socket events
// the source is the pod's end. Empty fields are omitted.
type Event struct {
	Time        time.Time `json:"time"`
	Pod         string    `json:"pod"`
	EventName   string    `json:"event_name"`
	Transport   string    `json:"network_transport,omitempty"`
	SrcAddress  string    `json:"source_address,omitempty"`
	SrcPort     uint16    `json:"source_port,omitempty"`
	DstAddress  string    `json:"destination_address,omitempty"`
	DstPort     uint16    `json:"destination_port,omitempty"`
	CommunityID string    `json:"community_id,omitempty"`
	TCPState    string    `json:"tcp_state,omitempty"`
	TCPOldState string    `json:"tcp_old_state,omitempty"`
	DurationMs  float64   `json:"duration_ms,omitempty"`
	DropReason  string    `json:"drop_reason,omitempty"`
}

// Event names.
const (
	EventConnect       = "tcp.connect"
	EventState         = "tcp.state"
	EventRetransmit    = "tcp.retransmit"
	EventResetSent     = "tcp.reset_sent"
	EventResetReceived = "tcp.reset_received"
	EventDrop          = "skb.drop"
)

// Source returns the source address and port, or the zero AddrPort if there is no address.
func (e *Event) Source() netip.AddrPort { return addrPort(e.SrcAddress, e.SrcPort) }

// Destination returns the destination address and port, or the zero AddrPort if there is no address.
func (e *Event) Destination() netip.AddrPort { return addrPort(e.DstAddress, e.DstPort) }

func addrPort(addr string, port uint16) netip.AddrPort {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(a, port)
}

// Counters are the event totals of one pod since start.
type Counters struct {
	Pod            string            `json:"pod"`
	Connects       uint64            `json:"connects"`
	Retransmits    uint64            `json:"retransmits"`
	ResetsSent     uint64            `json:"resets_sent"`
	ResetsReceived uint64            `json:"resets_received"`
	Drops          map[string]uint64 `json:"drops"`
}

// Tracer loads the BPF programs and collects events and per-pod counters for the watched pods.
type Tracer struct {
	maps    traceMaps
	colls   []*ebpf.Collection
	links   []link.Link
	iter    *ebpf.Program
	owners  bool
	reasons map[uint32]string

	mu       sync.Mutex
	pods     map[uint32]string
	subs     map[chan *Event]struct{}
	counters map[string]*Counters
	bootTime time.Time
}

var (
	eventPrograms = []string{"on_state", "on_retransmit", "on_send_reset", "on_receive_reset", "on_drop"}
	ownerPrograms = []string{
		"on_connect", "on_accept", "on_listen", "on_bind", "on_bind6", "on_udp_send", "on_udp6_send",
	}
)

// New loads and attaches the BPF programs. It fails if the kernel does not support the required tracing. Owner tracing is optional.
func New() (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	t := &Tracer{
		pods:     map[uint32]string{},
		subs:     map[chan *Event]struct{}{},
		counters: map[string]*Counters{},
	}
	spec, err := loadTrace()
	if err != nil {
		return nil, err
	}
	pidns, err := pidNamespace()
	if err != nil {
		return nil, fmt.Errorf("PID namespace: %w", err)
	}
	if err := spec.Variables["pidns_inum"].Set(pidns); err != nil {
		return nil, err
	}
	cache := btf.NewCache()
	if err := spec.LoadAndAssign(&t.maps, &ebpf.CollectionOptions{Cache: cache}); err != nil {
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	if _, err := t.load(spec, cache, eventPrograms, true); err != nil {
		t.Close()
		return nil, err
	}
	if _, err := t.load(spec, cache, ownerPrograms, true); err != nil {
		slog.Warn("BPF socket owner tracing unavailable, no process comments in captures", "err", err)
	} else {
		t.owners = true
	}
	if coll, err := t.load(spec, cache, []string{"on_task_file"}, false); err != nil {
		slog.Warn("BPF socket iterator unavailable, owners of sockets open at start unknown", "err", err)
	} else {
		t.iter = coll.Programs["on_task_file"]
	}
	t.reasons = dropReasons()
	t.bootTime = bootTime()
	return t, nil
}

func pidNamespace() (uint32, error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/pid", &st); err != nil {
		return 0, err
	}
	return uint32(st.Ino), nil
}

func (t *Tracer) load(
	spec *ebpf.CollectionSpec, cache *btf.Cache, names []string, attach bool,
) (*ebpf.Collection, error) {
	sub := spec.Copy()
	sub.Programs = map[string]*ebpf.ProgramSpec{}
	for _, n := range names {
		sub.Programs[n] = spec.Programs[n]
	}
	coll, err := ebpf.NewCollectionWithOptions(sub, ebpf.CollectionOptions{
		Cache: cache,
		MapReplacements: map[string]*ebpf.Map{
			"events": t.maps.Events, "watched": t.maps.Watched,
			"connect_start": t.maps.ConnectStart, "owners": t.maps.Owners,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	var links []link.Link
	for _, n := range names {
		if !attach {
			break
		}
		opts := link.TracingOptions{Program: coll.Programs[n], AttachType: sub.Programs[n].AttachType}
		l, err := link.AttachTracing(opts)
		if err != nil {
			for _, l := range links {
				l.Close()
			}
			coll.Close()
			return nil, fmt.Errorf("attach %s: %w", n, err)
		}
		links = append(links, l)
	}
	t.colls, t.links = append(t.colls, coll), append(t.links, links...)
	return coll, nil
}

func (t *Tracer) Close() {
	for _, l := range t.links {
		l.Close()
	}
	for _, c := range t.colls {
		c.Close()
	}
	t.maps.Close()
}

func (t *Tracer) Owners() bool { return t.owners }

func (t *Tracer) scanSockets() {
	if t.iter == nil {
		return
	}
	start := time.Now()
	n, err := runIter(t.iter)
	if err != nil {
		slog.Warn("BPF socket iterator failed", "err", err)
		return
	}
	slog.Debug("recorded owners of open sockets", "owners", n, "took", time.Since(start))
}

func runIter(p *ebpf.Program) (int64, error) {
	it, err := link.AttachIter(link.IterOptions{Program: p})
	if err != nil {
		return 0, err
	}
	defer it.Close()
	rd, err := it.Open()
	if err != nil {
		return 0, err
	}
	defer rd.Close()
	return io.Copy(io.Discard, rd)
}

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

func bootTime() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return time.Now()
	}
	return time.Now().Add(-time.Duration(ts.Nano()))
}

// Netns returns the network namespace ID of process pid.
func Netns(pid int) (uint32, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/ns/net", pid), &st); err != nil {
		return 0, err
	}
	return uint32(st.Ino), nil
}

// Watch sets the pods to trace. It replaces the previous set.
func (t *Tracer) Watch(local []*pods.Pod) {
	want := map[uint32]string{}
	for _, p := range local {
		if p.HostNetwork {
			continue
		}
		if ns, err := Netns(p.PID); err == nil {
			want[ns] = p.Ref()
		}
	}
	t.mu.Lock()
	added := false
	one := uint8(1)
	for ns := range want {
		if _, ok := t.pods[ns]; !ok {
			t.maps.Watched.Put(ns, one)
			added = true
		}
	}
	for ns := range t.pods {
		if _, ok := want[ns]; !ok {
			t.maps.Watched.Delete(ns)
		}
	}
	t.pods = want
	t.mu.Unlock()
	if added {
		t.scanSockets()
	}
}

// WatchPod adds one pod to the traced set, without waiting for the next Watch.
func (t *Tracer) WatchPod(p *pods.Pod) {
	if p == nil || p.HostNetwork || p.PID == 0 {
		return
	}
	ns, err := Netns(p.PID)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.pods[ns]; !ok {
		one := uint8(1)
		t.maps.Watched.Put(ns, one)
	}
	t.pods[ns] = p.Ref()
}

// Run reads events from the kernel until the Tracer is closed. Call it in its own goroutine.
func (t *Tracer) Run() {
	rd, err := ringbuf.NewReader(t.maps.Events)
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

var eventNames = map[uint8]string{2: EventRetransmit, 3: EventResetSent, 4: EventResetReceived, 5: EventDrop}

func (t *Tracer) decode(r *traceEvent) *Event {
	e := &Event{Time: t.bootTime.Add(time.Duration(r.Ts)), SrcPort: r.Sport, DstPort: r.Dport}
	var src, dst netip.Addr
	switch r.Family {
	case 2:
		src, dst = netip.AddrFrom4([4]byte(r.Saddr[:4])), netip.AddrFrom4([4]byte(r.Daddr[:4]))
	case 10:
		src, dst = netip.AddrFrom16(r.Saddr).Unmap(), netip.AddrFrom16(r.Daddr).Unmap()
	}
	if src.IsValid() {
		e.SrcAddress, e.DstAddress = src.String(), dst.String()
	}
	if r.Proto != 0 {
		e.Transport = netinfo.ProtoName(r.Proto)
	}
	e.CommunityID = netinfo.CommunityID(e.Transport, e.Source(), e.Destination())
	if r.NewState >= 0 {
		e.TCPState = netinfo.TCPStates[uint8(r.NewState)]
	}
	switch r.Type {
	case 1:
		e.EventName, e.TCPOldState = EventState, netinfo.TCPStates[uint8(r.OldState)]
		if r.OldState == 2 && r.NewState == 1 {
			e.EventName, e.TCPOldState = EventConnect, ""
			e.DurationMs = float64(r.DurationNs) / 1e6
		}
	case 5:
		e.EventName, e.DropReason = EventDrop, t.reasons[r.Reason]
		if e.DropReason == "" {
			e.DropReason = strconv.Itoa(int(r.Reason))
		}
	default:
		e.EventName = eventNames[r.Type]
	}
	t.mu.Lock()
	e.Pod = t.pods[r.Netns]
	t.mu.Unlock()
	return e
}

func (t *Tracer) dispatch(e *Event) {
	if e.Pod == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.counters[e.Pod]
	if c == nil {
		c = &Counters{Pod: e.Pod, Drops: map[string]uint64{}}
		t.counters[e.Pod] = c
	}
	switch e.EventName {
	case EventConnect:
		c.Connects++
	case EventRetransmit:
		c.Retransmits++
	case EventResetSent:
		c.ResetsSent++
	case EventResetReceived:
		c.ResetsReceived++
	case EventDrop:
		c.Drops[e.DropReason]++
	}
	for ch := range t.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// Subscribe returns a channel of events for all watched pods. Events are dropped when the channel is full.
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

func (e *Event) Matches(mt pods.Match) bool {
	src, dst := e.Source().Addr().AsSlice(), e.Destination().Addr().AsSlice()
	return mt.Matches(dst, e.SrcPort, e.DstPort) || mt.Matches(src, e.SrcPort, e.DstPort)
}

// Counters returns the counters of the watched pods, or only of those in pods if it is not nil.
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

// Owner is the process that owns a socket.
type Owner struct {
	PID      int
	Comm     string
	CgroupID uint64
}

// Owner looks up the process that owns the socket in a network namespace. It also tries sockets bound to the local port on any address.
func (t *Tracer) Owner(netns uint32, proto uint8, local, remote netip.AddrPort) (Owner, bool) {
	tries := []traceOwnerKey{ownerKey(netns, proto, local, remote)}
	for _, a := range []netip.Addr{local.Addr(), netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		tries = append(tries, ownerKey(netns, proto, netip.AddrPortFrom(a, local.Port()), netip.AddrPort{}))
	}
	var v traceOwner
	for _, k := range tries {
		if err := t.maps.Owners.Lookup(&k, &v); err == nil {
			return Owner{PID: int(v.Tgid), Comm: comm(v.Comm), CgroupID: v.CgroupId}, true
		}
	}
	return Owner{}, false
}

func ownerKey(netns uint32, proto uint8, local, remote netip.AddrPort) traceOwnerKey {
	k := traceOwnerKey{Netns: netns, Proto: proto, Lport: local.Port(), Rport: remote.Port()}
	k.Laddr = local.Addr().As16()
	if remote.Addr().IsValid() {
		k.Raddr = remote.Addr().As16()
	}
	return k
}

func comm(b [16]int8) string {
	s := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		s = append(s, byte(c))
	}
	return string(s)
}
