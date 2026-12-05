// Package trace reports TCP events and packet drops of the pods on this node,
// from BPF programs on kernel tracepoints, and the processes owning their
// sockets. Only pods' network namespaces are traced, filtered in the kernel.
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
	"net"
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
	maps    traceMaps
	colls   []*ebpf.Collection
	links   []link.Link
	iter    *ebpf.Program     // nil if the kernel refused it
	owners  bool              // the socket owner hooks are attached
	reasons map[uint32]string // skb_drop_reason value -> name

	mu       sync.Mutex
	pods     map[uint32]string // netns inode -> pod
	subs     map[chan *Event]struct{}
	counters map[string]*Counters
	bootTime time.Time
}

// The programs, in groups loaded separately so that a kernel refusing the
// socket owner hooks or the iterator leaves the rest working.
var (
	eventPrograms = []string{"on_state", "on_retransmit", "on_send_reset", "on_receive_reset", "on_drop"}
	ownerPrograms = []string{
		"on_connect", "on_accept", "on_listen", "on_bind", "on_bind6", "on_udp_send", "on_udp6_send",
	}
)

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
	spec, err := loadTrace()
	if err != nil {
		return nil, err
	}
	// Set before the program groups copy spec, so that all see it.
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

// pidNamespace returns the inode of teletap's PID namespace. Socket owners
// are recorded with their PIDs in it, as teletap's /proc shows them: with
// hostPID that is the node's, which in kind (nodes are containers) is not the
// root namespace.
func pidNamespace() (uint32, error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/pid", &st); err != nil {
		return 0, err
	}
	return uint32(st.Ino), nil
}

// load loads the named programs, sharing t's maps, and if attach is set
// attaches them. On an error nothing of them stays loaded.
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

// Close detaches the programs.
func (t *Tracer) Close() {
	for _, l := range t.links {
		l.Close()
	}
	for _, c := range t.colls {
		c.Close()
	}
	t.maps.Close()
}

// Owners tells whether socket owners are traced.
func (t *Tracer) Owners() bool { return t.owners }

// scanSockets records the owners of the sockets open in the watched netns,
// for those set up before they were watched. The hooks' newer records stay.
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

// runIter runs an iterator program to the end and returns how many bytes it
// wrote.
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

// Netns is the network namespace of process pid as the BPF programs see
// it: its inode.
func Netns(pid int) (uint32, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/ns/net", pid), &st); err != nil {
		return 0, err
	}
	return uint32(st.Ino), nil
}

// Watch sets the network namespaces to trace: those of the local pods. When
// it adds some, at startup or for pods not seen before, it records the owners
// of the sockets already open in them.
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

// WatchPod adds a single pod's network namespace to the watched BPF map
// immediately (called synchronously from NRI RunPodSandbox so /events and
// /counters capture the pod's very first connections). The sandbox has just
// started, so there are no sockets yet whose owners need to be scanned.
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

// Run reads events from the ring buffer until the Tracer is closed.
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

// Owner is the process that owned a socket when its connection started
// (TCP connect or accept, a UDP datagram sent) or when it was bound for
// receiving (TCP listen, UDP bind), or, for sockets set up before their pod
// was watched (before teletap started), a process holding it then. A socket
// opened and closed while teletap wasn't running is not known, and of a
// socket shared by processes only one is.
type Owner struct {
	PID      int // in teletap's PID namespace (the node's, with hostPID)
	Comm     string
	CgroupID uint64 // cgroup v2 ID: the inode of the cgroup's directory
}

// Owner returns the owner of the socket in network namespace netns (see
// Netns) connected from local to remote, or else of the socket listening or
// bound on local's port (on local's address or all addresses).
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

// ownerKey is the map key: IPv4 as IPv4-mapped IPv6, a zero remote as all
// zeros.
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
