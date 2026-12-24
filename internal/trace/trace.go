// Package trace uses BPF to follow TCP events and socket owners in pod network namespaces, and process
// and syscall error events in pod cgroups.
package trace

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type event -type owner_key -type owner -type proc_record -type exec_record trace trace.c -- -I/tmp/bpf -O2 -g -Wall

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

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/netinfo"
	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/sysnames"
)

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
	maps       traceMaps
	colls      []*ebpf.Collection
	links      []link.Link
	iter       *ebpf.Program
	ownersErr  error
	procsErr   error
	reasons    map[uint32]string
	containers func(sandbox string) pods.ContainerSet

	mu       sync.Mutex
	pods     map[uint32]string
	procPods map[uint64]*procPod
	events   *event.Hub
	counters map[string]*Counters
	bootTime time.Time

	sysExit      *ebpf.Program
	sysSkipFutex *ebpf.Variable
	sysErr       error
	sysMu        sync.Mutex
	sysLink      link.Link
	sysFilters   map[*SyscallFilter]struct{}
	sysWanted    []bool
	errnoWanted  []bool
}

var (
	eventPrograms = []string{"on_state", "on_retransmit", "on_send_reset", "on_receive_reset", "on_drop"}
	ownerPrograms = []string{
		"on_connect", "on_accept", "on_listen", "on_bind", "on_bind6", "on_udp_send", "on_udp6_send",
	}
	processPrograms = []string{"on_exec", "on_exit"}
)

// New loads and attaches the BPF programs, to publish events to events. It fails without network
// tracing; owner, process and syscall tracing are optional. containers names a sandbox's containers.
func New(events *event.Hub, containers func(sandbox string) pods.ContainerSet) (*Tracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	t := &Tracer{
		containers:  containers,
		pods:        map[uint32]string{},
		procPods:    map[uint64]*procPod{},
		events:      events,
		counters:    map[string]*Counters{},
		sysFilters:  map[*SyscallFilter]struct{}{},
		sysWanted:   make([]bool, maxSyscall),
		errnoWanted: make([]bool, sysnames.MaxErrno+1),
	}
	spec, err := loadTrace()
	if err != nil {
		return nil, err
	}
	pidns, err := PIDNamespace()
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
		t.ownersErr = err
	}
	if _, err := t.load(spec, cache, processPrograms, true); err != nil {
		slog.Warn("BPF process tracing unavailable, no process events", "err", err)
		t.procsErr = err
	}
	if coll, err := t.load(spec, cache, []string{"on_sys_exit"}, false); err != nil {
		slog.Warn("BPF syscall tracing unavailable, no syscall.error events", "err", err)
		t.sysErr = err
	} else {
		t.sysExit, t.sysSkipFutex = coll.Programs["on_sys_exit"], coll.Variables["skip_futex_nr"]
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

// PIDNamespace returns the inode number of teletap's PID namespace, for BPF programs that report PIDs.
func PIDNamespace() (uint32, error) {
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
			"proc_events": t.maps.ProcEvents, "pod_cgroups": t.maps.PodCgroups,
			"syscall_filter": t.maps.SyscallFilter, "errno_filter": t.maps.ErrnoFilter,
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
	t.sysMu.Lock()
	if t.sysLink != nil {
		t.sysLink.Close()
		t.sysLink = nil
	}
	t.sysMu.Unlock()
	for _, l := range t.links {
		l.Close()
	}
	for _, c := range t.colls {
		c.Close()
	}
	t.maps.Close()
}

// OwnersError says why socket owners are not traced. Nil when they are.
func (t *Tracer) OwnersError() error { return t.ownersErr }

// ProcessError says why process events are not traced. Nil when they are.
func (t *Tracer) ProcessError() error { return t.procsErr }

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
		slog.Warn("no kernel BTF, drop reasons are shown as numbers", "err", err)
		return out
	}
	var enum *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &enum); err != nil {
		slog.Warn("no drop reasons in kernel BTF, they are shown as numbers", "err", err)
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
	t.watchProcesses(local)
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
	for ns, ref := range want {
		if _, ok := t.pods[ns]; ok {
			continue
		}
		if err := t.maps.Watched.Put(ns, one); err != nil {
			slog.Warn("cannot trace pod", "pod", ref, "err", err)
			// Left out of t.pods, so that the next Watch tries again.
			delete(want, ns)
			continue
		}
		added = true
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
	if p == nil || p.PID == 0 {
		return
	}
	t.watchProcessPod(p)
	if p.HostNetwork {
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
		if err := t.maps.Watched.Put(ns, one); err != nil {
			slog.Warn("cannot trace pod", "pod", p.Ref(), "err", err)
			return
		}
	}
	t.pods[ns] = p.Ref()
}

// Run reads events from the kernel until the Tracer is closed. Call it in its own goroutine.
func (t *Tracer) Run() {
	if t.procsErr == nil {
		go readRing(t.maps.ProcEvents, t.processRecord)
	}
	var raw traceEvent
	readRing(t.maps.Events, func(b []byte) {
		if binary.Read(bytes.NewReader(b), binary.LittleEndian, &raw) == nil {
			t.dispatch(t.decode(&raw))
		}
	})
}

// readRing calls fn with each record of a BPF ring buffer until the buffer is closed or a read fails.
func readRing(m *ebpf.Map, fn func([]byte)) {
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		slog.Error("ringbuf reader", "err", err)
		return
	}
	defer rd.Close()
	for {
		rec, err := rd.Read()
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil {
			slog.Error("ringbuf read, no more events", "err", err)
			return
		}
		fn(rec.RawSample)
	}
}

var eventNames = map[uint8]string{2: event.TCPRetransmit, 3: event.TCPResetSent, 4: event.TCPResetReceived, 5: event.SkbDrop}

func (t *Tracer) decode(r *traceEvent) *event.Event {
	e := &event.Event{Time: t.bootTime.Add(time.Duration(r.Ts)), SrcPort: r.Sport, DstPort: r.Dport}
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
		e.EventName, e.TCPOldState = event.TCPState, netinfo.TCPStates[uint8(r.OldState)]
		if r.OldState == 2 && r.NewState == 1 {
			e.EventName, e.TCPOldState = event.TCPConnect, ""
			e.DurationMs = float64(r.DurationNs) / 1e6
		}
	case 5:
		e.EventName, e.DropReason = event.SkbDrop, t.reasons[r.Reason]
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

func (t *Tracer) dispatch(e *event.Event) {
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
	case event.TCPConnect:
		c.Connects++
	case event.TCPRetransmit:
		c.Retransmits++
	case event.TCPResetSent:
		c.ResetsSent++
	case event.TCPResetReceived:
		c.ResetsReceived++
	case event.SkbDrop:
		c.Drops[e.DropReason]++
	}
	t.events.Publish(e)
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

func comm(b [16]int8) string { return cString(b[:]) }
