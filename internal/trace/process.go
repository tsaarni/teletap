package trace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/pods"
)

const (
	procExec         = 1
	procExit         = 2
	procSyscallError = 3

	maxSyscall = 1024
	maxErrno   = 4095
)

// procPod is a pod watched for process events.
type procPod struct {
	sandbox  string
	ref      string
	cgroupID uint64
	names    *pods.CgroupNames
}

// kernelErrnos are the kernel's internal errnos that syscalls return when a signal interrupts them.
var kernelErrnos = map[uint32]string{
	512: "ERESTARTSYS", 513: "ERESTARTNOINTR", 514: "ERESTARTNOHAND", 516: "ERESTART_RESTARTBLOCK",
}

// noisyErrnos are left out of syscall.error unless asked for: they are part of normal operation.
var noisyErrnos = map[string]bool{
	"EAGAIN": true, "EINTR": true, "EINPROGRESS": true,
	"ERESTARTSYS": true, "ERESTARTNOINTR": true, "ERESTARTNOHAND": true, "ERESTART_RESTARTBLOCK": true,
}

func errnoName(n uint32) string {
	if s, ok := kernelErrnos[n]; ok {
		return s
	}
	if s := unix.ErrnoName(syscall.Errno(n)); s != "" {
		return s
	}
	return strconv.FormatUint(uint64(n), 10)
}

func syscallName(n uint32) string {
	if s, ok := syscallNames[n]; ok {
		return s
	}
	return strconv.FormatUint(uint64(n), 10)
}

// SyscallFilter selects syscall.error events by syscall and errno name. Without errnos it drops EAGAIN,
// EINTR, EINPROGRESS, ERESTART*, and futex ETIMEDOUT unless futex is listed.
type SyscallFilter struct {
	syscalls map[string]uint32
	errnos   map[string]uint32
}

// NewSyscallFilter checks the syscall and errno names of this architecture.
func NewSyscallFilter(syscalls, errnos []string) (*SyscallFilter, error) {
	f := &SyscallFilter{syscalls: map[string]uint32{}, errnos: map[string]uint32{}}
	for _, s := range syscalls {
		n, ok := lookupName(s, maxSyscall, syscallName)
		if !ok {
			return nil, fmt.Errorf("unknown syscall %q", s)
		}
		f.syscalls[s] = n
	}
	for _, s := range errnos {
		n, ok := lookupName(s, maxErrno+1, errnoName)
		if !ok {
			return nil, fmt.Errorf("unknown errno %q", s)
		}
		f.errnos[s] = n
	}
	return f, nil
}

func lookupName(s string, limit uint32, name func(uint32) string) (uint32, bool) {
	for n := range limit {
		if name(n) == s {
			return n, true
		}
	}
	return 0, false
}

// Keep reports whether the filter selects the syscall.error event e.
func (f *SyscallFilter) Keep(e *event.Event) bool {
	if _, ok := f.syscalls[e.Syscall]; len(f.syscalls) > 0 && !ok {
		return false
	}
	if e.Syscall == "futex" && e.Errno == "ETIMEDOUT" && !f.futexTimeouts() {
		return false
	}
	if len(f.errnos) > 0 {
		_, ok := f.errnos[e.Errno]
		return ok
	}
	return !noisyErrnos[e.Errno]
}

func (f *SyscallFilter) futexTimeouts() bool {
	_, futex := f.syscalls["futex"]
	_, timedOut := f.errnos["ETIMEDOUT"]
	return futex || timedOut
}

func (f *SyscallFilter) wantsSyscall(n uint32) bool {
	if len(f.syscalls) == 0 {
		return true
	}
	for _, v := range f.syscalls {
		if v == n {
			return true
		}
	}
	return false
}

func (f *SyscallFilter) wantsErrno(n uint32) bool {
	if len(f.errnos) == 0 {
		return !noisyErrnos[errnoName(n)]
	}
	for _, v := range f.errnos {
		if v == n {
			return true
		}
	}
	return false
}

// TraceSyscalls starts syscall.error events for f until stop is called. The kernel passes the union of
// the filters of all callers: use f.Keep on the events.
func (t *Tracer) TraceSyscalls(f *SyscallFilter) (stop func(), err error) {
	if t.sysExit == nil {
		return nil, fmt.Errorf("syscall tracing is unavailable: %s", t.sysErr)
	}
	t.sysMu.Lock()
	defer t.sysMu.Unlock()
	if t.sysLink == nil {
		l, err := link.AttachTracing(link.TracingOptions{Program: t.sysExit, AttachType: ebpf.AttachTraceRawTp})
		if err != nil {
			return nil, fmt.Errorf("attach syscall tracepoint: %w", err)
		}
		t.sysLink = l
	}
	t.sysFilters[f] = struct{}{}
	if err := t.syncSyscallFilters(); err != nil {
		delete(t.sysFilters, f)
		t.detachSyscalls()
		return nil, err
	}
	return func() {
		t.sysMu.Lock()
		defer t.sysMu.Unlock()
		delete(t.sysFilters, f)
		if err := t.syncSyscallFilters(); err != nil {
			slog.Warn("update syscall filter", "err", err)
		}
		t.detachSyscalls()
	}, nil
}

func (t *Tracer) detachSyscalls() {
	if len(t.sysFilters) == 0 && t.sysLink != nil {
		t.sysLink.Close()
		t.sysLink = nil
	}
}

// syncSyscallFilters writes the union of the filters to the BPF arrays, changed entries only.
func (t *Tracer) syncSyscallFilters() error {
	sync := func(m interface{ Put(key, value any) error }, have []bool, wants func(*SyscallFilter, uint32) bool) error {
		for n := range have {
			want := false
			for f := range t.sysFilters {
				if want = wants(f, uint32(n)); want {
					break
				}
			}
			if want == have[n] {
				continue
			}
			v := uint8(0)
			if want {
				v = 1
			}
			if err := m.Put(uint32(n), v); err != nil {
				return fmt.Errorf("update syscall filter: %w", err)
			}
			have[n] = want
		}
		return nil
	}
	if err := sync(t.maps.SyscallFilter, t.sysWanted, (*SyscallFilter).wantsSyscall); err != nil {
		return err
	}
	if err := sync(t.maps.ErrnoFilter, t.errnoWanted, (*SyscallFilter).wantsErrno); err != nil {
		return err
	}
	skip, _ := lookupName("futex", maxSyscall, syscallName)
	for f := range t.sysFilters {
		if f.futexTimeouts() {
			skip = 0
		}
	}
	if err := t.sysSkipFutex.Set(skip); err != nil {
		return fmt.Errorf("update futex filter: %w", err)
	}
	return nil
}

// watchProcesses sets the pods whose process events are reported. It replaces the previous set.
func (t *Tracer) watchProcesses(local []*pods.Pod) {
	if !t.procs {
		return
	}
	alive := map[string]bool{}
	for _, p := range local {
		alive[p.Sandbox] = true
		t.watchProcessPod(p)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, pp := range t.procPods {
		if !alive[pp.sandbox] {
			t.maps.PodCgroups.Delete(id)
			delete(t.procPods, id)
		}
	}
}

// watchProcessPod adds one pod to the pods whose process events are reported.
func (t *Tracer) watchProcessPod(p *pods.Pod) {
	if !t.procs || p.PID == 0 {
		return
	}
	t.mu.Lock()
	for _, pp := range t.procPods {
		if pp.sandbox == p.Sandbox {
			t.mu.Unlock()
			return
		}
	}
	t.mu.Unlock()
	rel, err := pods.PodCgroup(p.PID)
	if err != nil {
		slog.Debug("no process events, pod cgroup unknown", "pod", p.Ref(), "err", err)
		return
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup", rel), &st); err != nil {
		slog.Debug("no process events, pod cgroup unknown", "pod", p.Ref(), "err", err)
		return
	}
	sandbox := p.Sandbox
	containers := func() pods.ContainerSet { return t.containers(sandbox) }
	pp := &procPod{sandbox: sandbox, ref: p.Ref(), cgroupID: st.Ino, names: pods.NewCgroupNames(p.PID, containers)}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.procPods[st.Ino] = pp
	one := uint8(1)
	if err := t.maps.PodCgroups.Put(st.Ino, one); err != nil {
		slog.Warn("cannot watch pod processes", "pod", p.Ref(), "err", err)
	}
}

// processRecord publishes the event of one process ring buffer record. Exec records are longer: they
// start with the common header.
func (t *Tracer) processRecord(b []byte) {
	var raw traceExecRecord
	if binary.Read(bytes.NewReader(b), binary.LittleEndian, &raw.H) != nil {
		return
	}
	if raw.H.Type == procExec && binary.Read(bytes.NewReader(b), binary.LittleEndian, &raw) != nil {
		return
	}
	if e := t.decodeProcess(&raw); e != nil {
		t.events.Publish(e)
	}
}

// decodeProcess returns the event of a raw process event, or nil if it is in no known container.
func (t *Tracer) decodeProcess(r *traceExecRecord) *event.Event {
	h := &r.H
	t.mu.Lock()
	pp := t.procPods[h.PodCgroupId]
	var container string
	if pp != nil {
		container = pp.names.Name(h.CgroupId)
	}
	t.mu.Unlock()
	if pp == nil || container == "" || container == pods.PauseContainer {
		return nil
	}
	e := &event.Event{
		Time: t.bootTime.Add(time.Duration(h.Ts)), Pod: pp.ref, Container: container,
		PID: int(h.Pid), Command: comm(h.Comm),
	}
	switch h.Type {
	case procExec:
		e.EventName = event.ProcessExec
		e.ParentPID = int(h.ParentPid)
		e.Executable = cString(r.Filename[:])
		e.Args = splitArgs(int8Bytes(r.Args[:min(int(r.ArgsSize), len(r.Args))]))
	case procExit:
		e.EventName = event.ProcessExit
		e.ExitCode, e.Signal = exitStatus(h.Code)
	case procSyscallError:
		e.EventName = event.SyscallError
		e.Syscall, e.Errno = syscallName(h.Syscall), errnoName(h.Code)
	default:
		return nil
	}
	return e
}

// exitStatus returns the exit code or the signal name of a wait(2) status.
func exitStatus(status uint32) (*int, string) {
	sig := status & 0x7f
	if sig == 0 {
		return new(int((status >> 8) & 0xff)), ""
	}
	if name := unix.SignalName(syscall.Signal(sig)); name != "" {
		return nil, name
	}
	return nil, strconv.Itoa(int(sig))
}

// splitArgs splits the NUL-separated argument strings of a process.
func splitArgs(b []byte) []string {
	b = bytes.TrimSuffix(b, []byte{0})
	if len(b) == 0 {
		return nil
	}
	return strings.Split(string(b), "\x00")
}

// cString returns the NUL-terminated string at the start of b.
func cString(b []int8) string {
	raw := int8Bytes(b)
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	return string(raw)
}

func int8Bytes(b []int8) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = byte(c)
	}
	return out
}
