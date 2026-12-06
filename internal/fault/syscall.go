package fault

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/inject"
	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
	"github.com/tsaarni/teletap/internal/sysnames"
)

// Syscall fails or delays syscalls of the processes of a syscall fault. Paths narrow it to calls on
// those files. CallsPct 0 means 100.
type Syscall struct {
	Syscalls pods.StrList `json:"syscalls"`
	Paths    pods.StrList `json:"paths,omitempty"`
	Errno    string       `json:"errno,omitempty"`
	DelayMs  float64      `json:"delay_ms,omitempty"`
	CallsPct int          `json:"calls_pct,omitempty"`
}

// SyscallInstall is a process traced by a syscall fault, with the calls it failed and delayed there.
type SyscallInstall struct {
	Pod       string `json:"pod"`
	Container string `json:"container"`
	PID       int    `json:"pid"`
	Command   string `json:"command"`
	Failed    uint64 `json:"failed"`
	Delayed   uint64 `json:"delayed"`
	Ended     bool   `json:"ended,omitempty"`
	Error     string `json:"error,omitempty"`
}

func (s *Spec) validateSyscall() error {
	if len(s.Peers) > 0 || len(s.Ports) > 0 || s.Direction != "" || s.Match != nil {
		return errors.New("a syscall fault acts on processes: it takes no peers, ports, direction or match")
	}
	if err := resource.ValidatePatterns(s.Containers); err != nil {
		return fmt.Errorf("containers: %w", err)
	}
	if err := resource.ValidatePatterns(s.Processes); err != nil {
		return fmt.Errorf("processes: %w", err)
	}
	if err := s.Action.Syscall.validate(); err != nil {
		return fmt.Errorf("syscall: %w", err)
	}
	return nil
}

func (c *Syscall) validate() error {
	if len(c.Syscalls) == 0 {
		return errors.New("syscalls is required")
	}
	if c.Errno == "" && c.DelayMs == 0 {
		return errors.New("needs errno, delay_ms or both")
	}
	for _, name := range c.Syscalls {
		nr, ok := sysnames.SyscallNumber(name)
		if !ok {
			return fmt.Errorf("unknown syscall %q", name)
		}
		if len(c.Paths) > 0 && !inject.HasFileArg(nr) {
			return fmt.Errorf("paths: %s takes no path or file descriptor", name)
		}
	}
	for _, p := range c.Paths {
		if !path.IsAbs(p) {
			return fmt.Errorf("paths: %q is not absolute", p)
		}
		if err := resource.ValidatePatterns(strings.Split(p, "/")); err != nil {
			return fmt.Errorf("paths: %w", err)
		}
	}
	if c.Errno != "" {
		if _, ok := sysnames.ErrnoNumber(c.Errno); !ok {
			return fmt.Errorf("unknown errno %q", c.Errno)
		}
	}
	if math.IsNaN(c.DelayMs) || c.DelayMs < 0 {
		return errors.New("delay_ms must not be negative")
	}
	if c.CallsPct < 0 || c.CallsPct > 100 {
		return errors.New("calls_pct must be within 1..100")
	}
	return nil
}

func (c *Syscall) summary() string {
	var b strings.Builder
	b.WriteString(" " + strings.Join(c.Syscalls, ","))
	if c.DelayMs > 0 {
		fmt.Fprintf(&b, " delay %gms", c.DelayMs)
	}
	if c.Errno != "" {
		b.WriteString(" errno " + c.Errno)
	}
	if c.CallsPct > 0 && c.CallsPct < 100 {
		fmt.Fprintf(&b, " %d%% of calls", c.CallsPct)
	}
	if len(c.Paths) > 0 {
		b.WriteString(" on " + strings.Join(c.Paths, ","))
	}
	return b.String()
}

// rule returns the fault as the tracer applies it. The spec is valid.
func (e *faultEntry) rule() *inject.Rule {
	c := e.spec.Action.Syscall
	r := &inject.Rule{
		ID: e.id, Fault: e.spec.Name, Processes: e.spec.Processes, Syscalls: map[uint32]bool{}, Paths: c.Paths,
		Delay: time.Duration(c.DelayMs * float64(time.Millisecond)), Pct: c.CallsPct,
	}
	if r.Pct == 0 {
		r.Pct = 100
	}
	for _, name := range c.Syscalls {
		nr, _ := sysnames.SyscallNumber(name)
		r.Syscalls[nr] = true
	}
	if c.Errno != "" {
		r.Errno, _ = sysnames.ErrnoNumber(c.Errno)
	}
	return r
}

// syscallWant is a running container with the rules of the syscall faults on it, in fault order.
type syscallWant struct {
	pod, container, dir string
	rules               []*inject.Rule
}

// addSyscallWants adds r, the rule of the syscall fault e, to the running containers of its pods.
func addSyscallWants(want map[string]*syscallWant, r *inject.Rule, e *faultEntry, installs []install, local map[string]*pods.Pod) {
	for _, in := range installs {
		p := local[in.pod.Sandbox]
		if p == nil {
			continue
		}
		for _, c := range p.Containers {
			if c.PID == 0 || c.Cgroup == "" || (len(e.spec.Containers) > 0 && !resource.MatchAny(e.spec.Containers, c.Name)) {
				continue
			}
			dir := filepath.Join(cgroupRoot, c.Cgroup)
			w := want[dir]
			if w == nil {
				w = &syscallWant{pod: p.Ref(), container: c.Name, dir: dir}
				want[dir] = w
			}
			w.rules = append(w.rules, r)
		}
	}
}

// syscallTargets lists the processes of the wanted containers that a rule applies to. teletap itself is
// never traced.
func syscallTargets(want map[string]*syscallWant) map[int]inject.Target {
	out := map[int]inject.Target{}
	self := os.Getpid()
	for _, w := range want {
		for _, pid := range resource.CgroupPIDs(w.dir) {
			if pid == self {
				continue
			}
			b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
			if err != nil {
				continue
			}
			comm := strings.TrimSpace(string(b))
			for _, r := range w.rules {
				if len(r.Processes) == 0 || resource.MatchAny(r.Processes, comm) {
					out[pid] = inject.Target{Pod: w.pod, Container: w.container, Rules: w.rules}
					break
				}
			}
		}
	}
	return out
}

func syscallInstalls(all []inject.Process, id uint32) []SyscallInstall {
	out := []SyscallInstall{}
	for _, p := range all {
		if p.Rule == id {
			out = append(out, SyscallInstall{
				Pod: p.Pod, Container: p.Container, PID: p.PID, Command: p.Command,
				Failed: p.Failed, Delayed: p.Delayed, Ended: p.Ended, Error: p.Error,
			})
		}
	}
	return out
}

// injected publishes a call failed by a syscall fault as a syscall.error event.
func (m *Manager) injected(in inject.Injection) {
	if m.events == nil {
		return
	}
	m.events.Publish(&event.Event{
		Time: time.Now().UTC(), Pod: in.Pod, EventName: event.SyscallError, Container: in.Container,
		PID: in.PID, Command: in.Command, Syscall: sysnames.Syscall(in.Syscall), Errno: sysnames.Errno(in.Errno),
		FaultName: in.Fault,
	})
}
