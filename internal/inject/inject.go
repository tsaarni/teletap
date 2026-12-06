// Package inject fails, delays and holds syscalls of running processes, as syscall faults do, by tracing
// them with ptrace.
package inject

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/resource"
)

// maxEnded is how many ended processes are kept per rule, with their counts. Processes the rule never
// acted on are not kept.
const maxEnded = 100

// Rule is a syscall fault as applied to processes. The first rule of a Target that matches a call takes
// it. A new ID restarts the counts.
type Rule struct {
	ID    uint32
	Fault string
	// Processes are command patterns. Empty matches all.
	Processes []string
	Syscalls  map[uint32]bool
	// Paths are file patterns. Empty matches every call.
	Paths []string
	// Errno is the error the call fails with, 0 to let it run.
	Errno uint32
	Delay time.Duration
	// Hold keeps the thread at the call's entry until the rule goes.
	Hold bool
	// Pct is the share of matching calls acted on, 1 to 100.
	Pct int
	// Count is how many calls the rule acts on, 0 for all.
	Count uint64
}

// Target is a process to trace: its container and the rules of the container, in order.
type Target struct {
	Pod, Container string
	Rules          []*Rule
}

// EventKind is what a rule did to a call.
type EventKind int

const (
	// Failed is a call failed with the rule's Errno.
	Failed EventKind = iota
	// Held is a thread held at a call by a Hold rule.
	Held
	// Resumed is a held thread let go into its call, after Duration.
	Resumed
)

// Event is something a rule did to a call of a traced thread.
type Event struct {
	Kind                    EventKind
	Pod, Container, Command string
	PID, TID                int
	Syscall, Errno          uint32
	// Path is the file of the call, for Held and Resumed. Empty if the call names none.
	Path     string
	Fault    string
	Duration time.Duration
}

// Process is a process a rule applies to, with the calls it failed and delayed there.
type Process struct {
	Rule           uint32
	Pod, Container string
	PID            int
	Command        string
	Failed         uint64
	Delayed        uint64
	Held           uint64
	// Holding are the threads held now.
	Holding []int
	Ended   bool
	// Error says why the process could not be traced.
	Error string
}

// Tracer traces the processes given to Set from one locked OS thread, as ptrace needs. Use one per
// process: it waits for any child, so it takes another's stops.
type Tracer struct {
	onEvent func(Event)
	start   sync.Once
	running atomic.Bool
	cmds    chan func()
	waits   chan waitEvent
	wake    chan struct{}

	// Used on the ptrace thread only.
	self    int
	procs   map[int]*process
	threads map[int]*thread
	// held are the threads held at a syscall entry for a delay or a hold.
	held map[int]*thread
	// used counts the calls each rule acted on, for Rule.Count.
	used map[uint32]uint64
	// orphans are stops of new processes that came before the fork event of their parent.
	orphans map[int]unix.WaitStatus
	ended   map[uint32][]Process
}

type waitEvent struct {
	tid    int
	status unix.WaitStatus
}

type process struct {
	pid     int
	target  Target
	command string
	// active are the target's rules whose Processes match the command.
	active  []*Rule
	threads map[int]*thread
	counts  map[uint32]*counts
	err     string
	// listed is set once Set lists the process. A new child of a traced process is not listed yet.
	listed    bool
	detaching bool
}

type counts struct{ failed, delayed, held uint64 }

type thread struct {
	tid  int
	proc *process
	// rule took the current syscall nr at its entry, until its exit.
	rule *Rule
	nr   uint32
	// heldAt is when the thread was held at the entry, path the call's file. Zero when not held.
	heldAt time.Time
	path   string
	// resumeAt is when a thread held for a delay goes on. Zero when not held or held by a Hold rule.
	resumeAt  time.Time
	detaching bool
}

// New returns a Tracer. onEvent is called on each call failed, and each thread held and resumed, by a rule;
// it must not block.
func New(onEvent func(Event)) *Tracer {
	return &Tracer{
		onEvent: onEvent,
		cmds:    make(chan func()),
		waits:   make(chan waitEvent, 256),
		wake:    make(chan struct{}, 1),
		self:    os.Getpid(),
		procs:   map[int]*process{},
		threads: map[int]*thread{},
		held:    map[int]*thread{},
		used:    map[uint32]uint64{},
		orphans: map[int]unix.WaitStatus{},
		ended:   map[uint32][]Process{},
	}
}

// Set traces procs, by PID, and detaches from the others but new children of traced processes whose
// rules are in use. Threads held by other rules run their calls.
func (t *Tracer) Set(rules []*Rule, procs map[int]Target) {
	if len(procs) == 0 && len(rules) == 0 && !t.started() {
		return
	}
	t.do(func() { t.set(rules, procs) })
}

// Status returns the processes of every rule in use, ended ones included, by pod, container and PID.
func (t *Tracer) Status() []Process {
	if !t.started() {
		return nil
	}
	var out []Process
	t.do(func() { out = t.status() })
	return out
}

// Close detaches from all processes. A held thread runs its syscall at once.
func (t *Tracer) Close() {
	if !t.started() {
		return
	}
	t.do(func() {
		t.set(nil, nil)
		for tid := range t.orphans {
			if err := detach(tid, 0); err != nil && !errors.Is(err, unix.ESRCH) {
				slog.Warn("syscall faults: detach", "tid", tid, "err", err)
			}
		}
		clear(t.orphans)
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		t.do(func() { n = len(t.threads) })
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	slog.Warn("syscall faults: threads still traced at close")
}

func (t *Tracer) started() bool { return t.running.Load() }

// do runs f on the ptrace thread and waits for it.
func (t *Tracer) do(f func()) {
	t.start.Do(func() {
		t.running.Store(true)
		go t.run()
		go t.wait()
	})
	done := make(chan struct{})
	t.cmds <- func() { f(); close(done) }
	<-done
}

func (t *Tracer) run() {
	// Never unlocked: the thread is the tracer of every tracee.
	runtime.LockOSThread()
	timer := time.NewTimer(time.Hour)
	for {
		select {
		case f := <-t.cmds:
			f()
		case w := <-t.waits:
			t.handle(w.tid, w.status)
		case <-timer.C:
			t.releaseDue()
		}
		next := time.Hour
		for _, th := range t.held {
			if !th.resumeAt.IsZero() {
				next = min(next, time.Until(th.resumeAt))
			}
		}
		timer.Reset(max(next, 0))
	}
}

// wait reports the stops and exits of the tracees. wait4(-1) also reaps other children of teletap: it
// starts none.
func (t *Tracer) wait() {
	for {
		var ws unix.WaitStatus
		tid, err := unix.Wait4(-1, &ws, unix.WALL, nil)
		switch {
		case err == nil:
			t.waits <- waitEvent{tid, ws}
		case errors.Is(err, unix.ECHILD):
			<-t.wake
		case errors.Is(err, unix.EINTR):
		default:
			slog.Warn("syscall faults: wait4", "err", err)
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (t *Tracer) set(rules []*Rule, procs map[int]Target) {
	live := map[uint32]*Rule{}
	for _, r := range rules {
		live[r.ID] = r
	}
	for id := range t.ended {
		if live[id] == nil {
			delete(t.ended, id)
		}
	}
	for id := range t.used {
		if live[id] == nil {
			delete(t.used, id)
		}
	}
	for _, th := range t.held {
		if live[th.rule.ID] == nil {
			t.letRun(th)
		}
	}
	for pid, p := range t.procs {
		for id := range p.counts {
			if live[id] == nil {
				delete(p.counts, id)
			}
		}
		if _, ok := procs[pid]; ok || p.detaching {
			continue
		}
		if !p.listed && p.refresh(live) {
			continue
		}
		t.detachProcess(p)
	}
	for pid, tg := range procs {
		p := t.procs[pid]
		if p == nil {
			p = &process{pid: pid, threads: map[int]*thread{}, counts: map[uint32]*counts{}}
			t.procs[pid] = p
		} else if p.detaching {
			// It is attached again once all its threads are detached.
			continue
		}
		p.target, p.listed = tg, true
		if len(p.threads) == 0 {
			t.attach(p)
			continue
		}
		p.setActive()
	}
}

// refresh points an unlisted process at the rules of the same IDs in live, and reports whether all are.
func (p *process) refresh(live map[uint32]*Rule) bool {
	rules := make([]*Rule, len(p.target.Rules))
	for i, r := range p.target.Rules {
		if rules[i] = live[r.ID]; rules[i] == nil {
			return false
		}
	}
	p.target.Rules = rules
	p.setActive()
	return true
}

func (p *process) setActive() {
	p.active = p.active[:0]
	for _, r := range p.target.Rules {
		if len(r.Processes) == 0 || resource.MatchAny(r.Processes, p.command) {
			p.active = append(p.active, r)
		}
	}
}

// attach seizes every thread of the process and interrupts it, so that its next stop starts syscall
// tracing. Threads created meanwhile are found by listing the threads again.
func (t *Tracer) attach(p *process) {
	p.err = ""
	p.command = readComm(p.pid)
	p.setActive()
	seen := map[int]bool{}
	for range 10 {
		tids, err := listThreads(p.pid)
		if err != nil {
			if len(p.threads) == 0 {
				delete(t.procs, p.pid)
			}
			return
		}
		added := false
		for _, tid := range tids {
			if seen[tid] || t.threads[tid] != nil {
				continue
			}
			seen[tid], added = true, true
			err := seize(tid)
			switch {
			case err == nil:
				t.addThread(p, tid)
				interrupt(tid)
			case errors.Is(err, unix.ESRCH):
			case tracerOf(tid) == t.self:
				// A thread created by a seized thread: it is traced already and its stop is on the way.
				t.addThread(p, tid)
			default:
				p.err = attachError(tid, err)
				slog.Warn("syscall faults: cannot trace process", "pid", p.pid, "err", p.err)
				if len(p.threads) > 0 {
					// Set attaches again once the seized threads are detached.
					t.detachProcess(p)
				}
				return
			}
		}
		if !added {
			break
		}
	}
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *Tracer) addThread(p *process, tid int) *thread {
	th := &thread{tid: tid, proc: p, detaching: p.detaching}
	t.threads[tid] = th
	p.threads[tid] = th
	return th
}

// handle acts on a stop or exit of a tracee and resumes it, or holds it for a delay.
func (t *Tracer) handle(tid int, ws unix.WaitStatus) {
	th := t.threads[tid]
	if th == nil {
		if !ws.Stopped() {
			delete(t.orphans, tid)
			return
		}
		tgid := readTgid(tid)
		p := t.procs[tgid]
		if p == nil || tgid == tid {
			t.orphans[tid] = ws
			return
		}
		th = t.addThread(p, tid)
	}
	if !ws.Stopped() {
		t.threadGone(th)
		return
	}
	sig := ws.StopSignal()
	event := int(ws>>16) & 0xff
	switch {
	case sig == unix.SIGTRAP|0x80:
		t.syscallStop(th)
	case event == unix.PTRACE_EVENT_STOP:
		switch {
		case th.detaching:
			t.detach(th, 0)
		case sig == unix.SIGSTOP || sig == unix.SIGTSTP || sig == unix.SIGTTIN || sig == unix.SIGTTOU:
			// A group-stop: stay stopped, but report the SIGCONT that ends it.
			if err := listen(tid); err != nil && !errors.Is(err, unix.ESRCH) {
				slog.Warn("syscall faults: listen", "tid", tid, "err", err)
			}
		default:
			t.resume(th, 0)
		}
	case event == unix.PTRACE_EVENT_CLONE || event == unix.PTRACE_EVENT_FORK || event == unix.PTRACE_EVENT_VFORK:
		if child, err := unix.PtraceGetEventMsg(tid); err == nil {
			t.adopt(th.proc, int(child))
		}
		t.next(th, 0)
	case event == unix.PTRACE_EVENT_EXEC:
		t.exec(th)
	case event != 0:
		t.next(th, 0)
	default:
		// A signal for the thread: pass it on.
		t.next(th, sig)
	}
}

// next resumes the thread, or detaches it if it is being detached.
func (t *Tracer) next(th *thread, sig unix.Signal) {
	if th.detaching {
		t.detach(th, sig)
		return
	}
	t.resume(th, sig)
}

func (t *Tracer) resume(th *thread, sig unix.Signal) {
	if err := unix.PtraceSyscall(th.tid, int(sig)); err != nil && !errors.Is(err, unix.ESRCH) {
		slog.Warn("syscall faults: resume", "tid", th.tid, "err", err)
	}
}

func (t *Tracer) detach(th *thread, sig unix.Signal) {
	if err := detach(th.tid, sig); err != nil && !errors.Is(err, unix.ESRCH) {
		slog.Warn("syscall faults: detach", "tid", th.tid, "err", err)
	}
	t.removeThread(th)
	if p := th.proc; len(p.threads) == 0 && t.procs[p.pid] == p {
		delete(t.procs, p.pid)
	}
}

func (t *Tracer) removeThread(th *thread) {
	delete(t.threads, th.tid)
	delete(t.held, th.tid)
	delete(th.proc.threads, th.tid)
}

// threadGone forgets an exited thread. When it was the last one, the process ended: its counts are kept
// for the rules that acted on it.
func (t *Tracer) threadGone(th *thread) {
	t.removeThread(th)
	p := th.proc
	if len(p.threads) > 0 || t.procs[p.pid] != p {
		return
	}
	delete(t.procs, p.pid)
	if p.detaching {
		return
	}
	for _, r := range p.active {
		row := p.row(r.ID)
		if row.Failed == 0 && row.Delayed == 0 && row.Held == 0 {
			continue
		}
		row.Ended = true
		rows := append(t.ended[r.ID], row)
		t.ended[r.ID] = rows[max(0, len(rows)-maxEnded):]
	}
}

// adopt starts following a new thread or process of p, traced by the kernel since its clone.
func (t *Tracer) adopt(parent *process, tid int) {
	if t.threads[tid] != nil {
		return
	}
	tgid := readTgid(tid)
	if tgid == 0 {
		// Gone already.
		return
	}
	p := parent
	if tgid != parent.pid {
		if p = t.procs[tgid]; p == nil {
			p = &process{
				pid: tgid, target: parent.target, command: parent.command, threads: map[int]*thread{},
				counts: map[uint32]*counts{}, detaching: parent.detaching,
			}
			p.setActive()
			t.procs[tgid] = p
		}
	}
	t.addThread(p, tid)
	if ws, ok := t.orphans[tid]; ok {
		delete(t.orphans, tid)
		t.handle(tid, ws)
	}
}

// exec follows a process that ran a program: the execve thread takes the PID and the others are gone. It
// stays traced if a rule matches its new command.
func (t *Tracer) exec(th *thread) {
	p := th.proc
	if old, err := unix.PtraceGetEventMsg(th.tid); err == nil && int(old) != th.tid {
		if o := t.threads[int(old)]; o != nil {
			// The leader's entry goes on as the thread that called execve.
			th.rule, th.nr = o.rule, o.nr
			t.removeThread(o)
		}
	}
	p.command = readComm(p.pid)
	p.setActive()
	if len(p.active) == 0 && !p.detaching {
		p.detaching = true
		for _, o := range p.threads {
			o.detaching = true
		}
	}
	t.next(th, 0)
}

// syscallStop decides at a syscall's entry whether a rule takes it, and at its exit sets the error.
func (t *Tracer) syscallStop(th *thread) {
	info, err := getSyscallInfo(th.tid)
	if err != nil {
		t.next(th, 0)
		return
	}
	switch info.Op {
	case syscallEntry:
		th.rule = nil
		if th.detaching {
			t.detach(th, 0)
			return
		}
		nr := uint32(info.Data[0])
		r, file := t.match(th, nr, info.Data[1:7])
		if r == nil || (r.Pct < 100 && rand.IntN(100) >= r.Pct) {
			t.resume(th, 0)
			return
		}
		t.used[r.ID]++
		th.rule, th.nr = r, nr
		switch {
		case r.Hold:
			if len(r.Paths) == 0 {
				file = filePath(th.tid, th.proc.pid, nr, info.Data[1:7])
			}
			th.proc.count(r.ID).held++
			th.heldAt, th.path = time.Now(), file
			t.held[th.tid] = th
			t.publish(Held, th, r, 0)
		case r.Delay > 0:
			th.proc.count(r.ID).delayed++
			th.heldAt, th.resumeAt = time.Now(), time.Now().Add(r.Delay)
			t.held[th.tid] = th
		default:
			t.release(th)
		}
	case syscallExit:
		r := th.rule
		th.rule = nil
		if r != nil && r.Errno != 0 {
			t.fail(th, r)
		}
		t.next(th, 0)
	default:
		t.next(th, 0)
	}
}

// match returns the first active rule of the thread's process that takes the syscall, or nil, and the
// call's file if a rule's Paths needed it.
func (t *Tracer) match(th *thread, nr uint32, args []uint64) (*Rule, string) {
	var file string
	resolved := false
	for _, r := range th.proc.active {
		if !r.Syscalls[nr] || (r.Count > 0 && t.used[r.ID] >= r.Count) {
			continue
		}
		if len(r.Paths) > 0 {
			if !resolved {
				file, resolved = filePath(th.tid, th.proc.pid, nr, args), true
			}
			if file == "" || !matchPath(r.Paths, file) {
				continue
			}
		}
		return r, file
	}
	return nil, ""
}

func matchPath(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { return resource.MatchPath(pat, p) })
}

// release lets a thread at a syscall entry go on: into the syscall, or past it if its rule fails it.
func (t *Tracer) release(th *thread) {
	t.unhold(th)
	if th.rule.Errno != 0 {
		if err := skipSyscall(th.tid); err != nil {
			slog.Warn("syscall faults: skip syscall", "tid", th.tid, "err", err)
			th.rule = nil
		}
	}
	t.resume(th, 0)
}

// letRun lets a held thread whose rule is gone run its syscall as if no rule matched: neither delayed
// nor failed.
func (t *Tracer) letRun(th *thread) {
	t.unhold(th)
	th.rule = nil
	t.resume(th, 0)
}

func (t *Tracer) releaseDue() {
	now := time.Now()
	for _, th := range t.held {
		if !th.resumeAt.IsZero() && !th.resumeAt.After(now) {
			t.release(th)
		}
	}
}

// unhold forgets that the thread is held. A thread held by a Hold rule is reported resumed.
func (t *Tracer) unhold(th *thread) {
	if t.held[th.tid] == nil {
		return
	}
	delete(t.held, th.tid)
	if th.rule.Hold {
		t.publish(Resumed, th, th.rule, time.Since(th.heldAt))
	}
	th.heldAt, th.resumeAt, th.path = time.Time{}, time.Time{}, ""
}

func (t *Tracer) publish(kind EventKind, th *thread, r *Rule, d time.Duration) {
	if t.onEvent == nil {
		return
	}
	p := th.proc
	t.onEvent(Event{
		Kind: kind, Pod: p.target.Pod, Container: p.target.Container, Command: p.command, PID: p.pid, TID: th.tid,
		Syscall: th.nr, Errno: r.Errno, Path: th.path, Fault: r.Fault, Duration: d,
	})
}

// fail sets the return value of a skipped syscall to its rule's error.
func (t *Tracer) fail(th *thread, r *Rule) {
	if err := setReturn(th.tid, -int64(r.Errno)); err != nil {
		slog.Warn("syscall faults: set return value", "tid", th.tid, "err", err)
		return
	}
	th.proc.count(r.ID).failed++
	t.publish(Failed, th, r, 0)
}

// detachProcess detaches every thread of p. A held thread is detached at once and runs its syscall;
// running ones are interrupted and detached at their next stop.
func (t *Tracer) detachProcess(p *process) {
	p.detaching = true
	for _, th := range p.threads {
		th.detaching = true
		if t.held[th.tid] != nil {
			t.unhold(th)
			th.rule = nil
			t.detach(th, 0)
			continue
		}
		interrupt(th.tid)
	}
	if len(p.threads) == 0 && t.procs[p.pid] == p {
		delete(t.procs, p.pid)
	}
}

// interrupt stops a running thread at once. A thread that is gone is not an error: its exit is reported.
func interrupt(tid int) {
	if err := unix.PtraceInterrupt(tid); err != nil && !errors.Is(err, unix.ESRCH) {
		slog.Warn("syscall faults: interrupt", "tid", tid, "err", err)
	}
}

func (p *process) count(id uint32) *counts {
	c := p.counts[id]
	if c == nil {
		c = &counts{}
		p.counts[id] = c
	}
	return c
}

func (p *process) row(id uint32) Process {
	row := Process{Rule: id, Pod: p.target.Pod, Container: p.target.Container, PID: p.pid, Command: p.command, Error: p.err}
	if c := p.counts[id]; c != nil {
		row.Failed, row.Delayed, row.Held = c.failed, c.delayed, c.held
	}
	for _, th := range p.threads {
		if !th.heldAt.IsZero() && th.rule.Hold && th.rule.ID == id {
			row.Holding = append(row.Holding, th.tid)
		}
	}
	slices.Sort(row.Holding)
	return row
}

func (t *Tracer) status() []Process {
	var out []Process
	for _, p := range t.procs {
		if p.detaching && p.err == "" {
			continue
		}
		for _, r := range p.active {
			out = append(out, p.row(r.ID))
		}
	}
	for _, rows := range t.ended {
		out = append(out, rows...)
	}
	slices.SortFunc(out, func(a, b Process) int {
		return cmp.Or(cmp.Compare(a.Pod, b.Pod), cmp.Compare(a.Container, b.Container), cmp.Compare(a.PID, b.PID),
			cmp.Compare(a.Rule, b.Rule))
	})
	return out
}

func listThreads(pid int) ([]int, error) {
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range ents {
		if tid, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, tid)
		}
	}
	return out, nil
}

func readComm(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}

// statusField returns a numeric field of /proc/<tid>/status, 0 if it cannot be read.
func statusField(tid int, name string) int {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), name+":"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

func readTgid(tid int) int { return statusField(tid, "Tgid") }
func tracerOf(tid int) int { return statusField(tid, "TracerPid") }

// attachError explains why a thread could not be seized, naming the tracer if another one has it.
func attachError(tid int, err error) string {
	if tracer := tracerOf(tid); tracer != 0 {
		return fmt.Sprintf("traced by %s pid %d already", readComm(tracer), tracer)
	}
	return "ptrace: " + err.Error()
}
