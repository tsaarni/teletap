package inject

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/sysnames"
)

// tracer is shared by the tests: a second Tracer would take the stops of the first one's tracees.
var (
	tracer  *Tracer
	eventMu sync.Mutex
	onEvent func(Event)
)

func TestMain(m *testing.M) {
	if os.Getenv("INJECT_TEST_CHILD") == "1" {
		child()
		return
	}
	tracer = New(func(e Event) {
		eventMu.Lock()
		defer eventMu.Unlock()
		if onEvent != nil {
			onEvent(e)
		}
	})
	code := m.Run()
	tracer.Close()
	os.Exit(code)
}

// child runs the commands read from stdin, printing one result line for each.
func child() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		cmd, arg, _ := strings.Cut(sc.Text(), " ")
		var err error
		switch cmd {
		case "open":
			var fd int
			if fd, err = unix.Open(arg, unix.O_RDONLY, 0); err == nil {
				unix.Close(fd)
			}
		case "read":
			var fd int
			if fd, err = unix.Open(arg, unix.O_RDONLY, 0); err == nil {
				_, err = unix.Read(fd, make([]byte, 16))
				unix.Close(fd)
			}
		case "cd":
			err = unix.Chdir(arg)
		case "run":
			err = exec.Command("sh", "-c", arg).Run()
		}
		var errno unix.Errno
		var exit *exec.ExitError
		switch {
		case err == nil:
			fmt.Println("ok")
		case errors.As(err, &errno):
			fmt.Println(unix.ErrnoName(errno))
		case errors.As(err, &exit):
			fmt.Println("exit", exit.ExitCode())
		default:
			fmt.Println(err)
		}
	}
}

type childProc struct {
	pid int
	in  io.Writer
	out *bufio.Scanner
}

func startChild(t *testing.T) *childProc {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "INJECT_TEST_CHILD=1")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The tracer's wait4 reaps the child, so cmd.Wait is not used.
	t.Cleanup(func() { cmd.Process.Kill() })
	return &childProc{pid: cmd.Process.Pid, in: in, out: bufio.NewScanner(out)}
}

func (c *childProc) ask(t *testing.T, line string) string {
	t.Helper()
	fmt.Fprintln(c.in, line)
	if !c.out.Scan() {
		t.Fatalf("%s: child gone", line)
	}
	return c.out.Text()
}

// until asks line until the answer is want, for 2 s.
func (c *childProc) until(t *testing.T, line, want string) {
	t.Helper()
	var got string
	for range 100 {
		if got = c.ask(t, line); got == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s = %s, want %s", line, got, want)
}

func nr(t *testing.T, name string) uint32 {
	n, ok := sysnames.SyscallNumber(name)
	if !ok {
		t.Fatalf("no syscall %s", name)
	}
	return n
}

func TestTracer(t *testing.T) {
	c := startChild(t)
	var injected []Event
	setOnEvent(func(e Event) { injected = append(injected, e) })
	tr := tracer
	defer tr.Set(nil, nil)

	openat := map[uint32]bool{nr(t, "openat"): true}
	rules := []*Rule{
		{ID: 1, Fault: "deny", Syscalls: openat, Paths: []string{"/etc/hostname"}, Errno: uint32(unix.EACCES), Pct: 100},
		{ID: 2, Fault: "slow", Syscalls: openat, Paths: []string{"/etc/host*"}, Delay: 300 * time.Millisecond, Pct: 100},
		{ID: 3, Fault: "eio", Syscalls: map[uint32]bool{nr(t, "read"): true}, Paths: []string{"/etc/passwd"}, Errno: uint32(unix.EIO), Pct: 100},
	}
	tr.Set(rules, map[int]Target{c.pid: {Pod: "ns/pod", Container: "app", Rules: rules}})
	if st := tr.Status(); len(st) > 0 && st[0].Error != "" {
		t.Skip("cannot trace:", st[0].Error)
	}

	c.until(t, "open /etc/hostname", "EACCES")
	if got := c.ask(t, "open /etc/passwd"); got != "ok" {
		t.Errorf("open /etc/passwd = %s, want ok", got)
	}
	if got := c.ask(t, "read /etc/passwd"); got != "EIO" {
		t.Errorf("read /etc/passwd = %s, want EIO", got)
	}
	start := time.Now()
	if got := c.ask(t, "open /etc/hosts"); got != "ok" || time.Since(start) < 300*time.Millisecond {
		t.Errorf("open /etc/hosts = %s in %v, want ok after 300ms", got, time.Since(start))
	}
	if got := c.ask(t, "cd /etc"); got != "ok" {
		t.Fatalf("cd /etc = %s", got)
	}
	if got := c.ask(t, "open hostname"); got != "EACCES" {
		t.Errorf("open hostname in /etc = %s, want EACCES", got)
	}
	// The shell and cat are children of the traced process: they are traced from their start.
	if got := c.ask(t, "run cat /etc/hostname >/dev/null 2>&1"); got != "exit 1" {
		t.Errorf("cat /etc/hostname = %s, want exit 1", got)
	}

	st := tr.Status()
	ended := slices.IndexFunc(st, func(p Process) bool { return p.Ended && p.Command == "cat" && p.Rule == 1 })
	if ended < 0 || st[ended].Failed != 1 {
		t.Errorf("no ended cat with one failed call in %+v", st)
	}
	if slices.ContainsFunc(st, func(p Process) bool { return p.Ended && p.Failed == 0 && p.Delayed == 0 }) {
		t.Errorf("ended processes without calls kept in %+v", st)
	}
	main := slices.IndexFunc(st, func(p Process) bool { return p.PID == c.pid && p.Rule == 2 })
	if main < 0 || st[main].Delayed == 0 || st[main].Pod != "ns/pod" {
		t.Errorf("no delayed calls of the child in %+v", st)
	}
	eventMu.Lock()
	if len(injected) == 0 || injected[0].Kind != Failed || injected[0].Fault != "deny" || injected[0].Syscall != nr(t, "openat") ||
		injected[0].Errno != uint32(unix.EACCES) || injected[0].PID != c.pid {
		t.Errorf("injections = %+v", injected)
	}
	eventMu.Unlock()

	tr.Set(rules, nil)
	c.until(t, "open hostname", "ok")
	if got := c.ask(t, "read /etc/passwd"); got != "ok" {
		t.Errorf("read /etc/passwd after detach = %s, want ok", got)
	}
}

func setOnEvent(f func(Event)) {
	eventMu.Lock()
	onEvent = f
	eventMu.Unlock()
}

func TestHoldAndCount(t *testing.T) {
	c := startChild(t)
	events := make(chan Event, 16)
	setOnEvent(func(e Event) { events <- e })
	defer setOnEvent(nil)
	tr := tracer
	defer tr.Set(nil, nil)

	openat := map[uint32]bool{nr(t, "openat"): true}
	deny := []*Rule{{ID: 20, Fault: "once", Syscalls: openat, Paths: []string{"/etc/hostname"}, Errno: uint32(unix.EACCES), Pct: 100, Count: 1}}
	tr.Set(deny, map[int]Target{c.pid: {Rules: deny}})
	if st := tr.Status(); len(st) > 0 && st[0].Error != "" {
		t.Skip("cannot trace:", st[0].Error)
	}
	c.until(t, "open /etc/hostname", "EACCES")
	if got := c.ask(t, "open /etc/hostname"); got != "ok" {
		t.Errorf("second open /etc/hostname = %s, want ok after count 1", got)
	}
	<-events

	hold := []*Rule{{ID: 21, Fault: "hold", Syscalls: openat, Paths: []string{"/etc/hostname"}, Hold: true, Pct: 100}}
	tr.Set(hold, map[int]Target{c.pid: {Rules: hold}})
	answer := make(chan string, 1)
	go func() { answer <- c.ask(t, "open /etc/hostname") }()
	var held Event
	select {
	case held = <-events:
	case <-time.After(5 * time.Second):
		t.Fatal("no held event")
	}
	if held.Kind != Held || held.Fault != "hold" || held.Path != "/etc/hostname" || held.PID != c.pid {
		t.Errorf("held event = %+v", held)
	}
	time.Sleep(200 * time.Millisecond)
	select {
	case got := <-answer:
		t.Fatalf("held open returned %s", got)
	default:
	}
	st := tr.Status()
	if len(st) != 1 || st[0].Held != 1 || !slices.Equal(st[0].Holding, []int{held.TID}) {
		t.Errorf("status = %+v, want one held call by tid %d", st, held.TID)
	}

	// The rule goes and the process stays traced: the held call runs.
	tr.Set(nil, map[int]Target{c.pid: {}})
	if got := <-answer; got != "ok" {
		t.Errorf("released open = %s, want ok", got)
	}
	resumed := <-events
	if resumed.Kind != Resumed || resumed.TID != held.TID || resumed.Duration < 200*time.Millisecond {
		t.Errorf("resumed event = %+v", resumed)
	}
}

func TestHasFileArg(t *testing.T) {
	if !HasFileArg(nr(t, "fsync")) || !HasFileArg(nr(t, "openat")) || HasFileArg(nr(t, "connect")) {
		t.Error("HasFileArg is wrong")
	}
}

// TestRemoveDelayedFailure checks that a call delayed by a rule that also fails it runs normally when
// the rule goes during the delay.
func TestRemoveDelayedFailure(t *testing.T) {
	c := startChild(t)
	tr := tracer
	defer tr.Set(nil, nil)

	openat := map[uint32]bool{nr(t, "openat"): true}
	slowFail := func(id uint32) []*Rule {
		return []*Rule{{
			ID: id, Fault: "slow-eio", Syscalls: openat, Paths: []string{"/etc/hostname"},
			Delay: time.Hour, Errno: uint32(unix.EIO), Pct: 100,
		}}
	}
	delayed := func(id uint32) {
		t.Helper()
		for range 250 {
			if st := tr.Status(); len(st) > 0 && st[0].Error != "" {
				t.Skip("cannot trace:", st[0].Error)
			} else if slices.ContainsFunc(st, func(p Process) bool { return p.Rule == id && p.Delayed == 1 }) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("open not delayed by rule %d", id)
	}

	for i, tc := range []struct {
		name  string
		procs map[int]Target
	}{
		{"process still traced", map[int]Target{c.pid: {}}},
		{"process detached", nil},
	} {
		id := uint32(30 + i)
		rules := slowFail(id)
		tr.Set(rules, map[int]Target{c.pid: {Rules: rules}})
		answer := make(chan string, 1)
		go func() { answer <- c.ask(t, "open /etc/hostname") }()
		delayed(id)
		tr.Set(nil, tc.procs)
		select {
		case got := <-answer:
			if got != "ok" {
				t.Errorf("%s: open = %s, want ok", tc.name, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: open still delayed", tc.name)
		}
	}
}
