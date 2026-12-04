package fault

import (
	"fmt"
	"testing"
	"time"

	"teletap/internal/pods"
)

// testManager has no pods (no NRI): reconcile stops after expiring faults,
// before installing anything.
func testManager() *Manager {
	return New(pods.NewResolver("node", nil), nil)
}

func delaySpec(name string, ms float64) Spec {
	return Spec{Name: name, Selection: pods.Selection{Pods: []string{"demo/app=a"}},
		Action: Action{Netem: &NetemSpec{DelayMs: ms}}}
}

func changes(ch chan Change) []string {
	var out []string
	for {
		select {
		case c := <-ch:
			out = append(out, c.Kind+" "+c.Fault.Name+": "+c.Fault.Summary())
		default:
			return out
		}
	}
}

func next(t *testing.T, ch chan Change) Change {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no change")
	}
	return Change{}
}

func TestSubscribe(t *testing.T) {
	m := testManager()
	m.Put(delaySpec("before", 10)) // before subscribing: not seen
	ch := m.Subscribe()
	defer m.Unsubscribe(ch)

	m.Put(delaySpec("slow", 50))
	m.Put(delaySpec("slow", 50)) // unchanged: no change
	m.Put(delaySpec("slow", 80))
	m.Delete("slow")
	m.Replace([]Spec{delaySpec("a", 1), delaySpec("b", 2)}) // removes "before"
	m.Clear()
	exp := delaySpec("short", 5)
	exp.TTLSec = 0.001
	m.Put(exp)
	time.Sleep(5 * time.Millisecond)
	m.mu.Lock()
	m.reconcile() // as Run does
	m.mu.Unlock()

	want := []string{
		"installed slow: netem delay 50ms; egress",
		"updated slow: netem delay 80ms; egress",
		"removed slow: netem delay 80ms; egress",
		"removed before: netem delay 10ms; egress",
		"installed a: netem delay 1ms; egress",
		"installed b: netem delay 2ms; egress",
		"removed a: netem delay 1ms; egress",
		"removed b: netem delay 2ms; egress",
		"installed short: netem delay 5ms; egress",
		"expired short: netem delay 5ms; egress",
	}
	if got := changes(ch); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}

	m.Unsubscribe(ch)
	m.Put(delaySpec("late", 1))
	if got := changes(ch); len(got) != 0 {
		t.Errorf("after unsubscribe: %q", got)
	}
}

// TestSubscribeSlow: a subscriber that doesn't read doesn't block the
// manager; it misses changes beyond its buffer.
func TestSubscribeSlow(t *testing.T) {
	m := testManager()
	ch := m.Subscribe()
	defer m.Unsubscribe(ch)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 500 {
			m.Put(delaySpec("f", float64(i+1)))
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Put blocked on a slow subscriber")
	}
	if n := len(ch); n != cap(ch) {
		t.Errorf("%d changes buffered, want %d", n, cap(ch))
	}
}

// TestChangePods: a change carries the pods affected before or after it.
func TestChangePods(t *testing.T) {
	m := testManager()
	ch := m.Subscribe()
	defer m.Unsubscribe(ch)
	if _, err := m.Put(delaySpec("slow", 50)); err != nil {
		t.Fatal(err)
	}
	if c := next(t, ch); c.Kind != "installed" {
		t.Fatalf("%+v", c)
	}
	m.mu.Lock()
	m.faults["slow"].status.Pods = []string{"demo/a"} // as a reconcile with pods would
	m.mu.Unlock()
	m.Delete("slow")
	if c := next(t, ch); c.Kind != "removed" || fmt.Sprint(c.Pods) != "[demo/a]" ||
		fmt.Sprint(c.Fault.Status.Pods) != "[demo/a]" {
		t.Errorf("%+v", c)
	}
}
