package resource

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOOMWatcher(t *testing.T) {
	dir := t.TempDir()
	cgroupRoot = dir
	t.Cleanup(func() { cgroupRoot = "/sys/fs/cgroup" })
	events := func(cgroup, kills string) {
		if err := os.WriteFile(filepath.Join(dir, cgroup, "memory.events"), []byte("oom 1\noom_kill "+kills+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "pod", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	events("pod", "1")
	events("pod/app", "1")

	kills := make(chan string, 10)
	w, err := NewOOMWatcher(func(pod, container string) { kills <- pod + "/" + container })
	if err != nil {
		t.Fatal(err)
	}
	go w.Run()
	if err := w.Add("id1", "demo/a", "app", "pod/app"); err != nil {
		t.Fatal(err)
	}
	wait := func(n int) {
		t.Helper()
		for range n {
			select {
			case k := <-kills:
				if k != "demo/a/app" {
					t.Errorf("kill in %s", k)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no kill reported")
			}
		}
	}

	// The kill before Add is not reported, the two after it are. The kernel counts them in the pod too.
	events("pod", "3")
	events("pod/app", "3")
	wait(2)

	// The container's cgroup is removed before its last kill is read: the pod's count has it.
	events("pod", "4")
	if err := os.RemoveAll(filepath.Join(dir, "pod", "app")); err != nil {
		t.Fatal(err)
	}
	wait(1)

	if n := w.Remove("id1"); n != 3 {
		t.Errorf("Remove = %d, want 3", n)
	}
	if len(kills) != 0 || len(w.byID) != 0 || len(w.byWD) != 0 || len(w.parents) != 0 {
		t.Errorf("after Remove: %d kills, %d %d %d entries", len(kills), len(w.byID), len(w.byWD), len(w.parents))
	}
}

// TestOOMWatcherSibling checks that a sibling does not take the kill of a container whose cgroup is gone.
func TestOOMWatcherSibling(t *testing.T) {
	dir := t.TempDir()
	cgroupRoot = dir
	t.Cleanup(func() { cgroupRoot = "/sys/fs/cgroup" })
	for _, cg := range []string{"pod", "pod/a", "pod/b"} {
		if err := os.MkdirAll(filepath.Join(dir, cg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, cg, "memory.events"), []byte("oom_kill 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var kills []string
	w, err := NewOOMWatcher(func(_, container string) { kills = append(kills, container) })
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"a", "b"} {
		if err := w.Add(c, "demo/p", c, "pod/"+c); err != nil {
			t.Fatal(err)
		}
	}

	// b is killed and its cgroup removed; a's memory.events changes for another reason.
	if err := os.WriteFile(filepath.Join(dir, "pod", "memory.events"), []byte("oom_kill 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "pod", "b")); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	n := w.check(w.byID["a"])
	w.mu.Unlock()
	if n != 0 {
		t.Errorf("check(a) = %d, want 0", n)
	}
	if got := w.Remove("b"); got != 1 || len(kills) != 1 || kills[0] != "b" {
		t.Errorf("Remove(b) = %d, kills %v", got, kills)
	}
}
