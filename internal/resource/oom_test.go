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
