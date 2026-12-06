package fault

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tsaarni/teletap/internal/pods"
)

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	s, err := readCgroupFile(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSyncCgroups(t *testing.T) {
	root := t.TempDir()
	cgroupRoot = root
	t.Cleanup(func() { cgroupRoot = "/sys/fs/cgroup" })
	app := filepath.Join(root, "pod1", "app")
	side := filepath.Join(root, "pod1", "side")
	for _, d := range []string{app, side} {
		writeFile(t, filepath.Join(d, "cpu.max"), "max 100000\n")
		writeFile(t, filepath.Join(d, "cgroup.freeze"), "0\n")
		writeFile(t, filepath.Join(d, "cgroup.events"), "populated 1\nfrozen 0\n")
	}
	p := &pods.Pod{Namespace: "demo", Name: "p", Sandbox: "sb", Containers: []pods.Container{
		{Name: "app", PID: 10, Cgroup: "/pod1/app"},
		{Name: "side", PID: 11, Cgroup: "/pod1/side"},
		{Name: "stopped"},
	}}
	local := map[string]*pods.Pod{"sb": p}
	entry := func(name string, c *Cgroup, containers ...string) *faultEntry {
		return &faultEntry{spec: Spec{Name: name, Containers: containers, Action: Action{Cgroup: c}}}
	}
	wants := func(es ...*faultEntry) []cgroupWant {
		var out []cgroupWant
		for _, e := range es {
			w, err := cgroupWants(e, []install{{pod: p}}, local)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, w...)
		}
		return out
	}
	m := New(nil, nil)

	slow := entry("slow", &Cgroup{CPUMaxCores: 0.25}, "app")
	stop := entry("stop", &Cgroup{Freeze: true, CPUMaxCores: 1})
	ins, errs := m.syncCgroups(wants(slow, stop))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := readFile(t, filepath.Join(app, "cpu.max")); got != "25000 100000" {
		t.Errorf("app cpu.max = %q", got)
	}
	if got := readFile(t, filepath.Join(side, "cpu.max")); got != "100000 100000" {
		t.Errorf("side cpu.max = %q", got)
	}
	for _, d := range []string{app, side} {
		if got := readFile(t, filepath.Join(d, "cgroup.freeze")); got != "1" {
			t.Errorf("%s cgroup.freeze = %q", d, got)
		}
	}
	want := CgroupInstall{Pod: "demo/p", Container: "app", File: "cpu.max", Value: "25000 100000", Original: "max 100000"}
	if !slices.Contains(ins["slow"], want) {
		t.Errorf("slow installs %+v", ins["slow"])
	}
	held := CgroupInstall{Pod: "demo/p", Container: "app", File: "cpu.max", HeldBy: "slow"}
	if !slices.Contains(ins["stop"], held) {
		t.Errorf("stop installs %+v", ins["stop"])
	}

	// Something else changes the file: it is written again and reported.
	writeFile(t, filepath.Join(app, "cpu.max"), "50000 100000\n")
	ins, _ = m.syncCgroups(wants(slow, stop))
	if got := readFile(t, filepath.Join(app, "cpu.max")); got != "25000 100000" {
		t.Errorf("app cpu.max after overwrite = %q", got)
	}
	if i := slices.IndexFunc(ins["slow"], func(in CgroupInstall) bool { return in.File == "cpu.max" }); i < 0 || !ins["slow"][i].Overwritten {
		t.Errorf("slow installs after overwrite %+v", ins["slow"])
	}

	// The first fault goes: the second one takes the file, which keeps the original from before both.
	m.syncCgroups(wants(stop))
	if got := readFile(t, filepath.Join(app, "cpu.max")); got != "100000 100000" {
		t.Errorf("app cpu.max after slow removed = %q", got)
	}
	m.syncCgroups(nil)
	for _, d := range []string{app, side} {
		if got := readFile(t, filepath.Join(d, "cpu.max")); got != "max 100000" {
			t.Errorf("%s cpu.max restored = %q", d, got)
		}
		if got := readFile(t, filepath.Join(d, "cgroup.freeze")); got != "0" {
			t.Errorf("%s cgroup.freeze restored = %q", d, got)
		}
	}
	if len(m.cgroups) != 0 {
		t.Errorf("cgroup state left: %v", m.cgroups)
	}

	// A file missing from a live cgroup, as for a disabled controller, is an error.
	_, errs = m.syncCgroups(wants(entry("high", &Cgroup{MemoryHighBytes: 1000})))
	if len(errs["high"]) != 2 {
		t.Errorf("errors for missing memory.high: %v", errs)
	}
	m.syncCgroups(nil)

	// A cgroup that is gone is dropped without error.
	m.syncCgroups(wants(slow))
	if err := os.RemoveAll(app); err != nil {
		t.Fatal(err)
	}
	if _, errs := m.syncCgroups(wants(slow)); len(errs) > 0 {
		t.Errorf("errors for a gone cgroup: %v", errs)
	}
	m.syncCgroups(nil)
	if len(m.cgroups) != 0 {
		t.Errorf("cgroup state left after removal: %v", m.cgroups)
	}
}

func TestIOMaxRestore(t *testing.T) {
	got := ioMaxRestore("8:0 rbps=100 wbps=max riops=max wiops=max\n", []string{"8:0 rbps=5", "8:16 rbps=5"})
	want := []string{"8:0 rbps=100 wbps=max riops=max wiops=max", "8:16 rbps=max wbps=max riops=max wiops=max"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
