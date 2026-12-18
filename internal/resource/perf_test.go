package resource

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestPerfCPUs(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldDevices, oldOnline := pmuDevices, cpuOnline
	pmuDevices, cpuOnline = filepath.Join(dir, "devices"), filepath.Join(dir, "online")
	t.Cleanup(func() { pmuDevices, cpuOnline = oldDevices, oldOnline })

	write("online", "0-3\n")
	write("devices/cpu/type", "4\n")
	got, err := perfCPUs()
	if want := []perfCPU{{0, 0}, {1, 0}, {2, 0}, {3, 0}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("one PMU: %v, %v", got, err)
	}

	write("devices/cpu_core/type", "4\n")
	write("devices/cpu_core/cpus", "0-1\n")
	write("devices/cpu_atom/type", "10\n")
	write("devices/cpu_atom/cpus", "2-3\n")
	got, err = perfCPUs()
	if want := []perfCPU{{0, 4}, {1, 4}, {2, 10}, {3, 10}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("hybrid: %v, %v", got, err)
	}
}

func TestPerfStats(t *testing.T) {
	prev := &Sample{At: time.Now(), perf: &perfReading{instructions: 100, cycles: 50, enabled: 1000, running: 1000}}
	cur := &Sample{At: prev.At.Add(time.Second), perf: &perfReading{instructions: 300, cycles: 150, enabled: 3000, running: 2000}}
	p := perfStats(prev, cur)
	if *p.Instructions != 300 || *p.Cycles != 150 || *p.RunningPct != 50 || p.Error != "" {
		t.Errorf("perf = %+v", p)
	}
	if p := perfStats(nil, cur); p.RunningPct != nil {
		t.Errorf("first read has running_pct: %+v", p)
	}
	if p := perfStats(prev, &Sample{perfErr: "no PMU"}); p.Error != "no PMU" || p.Instructions != nil {
		t.Errorf("error: %+v", p)
	}
	if p := perfStats(prev, &Sample{}); p != nil {
		t.Errorf("without perf: %+v", p)
	}
	if !Cumulative([]string{"perf", "instructions"}) || Cumulative([]string{"perf", "running_pct"}) {
		t.Error("perf counts must be cumulative, running_pct a gauge")
	}
}
