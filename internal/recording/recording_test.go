package recording

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/resource"
)

func row(t0 time.Time, i int, usage, timeS float64, procs []resource.ProcessStats) resource.PodStats {
	return resource.PodStats{
		Time: t0.Add(time.Duration(i) * time.Second), WindowS: 1, Pod: "demo/a", Node: "n",
		Network: resource.NetworkStats{Retransmits: uint64(10 * i)},
		Containers: []any{resource.ContainerStats{
			Name:      "app",
			CPU:       &resource.CPU{UsageCores: new(usage), TimeS: timeS},
			Processes: procs,
		}},
	}
}

func TestSummarize(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	proc := func(pid int, timeS float64) []resource.ProcessStats {
		return []resource.ProcessStats{{PID: pid, Command: "app", CPU: resource.ProcessCPU{TimeS: timeS}}}
	}
	rows := []resource.PodStats{
		row(t0, 0, 0.1, 10, proc(1, 10)),
		row(t0, 1, 0.5, 11, proc(1, 11)),
		// The container restarted: its CPU time starts again from zero, in a new process.
		row(t0, 2, 0.3, 2, proc(2, 2)),
	}
	sum, err := Summarize(rows, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(sum)
	var got []map[string]any
	json.Unmarshal(b, &got)
	if len(got) != 1 || got[0]["samples"] != 3.0 || got[0]["to"] != "2026-01-01T00:00:02Z" {
		t.Fatalf("summary = %s", b)
	}
	c := got[0]["containers"].([]any)[0].(map[string]any)
	cpu := c["cpu"].(map[string]any)
	usage := cpu["usage_cores"].(map[string]any)
	if usage["min"] != 0.1 || usage["max"] != 0.5 || usage["last"] != 0.3 || usage["avg"] != 0.3 || usage["p95"] != 0.5 {
		t.Errorf("usage_cores = %v", usage)
	}
	if d := cpu["time_s"].(map[string]any)["delta"]; d != 3.0 {
		t.Errorf("time_s delta = %v, want 1 + 2 after the restart", d)
	}
	if c["container"] != "app" {
		t.Errorf("container = %v", c["container"])
	}
	procs := c["processes"].([]any)
	if len(procs) != 2 || procs[0].(map[string]any)["pid"] != 1.0 {
		t.Errorf("processes = %v", procs)
	}
	if d := got[0]["network"].(map[string]any)["retransmits"].(map[string]any)["delta"]; d != 20.0 {
		t.Errorf("retransmits delta = %v", d)
	}

	sum, _ = Summarize(rows, []string{"network.retransmits"})
	b, _ = json.Marshal(sum)
	got = nil
	json.Unmarshal(b, &got)
	if n := got[0]["network"].(map[string]any); len(n) != 1 || n["retransmits"] == nil {
		t.Errorf("network with fields: %s", b)
	}

	sum, _ = Summarize(rows, []string{"cpu.usage_cores"})
	b, _ = json.Marshal(sum)
	got = nil
	json.Unmarshal(b, &got)
	c = got[0]["containers"].([]any)[0].(map[string]any)
	if got[0]["network"] != nil || c["cpu"].(map[string]any)["time_s"] != nil || c["processes"] != nil {
		t.Errorf("with fields: %s", b)
	}
}

func TestSpecValidate(t *testing.T) {
	ok := Spec{Name: "r", Pods: []string{"demo/a"}, Thresholds: []Threshold{{Name: "mem", Metric: "memory.limit_utilization_pct", Above: new(90.0)}}}
	if err := ok.validate(); err != nil || ok.IntervalS != 1 {
		t.Errorf("validate = %v, interval %v", err, ok.IntervalS)
	}
	for _, s := range []Spec{
		{Name: "a b", Pods: []string{"x"}},
		{Name: "r"},
		{Name: "r", Pods: []string{"x"}, IntervalS: 0.01},
		{Name: "r", Pods: []string{"x"}, Smaps: "rollup"},
		{Name: "r", Pods: []string{"x"}, Thresholds: []Threshold{{Name: "t", Metric: "cpu.time_s", Above: new(1.0)}}},
		{Name: "r", Pods: []string{"x"}, Thresholds: []Threshold{{Name: "t", Metric: "cpu.usage_cores"}}},
		{Name: "r", Pods: []string{"x"}, Thresholds: []Threshold{{Name: "t", Metric: "cpu.usage_cores", Above: new(1.0), ForS: -1}}},
	} {
		if s.validate() == nil {
			t.Errorf("validate(%+v) = nil, want an error", s)
		}
	}
}

func TestSameSpec(t *testing.T) {
	a := Spec{Name: "r", Pods: []string{"x"}, Thresholds: []Threshold{{Name: "t", Metric: "m", Above: new(1.0)}}}
	b := a
	b.Thresholds = []Threshold{{Name: "t", Metric: "m", Above: new(1.0)}}
	b.TTLSec = 30
	if !sameSpec(a, b) {
		t.Error("specs differing in ttl_s only are not the same")
	}
	b.IntervalS = 2
	if sameSpec(a, b) {
		t.Error("specs differing in interval_s are the same")
	}
}

func TestThresholds(t *testing.T) {
	e := &entry{spec: Spec{Thresholds: []Threshold{
		{Name: "busy", Metric: "cpu.usage_cores", Above: new(0.4)},
		{Name: "idle", Metric: "cpu.usage_cores", Below: new(0.2)},
	}}}
	got := e.thresholds([]resource.PodStats{row(time.Now(), 0, 0.5, 1, nil)})
	busy, idle := got["busy:demo/a/app"], got["idle:demo/a/app"]
	if len(got) != 2 || !busy.over || busy.value != 0.5 || busy.limit != 0.4 || idle.over || idle.limit != 0.2 {
		t.Errorf("checks = %+v", got)
	}
}

func TestCrossings(t *testing.T) {
	over := check{threshold: "busy", metric: "cpu.usage_cores", pod: "demo/a", container: "app", value: 0.5, limit: 0.4, hasValue: true, over: true}
	under := over
	under.value, under.over = 0.1, false
	k := "busy:demo/a/app"
	pod := map[string]bool{"demo/a": true}
	now := time.Now()
	cross := func(crossed, checks map[string]check, sampled map[string]bool) (map[string]check, []*event.Event) {
		c, _, events := crossings(crossed, map[string]time.Time{}, checks, sampled, now)
		return c, events
	}

	crossed, events := cross(map[string]check{}, map[string]check{k: over}, pod)
	if len(crossed) != 1 || len(events) != 1 || events[0].EventName != event.ThresholdCrossed ||
		*events[0].MetricValue != 0.5 || *events[0].ThresholdValue != 0.4 || events[0].Container != "app" {
		t.Fatalf("crossed = %v, events = %+v", crossed, events)
	}
	if _, events = cross(crossed, map[string]check{k: over}, pod); len(events) != 0 {
		t.Errorf("still over: events = %+v", events)
	}
	// The container restarts: it stays crossed until a sample with a value is back under.
	stopped, events := cross(crossed, map[string]check{}, pod)
	if len(stopped) != 1 || len(events) != 0 {
		t.Errorf("container stopped: crossed = %v, events = %+v", stopped, events)
	}
	noValue := check{threshold: "busy", pod: "demo/a", container: "app"}
	if stopped, events = cross(stopped, map[string]check{k: noValue}, pod); len(stopped) != 1 || len(events) != 0 {
		t.Errorf("first sample without rates: crossed = %v, events = %+v", stopped, events)
	}
	cleared, events := cross(stopped, map[string]check{k: under}, pod)
	if len(cleared) != 0 || len(events) != 1 || events[0].EventName != event.ThresholdCleared || *events[0].MetricValue != 0.1 {
		t.Errorf("back under: crossed = %v, events = %+v", cleared, events)
	}
	// The pod went away: no longer crossed, but not cleared either.
	if gone, events := cross(crossed, map[string]check{}, map[string]bool{}); len(gone) != 0 || len(events) != 0 {
		t.Errorf("pod gone: crossed = %v, events = %+v", gone, events)
	}
}

func TestCrossingsFor(t *testing.T) {
	over := check{threshold: "busy", pod: "demo/a", container: "app", value: 0.5, limit: 0.4, hasValue: true, over: true, hold: 2 * time.Second}
	under := over
	under.value, under.over = 0.1, false
	k := "busy:demo/a/app"
	pod := map[string]bool{"demo/a": true}
	t0 := time.Now()
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

	type step struct {
		at      float64
		c       check
		crossed bool
		event   string
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"a spike shorter than for_s", []step{
			{0, over, false, ""}, {1, over, false, ""}, {1.5, under, false, ""}, {3, under, false, ""},
		}},
		{"crossed after for_s, cleared after for_s", []step{
			{0, over, false, ""}, {1, over, false, ""}, {2, over, true, event.ThresholdCrossed},
			{3, under, true, ""}, {4, over, true, ""}, {5, under, true, ""}, {7, under, false, event.ThresholdCleared},
		}},
		{"a sample without a value starts the wait over", []step{
			{0, over, false, ""}, {1, check{threshold: "busy", pod: "demo/a", container: "app"}, false, ""},
			{2, over, false, ""}, {3.5, over, false, ""}, {4, over, true, event.ThresholdCrossed},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crossed, pending := map[string]check{}, map[string]time.Time{}
			for _, s := range tc.steps {
				var events []*event.Event
				crossed, pending, events = crossings(crossed, pending, map[string]check{k: s.c}, pod, at(s.at))
				_, is := crossed[k]
				got := ""
				if len(events) == 1 {
					got = events[0].EventName
				}
				if is != s.crossed || got != s.event || len(events) > 1 {
					t.Fatalf("at %gs: crossed %v, events %+v; want crossed %v, event %q", s.at, is, events, s.crossed, s.event)
				}
			}
		})
	}
}
