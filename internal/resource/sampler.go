package resource

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
)

// PodStats is the stats of one pod over [Timestamp - WindowS, Timestamp]. Network holds NetworkStats and
// Containers ContainerStats, or maps after KeepNetwork and KeepFields.
type PodStats struct {
	Timestamp  time.Time `json:"timestamp"`
	WindowS    float64   `json:"window_s"`
	Pod        string    `json:"pod"`
	Node       string    `json:"node"`
	Network    any       `json:"network,omitempty"`
	Containers []any     `json:"containers"`
}

// NetworkStats are the tracing totals of a pod's network namespace since teletap started.
type NetworkStats struct {
	Connects       uint64            `json:"connects"`
	Retransmits    uint64            `json:"retransmits"`
	ResetsSent     uint64            `json:"resets_sent"`
	ResetsReceived uint64            `json:"resets_received"`
	Drops          map[string]uint64 `json:"drops"`
}

// Target is a pod and its running containers to read.
type Target struct {
	Pod        *pods.Pod
	Containers []pods.Container
}

// Targets resolves the local pods selected by podSels (all if empty), host-network ones included, and
// their running containers whose name matches one of containers (all if empty), if any.
func Targets(ctx context.Context, r *pods.Resolver, podSels, containers []string) ([]Target, error) {
	if err := ValidatePatterns(containers); err != nil {
		return nil, err
	}
	local, err := r.List(ctx)
	if err != nil {
		return nil, err
	}
	ps := local
	if len(podSels) > 0 {
		sels, err := pods.ParseSelectors(podSels)
		if err != nil {
			return nil, err
		}
		if ps, err = r.Local(ctx, sels, local); err != nil {
			return nil, err
		}
	}
	var out []Target
	for _, p := range ps {
		t := Target{Pod: p}
		for _, c := range p.Containers {
			if c.PID != 0 && c.Cgroup != "" && (len(containers) == 0 || MatchAny(containers, c.Name)) {
				t.Containers = append(t.Containers, c)
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// ValidatePatterns checks name patterns, with the syntax of path.Match.
func ValidatePatterns(patterns []string) error {
	for _, p := range patterns {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("invalid pattern %q", p)
		}
	}
	return nil
}

// Sampler reads containers in rounds and computes rates against the previous round. A container is
// matched by its ID: a restarted one starts without rates. Close releases the perf counters.
type Sampler struct {
	Options Options
	Node    string
	prev    map[string]*Sample
	perf    map[string]*perfCounter // by container ID
}

// Close stops the hardware counters.
func (s *Sampler) Close() {
	for id, p := range s.perf {
		p.close()
		delete(s.perf, id)
	}
}

// readPerf counts the container from its first round, and keeps the counter for the next.
func (s *Sampler) readPerf(c pods.Container, sample *Sample) {
	p := s.perf[c.ID]
	if p == nil {
		var err error
		if p, err = openPerf(filepath.Join(cgroupRoot, c.Cgroup)); err != nil {
			sample.perfErr = err.Error()
			return
		}
		if s.perf == nil {
			s.perf = map[string]*perfCounter{}
		}
		s.perf[c.ID] = p
	}
	r, err := p.read()
	if err != nil {
		sample.perfErr = err.Error()
		return
	}
	sample.perf = &r
}

// Round reads the targets and returns a row per pod with containers. network holds the network totals by
// pod reference; it may be nil.
func (s *Sampler) Round(targets []Target, network map[string]NetworkStats) []PodStats {
	cur := map[string]*Sample{}
	rows := make([]PodStats, 0, len(targets))
	now := time.Now().UTC()
	for _, t := range targets {
		if len(t.Containers) == 0 {
			continue
		}
		row := PodStats{Timestamp: now, Pod: t.Pod.Ref(), Node: s.Node, Containers: []any{}}
		if n, ok := network[row.Pod]; ok && !t.Pod.HostNetwork {
			row.Network = n
		}
		for _, c := range t.Containers {
			sample, err := Read(c.Name, c.PID, c.Cgroup, s.Options)
			if err != nil {
				row.Containers = append(row.Containers, ContainerStats{Name: c.Name, PID: c.PID, Error: err.Error()})
				continue
			}
			cur[c.ID] = sample
			if s.Options.Perf {
				s.readPerf(c, sample)
			}
			prev := s.prev[c.ID]
			if prev != nil {
				row.WindowS = Round(sample.At.Sub(prev.At).Seconds(), 3)
			}
			row.Containers = append(row.Containers, Stats(prev, sample))
		}
		rows = append(rows, row)
	}
	s.prev = cur
	// Containers gone or restarted: their cgroups are left, or new.
	for id, p := range s.perf {
		if cur[id] == nil {
			p.close()
			delete(s.perf, id)
		}
	}
	return rows
}

// cumulative are the stats fields that only grow, by the last two elements of their JSON path. A field
// missing here is summarized as a gauge, and thresholds accept it.
var cumulative = map[string]bool{
	"cpu.time_s": true, "cpu.user_s": true, "cpu.system_s": true, "cpu.throttled_s": true,
	"cpu.wait_s": true, "cpu.migrations": true,
	"memory.oom_kills": true, "memory.high_events": true,
	"perf.instructions": true, "perf.cycles": true,
}

// cumulativeGroups are the objects whose fields all only grow.
var cumulativeGroups = map[string]bool{"paging": true, "disk": true, "context_switches": true, "network": true}

// Cumulative reports whether the stats field at a JSON path, without array indexes, only grows.
func Cumulative(p []string) bool {
	if len(p) >= 2 && cumulative[p[len(p)-2]+"."+p[len(p)-1]] {
		return true
	}
	for _, e := range p {
		if cumulativeGroups[e] {
			return true
		}
	}
	return false
}

// KeepFields keeps the dotted JSON paths of a ContainerStats and its processes, and their identifying
// fields. Without paths it returns v as a map.
func KeepFields(v any, fields []string) (map[string]any, error) {
	m, err := ToMap(v)
	if err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return m, nil
	}
	keep := func(m map[string]any, ids ...string) map[string]any {
		out := map[string]any{}
		for _, id := range ids {
			if x, ok := m[id]; ok {
				out[id] = x
			}
		}
		for _, f := range fields {
			copyPath(m, out, strings.Split(f, "."))
		}
		return out
	}
	out := keep(m, "name", "pid", "error")
	if procs, ok := m["processes"].([]any); ok {
		kept := make([]any, 0, len(procs))
		found := false
		for _, p := range procs {
			if pm, ok := p.(map[string]any); ok {
				k := keep(pm, "pid", "command")
				found = found || len(k) > 2
				kept = append(kept, k)
			}
		}
		if found {
			out["processes"] = kept
		}
	}
	return out, nil
}

// KeepNetwork keeps the fields of network stats that the fields parameter names: all for "network", some
// for "network.<path>". It returns nil if none, and n as is without fields.
func KeepNetwork(n any, fields []string) (any, error) {
	if n == nil || len(fields) == 0 {
		return n, nil
	}
	var paths [][]string
	for _, f := range fields {
		if f == "network" {
			return n, nil
		}
		if rest, ok := strings.CutPrefix(f, "network."); ok {
			paths = append(paths, strings.Split(rest, "."))
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	m, err := ToMap(n)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, p := range paths {
		copyPath(m, out, p)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// ToMap converts v to its JSON form as a map.
func ToMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func copyPath(src, dst map[string]any, p []string) {
	x, ok := src[p[0]]
	if !ok {
		return
	}
	if len(p) == 1 {
		dst[p[0]] = x
		return
	}
	sm, ok := x.(map[string]any)
	if !ok {
		return
	}
	dm, ok := dst[p[0]].(map[string]any)
	if !ok {
		dm = map[string]any{}
	}
	copyPath(sm, dm, p[1:])
	if len(dm) > 0 {
		dst[p[0]] = dm
	}
}
