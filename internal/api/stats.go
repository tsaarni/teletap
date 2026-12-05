package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
	"github.com/tsaarni/teletap/internal/trace"
)

// PodStats is a row of GET /stats: one pod over [Timestamp - WindowS, Timestamp].
type PodStats struct {
	Timestamp  time.Time     `json:"timestamp"`
	WindowS    float64       `json:"window_s"`
	Pod        string        `json:"pod"`
	Node       string        `json:"node"`
	Network    *NetworkStats `json:"network,omitempty"`
	Containers []any         `json:"containers"`
}

// NetworkStats are the tracing totals of a pod's network namespace since teletap started.
type NetworkStats struct {
	Connects       uint64            `json:"connects"`
	Retransmits    uint64            `json:"retransmits"`
	ResetsSent     uint64            `json:"resets_sent"`
	ResetsReceived uint64            `json:"resets_received"`
	Drops          map[string]uint64 `json:"drops"`
}

const maxStatsWindow = 60.0

type statsTarget struct {
	pod        *pods.Pod
	containers []pods.Container
}

// stats reads the selected containers twice, window_s apart, and returns their state at the end with
// rates over the window. Containers that stop in the window are left out.
func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	window := 1.0
	if v := q.Get("window_s"); v != "" {
		var err error
		if window, err = strconv.ParseFloat(v, 64); err != nil || window < 0 || window > maxStatsWindow {
			writeErr(w, 400, fmt.Errorf("invalid window_s %q: want 0 to %g", v, maxStatsWindow))
			return
		}
	}
	o := resource.Options{
		Processes: q["processes"], Smaps: q.Get("smaps"), Threads: q["threads"],
		Mountpoints: q["mountpoints"], Files: q["files"],
	}
	if err := o.Validate(); err != nil {
		writeErr(w, 400, err)
		return
	}
	targets, err := s.statsTargets(r.Context(), q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}

	read := func() [][]*resource.Sample {
		out := make([][]*resource.Sample, len(targets))
		for i, t := range targets {
			out[i] = make([]*resource.Sample, len(t.containers))
			for j, c := range t.containers {
				out[i][j], _ = resource.Read(c.Name, c.PID, c.Cgroup, o)
			}
		}
		return out
	}
	first := read()
	var last [][]*resource.Sample
	if window > 0 {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Duration(window * float64(time.Second))):
		}
		last = read()
	} else {
		last, first = first, nil
	}

	var counters map[string]trace.Counters
	if s.Tracer != nil {
		counters = map[string]trace.Counters{}
		for _, c := range s.Tracer.Counters(nil) {
			counters[c.Pod] = c
		}
	}
	rows := make([]PodStats, 0, len(targets))
	now := time.Now().UTC()
	for i, t := range targets {
		row := PodStats{Timestamp: now, WindowS: window, Pod: t.pod.Ref(), Node: s.Pods.Node, Containers: []any{}}
		if c, ok := counters[t.pod.Ref()]; ok && !t.pod.HostNetwork {
			row.Network = &NetworkStats{c.Connects, c.Retransmits, c.ResetsSent, c.ResetsReceived, c.Drops}
		}
		for j, c := range t.containers {
			cur := last[i][j]
			var prev *resource.Sample
			if first != nil {
				prev = first[i][j]
			}
			var st resource.ContainerStats
			switch {
			case cur == nil:
				st = resource.ContainerStats{Name: c.Name, PID: c.PID, Error: "cgroup not readable: container stopped?"}
			case prev == nil && window > 0:
				// Started in the window: no rates.
				st = resource.Stats(nil, cur)
			default:
				st = resource.Stats(prev, cur)
			}
			v, err := keepFields(st, q["fields"])
			if err != nil {
				writeErr(w, 500, err)
				return
			}
			row.Containers = append(row.Containers, v)
		}
		rows = append(rows, row)
	}
	writeJSON(w, 200, rows)
}

// statsTargets resolves the pods and the running containers selected by the pods and containers parameters.
// Unlike network inspection, host-network pods are included.
func (s *Server) statsTargets(ctx context.Context, q url.Values) ([]statsTarget, error) {
	for _, p := range q["containers"] {
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("invalid container pattern %q", p)
		}
	}
	local, err := s.Pods.List(ctx)
	if err != nil {
		return nil, err
	}
	ps := local
	if len(q["pods"]) > 0 {
		sels, err := pods.ParseSelectors(q["pods"])
		if err != nil {
			return nil, err
		}
		if ps, err = s.Pods.Local(ctx, sels, local); err != nil {
			return nil, err
		}
	}
	var out []statsTarget
	for _, p := range ps {
		t := statsTarget{pod: p}
		for _, c := range p.Containers {
			if c.PID == 0 || c.Cgroup == "" {
				continue
			}
			if len(q["containers"]) > 0 && !matchAny(q["containers"], c.Name) {
				continue
			}
			t.containers = append(t.containers, c)
		}
		if len(t.containers) > 0 {
			out = append(out, t)
		}
	}
	return out, nil
}

func matchAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

// keepFields keeps the dotted JSON paths of v and its processes, and their identifying fields. Without
// paths it returns v as is.
func keepFields(v any, fields []string) (any, error) {
	if len(fields) == 0 {
		return v, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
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
		dst[p[0]] = dm
	}
	copyPath(sm, dm, p[1:])
}

var errRecordings = errors.New("recordings are not implemented yet")

func notImplemented(w http.ResponseWriter, _ *http.Request) { writeErr(w, 501, errRecordings) }
