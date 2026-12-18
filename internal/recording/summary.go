package recording

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/tsaarni/teletap/internal/resource"
)

// PodSummary is the stats of a pod over a window: each gauge as min, avg, max, p95 and last, each
// cumulative field as its increase.
type PodSummary struct {
	Pod        string    `json:"pod"`
	Node       string    `json:"node"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Samples    int       `json:"samples"`
	Network    any       `json:"network,omitempty"`
	Containers []any     `json:"containers"`
}

// Gauge is a gauge field over a window.
type Gauge struct {
	Min  float64 `json:"min"`
	Avg  float64 `json:"avg"`
	Max  float64 `json:"max"`
	P95  float64 `json:"p95"`
	Last float64 `json:"last"`
}

// Delta is the increase of a cumulative field over a window. Drops of the value, as when a container
// restarts, count as restarts from zero.
type Delta struct {
	Delta float64 `json:"delta"`
}

// identity are the fields that name an object rather than measure it: they are kept as their last value.
var identity = map[string]bool{"container": true, "name": true, "pid": true, "tid": true, "command": true, "path": true, "mountpoint": true, "device": true, "pattern": true, "error": true}

// Summarize summarizes rows, in time order, per pod and container. fields limits the fields as
// resource.KeepFields and resource.KeepNetwork do.
func Summarize(rows []resource.PodStats, fields []string) ([]PodSummary, error) {
	type podSeries struct {
		sum        PodSummary
		network    []any
		names      []string
		containers map[string][]any
	}
	var order []string
	byPod := map[string]*podSeries{}
	for _, row := range rows {
		ps, ok := byPod[row.Pod]
		if !ok {
			ps = &podSeries{sum: PodSummary{Pod: row.Pod, Node: row.Node, From: row.Time}, containers: map[string][]any{}}
			byPod[row.Pod] = ps
			order = append(order, row.Pod)
		}
		ps.sum.To = row.Time
		ps.sum.Samples++
		n, err := resource.KeepNetwork(row.Network, fields)
		if err != nil {
			return nil, err
		}
		if n != nil {
			m, err := resource.ToMap(n)
			if err != nil {
				return nil, err
			}
			ps.network = append(ps.network, m)
		}
		for _, c := range row.Containers {
			m, err := resource.KeepFields(c, fields)
			if err != nil {
				return nil, err
			}
			name := fmt.Sprint(m["container"])
			if _, ok := ps.containers[name]; !ok {
				ps.names = append(ps.names, name)
			}
			ps.containers[name] = append(ps.containers[name], m)
		}
	}
	out := make([]PodSummary, 0, len(order))
	for _, pod := range order {
		ps := byPod[pod]
		if len(ps.network) > 0 {
			ps.sum.Network = summarize(ps.network, []string{"network"})
		}
		ps.sum.Containers = []any{}
		for _, name := range ps.names {
			ps.sum.Containers = append(ps.sum.Containers, summarize(ps.containers[name], nil))
		}
		out = append(out, ps.sum)
	}
	return out, nil
}

// summarize summarizes the values of one JSON path over the samples. Objects are summarized field by
// field, arrays of objects element by element, matched by their identity fields.
func summarize(vals []any, path []string) any {
	var nums []float64
	var objs []map[string]any
	var arrs [][]any
	var last any
	for _, v := range vals {
		switch x := v.(type) {
		case float64:
			nums = append(nums, x)
		case map[string]any:
			objs = append(objs, x)
		case []any:
			arrs = append(arrs, x)
		}
		if v != nil {
			last = v
		}
	}
	switch {
	case len(path) > 0 && identity[path[len(path)-1]]:
		return last
	case len(nums) > 0:
		if resource.Cumulative(path) {
			return Delta{Delta: resource.Round(increase(nums), 4)}
		}
		return gauge(nums)
	case len(objs) > 0:
		var keys []string
		seen := map[string]bool{}
		sub := map[string][]any{}
		for _, o := range objs {
			for k, v := range o {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
				sub[k] = append(sub[k], v)
			}
		}
		out := map[string]any{}
		for _, k := range keys {
			out[k] = summarize(sub[k], append(slices.Clone(path), k))
		}
		return out
	case len(arrs) > 0:
		var ids []string
		groups := map[string][]any{}
		for _, a := range arrs {
			for _, el := range a {
				id := elementID(el)
				if _, ok := groups[id]; !ok {
					ids = append(ids, id)
				}
				groups[id] = append(groups[id], el)
			}
		}
		out := make([]any, 0, len(ids))
		for _, id := range ids {
			out = append(out, summarize(groups[id], path))
		}
		return out
	}
	return last
}

// elementID identifies an array element across samples: a thread by tid, a process by pid and command,
// a filesystem, file pattern or mapping by its path.
func elementID(el any) string {
	m, ok := el.(map[string]any)
	if !ok {
		return fmt.Sprint(el)
	}
	for _, k := range []string{"tid", "pid", "mountpoint", "pattern", "path"} {
		if v, ok := m[k]; ok {
			return fmt.Sprint(k, v, m["command"])
		}
	}
	return ""
}

func gauge(v []float64) Gauge {
	g := Gauge{Min: v[0], Max: v[0], Last: v[len(v)-1]}
	sum := 0.0
	for _, x := range v {
		g.Min, g.Max = min(g.Min, x), max(g.Max, x)
		sum += x
	}
	g.Avg = resource.Round(sum/float64(len(v)), 4)
	sorted := slices.Sorted(slices.Values(v))
	// Nearest rank.
	g.P95 = sorted[int(math.Ceil(0.95*float64(len(sorted))))-1]
	return g
}

// increase sums the rises of a counter. A fall is a restart from zero, so the new value counts in full.
func increase(v []float64) float64 {
	total := 0.0
	for i := 1; i < len(v); i++ {
		if d := v[i] - v[i-1]; d >= 0 {
			total += d
		} else {
			total += v[i]
		}
	}
	return total
}
