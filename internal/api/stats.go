package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tsaarni/teletap/internal/resource"
)

const maxStatsWindow = 60.0

// stats reads the selected containers twice, window_s apart, and returns their state at the end with
// rates over the window. With window_s=0 it reads once.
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
	o, err := statsOptions(q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := o.Validate(); err != nil {
		writeErr(w, 400, err)
		return
	}
	if o.Perf && window == 0 {
		writeErr(w, 400, errors.New("perf needs window_s above 0: it counts over the window"))
		return
	}
	targets, err := resource.Targets(r.Context(), s.Pods, q["pods"], q["containers"])
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	sampler := resource.Sampler{Options: o, Node: s.Pods.Node}
	defer sampler.Close()
	rows := sampler.Round(targets, s.Network())
	if window > 0 {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Duration(window * float64(time.Second))):
		}
		rows = sampler.Round(targets, s.Network())
	}
	if err := keepFields(rows, q["fields"]); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, rows)
}

func statsOptions(q url.Values) (resource.Options, error) {
	perf, err := boolParam(q, "perf")
	return resource.Options{
		Processes: q["processes"], Smaps: q.Get("smaps"), Threads: q["threads"],
		Mountpoints: q["mountpoints"], Files: q["files"], Perf: perf,
	}, err
}

// Network returns the tracing totals by pod, or nil without tracing.
func (s *Server) Network() map[string]resource.NetworkStats {
	if s.Tracer == nil {
		return nil
	}
	out := map[string]resource.NetworkStats{}
	for _, c := range s.Tracer.Counters(nil) {
		out[c.Pod] = resource.NetworkStats{
			Connects: c.Connects, Retransmits: c.Retransmits,
			ResetsSent: c.ResetsSent, ResetsReceived: c.ResetsReceived, Drops: c.Drops,
		}
	}
	return out
}

// keepFields applies the fields parameter to the network and containers of rows, in place.
func keepFields(rows []resource.PodStats, fields []string) error {
	if len(fields) == 0 {
		return nil
	}
	for i := range rows {
		n, err := resource.KeepNetwork(rows[i].Network, fields)
		if err != nil {
			return err
		}
		rows[i].Network = n
		for j, c := range rows[i].Containers {
			m, err := resource.KeepFields(c, fields)
			if err != nil {
				return err
			}
			rows[i].Containers[j] = m
		}
	}
	return nil
}
