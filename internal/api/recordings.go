package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/recording"
	"github.com/tsaarni/teletap/internal/resource"
)

func (s *Server) listRecordings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Recordings.List())
}

func (s *Server) clearRecordings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Recordings.Clear())
}

func (s *Server) getRecording(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.Recordings.Get(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, fmt.Errorf("recording %q not found", r.PathValue("name")))
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) putRecording(w http.ResponseWriter, r *http.Request) {
	var spec recording.Spec
	if !decode(w, r, &spec) {
		return
	}
	name := r.PathValue("name")
	if spec.Name != "" && spec.Name != name {
		writeErr(w, 400, fmt.Errorf("name %q in body does not match path", spec.Name))
		return
	}
	spec.Name = name
	rec, err := s.Recordings.Put(spec)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) deleteRecording(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.Recordings.Delete(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, fmt.Errorf("recording %q not found", r.PathValue("name")))
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) listSamples(w http.ResponseWriter, r *http.Request) {
	rows, ok := s.windowRows(w, r)
	if !ok {
		return
	}
	if err := keepFields(rows, r.URL.Query()["fields"]); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, rows)
}

func (s *Server) getSummary(w http.ResponseWriter, r *http.Request) {
	rows, ok := s.windowRows(w, r)
	if !ok {
		return
	}
	sum, err := recording.Summarize(rows, r.URL.Query()["fields"])
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, sum)
}

// windowRows returns copies of the recording's rows in the query's window, pods and containers, in time
// order. On an error it writes the response and returns false.
func (s *Server) windowRows(w http.ResponseWriter, r *http.Request) ([]resource.PodStats, bool) {
	rounds, ok := s.Recordings.Rounds(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, fmt.Errorf("recording %q not found", r.PathValue("name")))
		return nil, false
	}
	q := r.URL.Query()
	from, to, err := parseWindow(q, time.Now())
	if err == nil {
		err = resource.ValidatePatterns(q["containers"])
	}
	var podOK func(string) bool
	if err == nil {
		podOK, err = s.podFilter(r.Context(), q["pods"])
	}
	if err != nil {
		writeErr(w, 400, err)
		return nil, false
	}
	rows := []resource.PodStats{}
	for _, rd := range rounds {
		if rd.At.Before(from) || rd.At.After(to) {
			continue
		}
		for _, row := range rd.Rows {
			if !podOK(row.Pod) {
				continue
			}
			cs := []any{}
			for _, c := range row.Containers {
				if cst, ok := c.(resource.ContainerStats); !ok || len(q["containers"]) == 0 || resource.MatchAny(q["containers"], cst.Name) {
					cs = append(cs, c)
				}
			}
			if len(cs) == 0 {
				continue
			}
			row.Containers = cs
			rows = append(rows, row)
		}
	}
	return rows, true
}

// parseWindow reads from, to and last_s. Without them the window is all time.
func parseWindow(q url.Values, now time.Time) (from, to time.Time, err error) {
	from, to = time.Time{}, now.Add(time.Hour)
	if v := q.Get("last_s"); v != "" {
		if q.Has("from") || q.Has("to") {
			return from, to, errors.New("last_s cannot be given with from or to")
		}
		d, err := strconv.ParseFloat(v, 64)
		if err != nil || d <= 0 {
			return from, to, fmt.Errorf("invalid last_s %q", v)
		}
		return now.Add(-time.Duration(d * float64(time.Second))), to, nil
	}
	for k, t := range map[string]*time.Time{"from": &from, "to": &to} {
		if v := q.Get(k); v != "" {
			if *t, err = time.Parse(time.RFC3339Nano, v); err != nil {
				return from, to, fmt.Errorf("invalid %s %q: want RFC 3339", k, v)
			}
		}
	}
	return from, to, nil
}

// podFilter matches pod references against selectors: the pods they select now, and by name pods that
// are gone.
func (s *Server) podFilter(ctx context.Context, selectors []string) (func(string) bool, error) {
	if len(selectors) == 0 {
		return func(string) bool { return true }, nil
	}
	sels, err := pods.ParseSelectors(selectors)
	if err != nil {
		return nil, err
	}
	local, err := s.Pods.List(ctx)
	if err != nil {
		return nil, err
	}
	refs := map[string]bool{}
	for _, sel := range sels {
		if sel.Labels == nil && sel.Net == nil {
			refs[sel.Namespace+"/"+sel.Name] = true
		}
		// One by one, so that the name of a pod that is gone does not hide the pods of the other selectors.
		ps, err := s.Pods.Local(ctx, []pods.Selector{sel}, local)
		if err != nil && !errors.Is(err, pods.ErrNoSuchName) {
			return nil, err
		}
		for _, p := range ps {
			refs[p.Ref()] = true
		}
	}
	return func(ref string) bool { return refs[ref] }, nil
}
