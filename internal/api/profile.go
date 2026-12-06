package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tsaarni/teletap/internal/profile"
	"github.com/tsaarni/teletap/internal/resource"
)

const maxProfileDuration = 60.0

func (s *Server) profile(w http.ResponseWriter, r *http.Request) {
	if s.Profiler == nil {
		writeErr(w, 501, errors.New("profiling is unavailable: "+s.ProfileError))
		return
	}
	q := r.URL.Query()
	o, err := profileOptions(q)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	targets, err := resource.Targets(r.Context(), s.Pods, q["pods"], q["containers"])
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	rows, err := s.Profiler.Profile(r.Context(), targets, o)
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, rows)
}

func profileOptions(q url.Values) (profile.Options, error) {
	o := profile.Options{Processes: q["processes"], FrequencyHz: 99, Top: 20}
	if err := resource.ValidatePatterns(o.Processes); err != nil {
		return o, err
	}
	seconds := 5.0
	if v := q.Get("duration_s"); v != "" {
		var err error
		if seconds, err = strconv.ParseFloat(v, 64); err != nil || seconds <= 0 || seconds > maxProfileDuration {
			return o, fmt.Errorf("invalid duration_s %q: want more than 0, up to %g", v, maxProfileDuration)
		}
	}
	o.Duration = time.Duration(seconds * float64(time.Second))
	if err := intParam(q, "frequency_hz", 1, 999, &o.FrequencyHz); err != nil {
		return o, err
	}
	return o, intParam(q, "top", 1, 1000, &o.Top)
}

// intParam sets *v from the query parameter name if it is given, and fails if it is not an integer
// in [lo, hi].
func intParam(q url.Values, name string, lo, hi int, v *int) error {
	s := q.Get(name)
	if s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		return fmt.Errorf("invalid %s %q: want %d to %d", name, s, lo, hi)
	}
	*v = n
	return nil
}
