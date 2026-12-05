// Package recording samples the resource stats of selected containers at an interval into memory, for time
// series, summaries over a window and thresholds.
package recording

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
)

// maxRounds is the number of sampling rounds a recording keeps.
const maxRounds = 3600

const minInterval = 0.1

// Spec is the definition of a recording.
type Spec struct {
	Name        string       `json:"name"`
	Pods        pods.StrList `json:"pods"`
	Containers  pods.StrList `json:"containers,omitempty"`
	IntervalS   float64      `json:"interval_s,omitempty"`
	TTLSec      float64      `json:"ttl_s,omitempty"`
	Processes   pods.StrList `json:"processes,omitempty"`
	Smaps       string       `json:"smaps,omitempty"`
	Threads     pods.StrList `json:"threads,omitempty"`
	Mountpoints pods.StrList `json:"mountpoints,omitempty"`
	Files       pods.StrList `json:"files,omitempty"`
	Thresholds  []Threshold  `json:"thresholds,omitempty"`
}

// Threshold is a limit on a gauge field of the containers, checked on every sample. Exactly one of Above
// and Below is set.
type Threshold struct {
	Name   string   `json:"name"`
	Metric string   `json:"metric"`
	Above  *float64 `json:"above,omitempty"`
	Below  *float64 `json:"below,omitempty"`
}

func (s *Spec) options() resource.Options {
	return resource.Options{
		Processes: s.Processes, Smaps: s.Smaps, Threads: s.Threads,
		Mountpoints: s.Mountpoints, Files: s.Files,
	}
}

func (s *Spec) interval() time.Duration {
	return time.Duration(s.IntervalS * float64(time.Second))
}

func (s *Spec) validate() error {
	if s.Name == "" || strings.ContainsAny(s.Name, "/ ") {
		return fmt.Errorf("invalid recording name %q", s.Name)
	}
	if len(s.Pods) == 0 {
		return errors.New("pods is required")
	}
	if _, err := pods.ParseSelectors(s.Pods); err != nil {
		return err
	}
	if err := resource.ValidatePatterns(s.Containers); err != nil {
		return err
	}
	if s.IntervalS == 0 {
		s.IntervalS = 1
	}
	if s.IntervalS < minInterval {
		return fmt.Errorf("interval_s must be at least %g", minInterval)
	}
	if s.TTLSec < 0 {
		return errors.New("ttl_s must not be negative")
	}
	if err := s.options().Validate(); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, t := range s.Thresholds {
		switch {
		case t.Name == "" || names[t.Name]:
			return fmt.Errorf("threshold name %q is empty or repeated", t.Name)
		case t.Metric == "":
			return fmt.Errorf("threshold %s: metric is required", t.Name)
		case resource.Cumulative(strings.Split(t.Metric, ".")):
			return fmt.Errorf("threshold %s: %s is cumulative, not a gauge", t.Name, t.Metric)
		case (t.Above == nil) == (t.Below == nil):
			return fmt.Errorf("threshold %s: give one of above and below", t.Name)
		}
		names[t.Name] = true
	}
	return nil
}

// Recording is a recording spec with its state on this node, as the API returns it.
type Recording struct {
	Spec
	Created time.Time  `json:"created"`
	Expires *time.Time `json:"expires,omitempty"`
	Status  Status     `json:"status"`
}

// Status is the state of a recording on this node.
type Status struct {
	Node    string              `json:"node"`
	Pods    []string            `json:"pods"`
	Samples int                 `json:"samples"`
	First   *time.Time          `json:"first,omitempty"`
	Last    *time.Time          `json:"last,omitempty"`
	Late    int                 `json:"late"`
	Crossed []string            `json:"crossed"`
	Latest  []resource.PodStats `json:"latest"`
	Error   string              `json:"error,omitempty"`
}

// Manager runs the recordings of this node.
type Manager struct {
	pods    *pods.Resolver
	network func() map[string]resource.NetworkStats

	mu   sync.Mutex
	recs map[string]*entry
}

type entry struct {
	spec    Spec
	created time.Time
	expires *time.Time
	stop    context.CancelFunc

	mu      sync.Mutex
	rounds  []Round
	late    int
	crossed map[string]bool // "<threshold>:<pod>/<container>"
	err     string
}

// New returns a Manager. network returns the tracing totals by pod; it may be nil.
func New(r *pods.Resolver, network func() map[string]resource.NetworkStats) *Manager {
	return &Manager{pods: r, network: network, recs: map[string]*entry{}}
}

// Put starts or replaces a recording. A recording replaced with the same spec keeps its samples.
func (m *Manager) Put(spec Spec) (*Recording, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.recs[spec.Name]; ok {
		if sameSpec(old.spec, spec) {
			old.mu.Lock()
			old.expires = expiry(spec)
			old.mu.Unlock()
			return old.view(m.pods.Node), nil
		}
		old.stop()
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &entry{spec: spec, created: time.Now().UTC(), expires: expiry(spec), stop: cancel, crossed: map[string]bool{}}
	m.recs[spec.Name] = e
	go m.run(ctx, e)
	return e.view(m.pods.Node), nil
}

func expiry(spec Spec) *time.Time {
	if spec.TTLSec <= 0 {
		return nil
	}
	return new(time.Now().UTC().Add(time.Duration(spec.TTLSec * float64(time.Second))))
}

// sameSpec reports whether two specs differ at most in ttl_s.
func sameSpec(a, b Spec) bool {
	a.TTLSec, b.TTLSec = 0, 0
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(ja) == string(jb)
}

// Get returns a recording, or false if there is none of that name.
func (m *Manager) Get(name string) (*Recording, bool) {
	m.mu.Lock()
	e, ok := m.recs[name]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	return e.view(m.pods.Node), true
}

// List returns all recordings, by name.
func (m *Manager) List() []*Recording {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Recording, 0, len(m.recs))
	for _, name := range slices.Sorted(maps.Keys(m.recs)) {
		out = append(out, m.recs[name].view(m.pods.Node))
	}
	return out
}

// Delete stops and removes a recording and returns it as it was.
func (m *Manager) Delete(name string) (*Recording, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.recs[name]
	if !ok {
		return nil, false
	}
	e.stop()
	delete(m.recs, name)
	return e.view(m.pods.Node), true
}

// Clear stops and removes all recordings and returns them as they were.
func (m *Manager) Clear() []*Recording {
	out := m.List()
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, e := range m.recs {
		e.stop()
		delete(m.recs, name)
	}
	return out
}

// Round is one sampling of a recording: a row per pod.
type Round struct {
	At   time.Time
	Rows []resource.PodStats
}

// Rounds returns the sampling rounds of a recording, oldest first. The rows must not be changed.
func (m *Manager) Rounds(name string) ([]Round, bool) {
	m.mu.Lock()
	e, ok := m.recs[name]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.rounds), true
}

// run samples until ctx ends or the recording expires.
func (m *Manager) run(ctx context.Context, e *entry) {
	sampler := resource.Sampler{Options: e.spec.options(), Node: m.pods.Node}
	tick := time.NewTicker(e.spec.interval())
	defer tick.Stop()
	for {
		e.mu.Lock()
		expired := e.expires != nil && time.Now().After(*e.expires)
		e.mu.Unlock()
		if expired {
			slog.Info("recording expired", "recording", e.spec.Name)
			m.mu.Lock()
			if m.recs[e.spec.Name] == e {
				delete(m.recs, e.spec.Name)
			}
			m.mu.Unlock()
			return
		}
		m.sample(ctx, e, &sampler)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (m *Manager) sample(ctx context.Context, e *entry, sampler *resource.Sampler) {
	start := time.Now()
	targets, err := resource.Targets(ctx, m.pods, e.spec.Pods, e.spec.Containers)
	var rows []resource.PodStats
	if err == nil {
		var network map[string]resource.NetworkStats
		if m.network != nil {
			network = m.network()
		}
		rows = sampler.Round(targets, network)
	}
	crossed := e.thresholds(rows)

	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.err = err.Error()
		return
	}
	e.err = ""
	if time.Since(start) > e.spec.interval() {
		e.late++
	}
	e.crossed = crossed
	if len(e.rounds) == maxRounds {
		e.rounds = slices.Delete(e.rounds, 0, 1)
	}
	e.rounds = append(e.rounds, Round{At: start.UTC(), Rows: rows})
}

// thresholds returns the thresholds crossed in rows.
func (e *entry) thresholds(rows []resource.PodStats) map[string]bool {
	out := map[string]bool{}
	if len(e.spec.Thresholds) == 0 {
		return out
	}
	for _, row := range rows {
		for _, c := range row.Containers {
			m, err := resource.KeepFields(c, nil)
			if err != nil {
				continue
			}
			for _, t := range e.spec.Thresholds {
				v, ok := lookup(m, strings.Split(t.Metric, "."))
				if ok && ((t.Above != nil && v > *t.Above) || (t.Below != nil && v < *t.Below)) {
					out[fmt.Sprintf("%s:%s/%v", t.Name, row.Pod, m["name"])] = true
				}
			}
		}
	}
	return out
}

func lookup(m map[string]any, p []string) (float64, bool) {
	var x any = m
	for _, k := range p {
		mm, ok := x.(map[string]any)
		if !ok {
			return 0, false
		}
		x = mm[k]
	}
	v, ok := x.(float64)
	return v, ok
}

func (e *entry) view(node string) *Recording {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{Node: node, Samples: len(e.rounds), Late: e.late, Error: e.err, Pods: []string{}, Latest: []resource.PodStats{}}
	st.Crossed = slices.Sorted(maps.Keys(e.crossed))
	if n := len(e.rounds); n > 0 {
		st.Latest = e.rounds[n-1].Rows
		for _, r := range st.Latest {
			st.Pods = append(st.Pods, r.Pod)
		}
		st.First, st.Last = new(e.rounds[0].At), new(e.rounds[n-1].At)
	}
	return &Recording{Spec: e.spec, Created: e.created, Expires: e.expires, Status: st}
}
