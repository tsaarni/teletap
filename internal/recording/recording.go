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

	"github.com/tsaarni/teletap/internal/event"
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
	Perf        bool         `json:"perf,omitempty"`
	Thresholds  []Threshold  `json:"thresholds,omitempty"`
}

// Threshold is a limit on a gauge field of the containers, checked on every sample. Exactly one of Above
// and Below is set. ForS: how long a change must hold.
type Threshold struct {
	Name   string   `json:"name"`
	Metric string   `json:"metric"`
	Above  *float64 `json:"above,omitempty"`
	Below  *float64 `json:"below,omitempty"`
	ForS   float64  `json:"for_s,omitempty"`
}

func (s *Spec) options() resource.Options {
	return resource.Options{
		Processes: s.Processes, Smaps: s.Smaps, Threads: s.Threads,
		Mountpoints: s.Mountpoints, Files: s.Files, Perf: s.Perf,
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
		case !(t.ForS >= 0):
			return fmt.Errorf("threshold %s: for_s must not be negative", t.Name)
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
	events  *event.Hub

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
	crossed map[string]check     // by "<threshold>:<pod>/<container>"
	pending map[string]time.Time // when a container's change of state began, of thresholds with for_s
	err     string
}

// New returns a Manager that publishes threshold events to events. network returns the tracing totals by
// pod. Both may be nil.
func New(r *pods.Resolver, network func() map[string]resource.NetworkStats, events *event.Hub) *Manager {
	return &Manager{pods: r, network: network, events: events, recs: map[string]*entry{}}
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
	e := &entry{spec: spec, created: time.Now().UTC(), expires: expiry(spec), stop: cancel,
		crossed: map[string]check{}, pending: map[string]time.Time{}}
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
	defer sampler.Close()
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
	checks := e.thresholds(rows)

	e.mu.Lock()
	if err != nil {
		e.err = err.Error()
		e.mu.Unlock()
		return
	}
	e.err = ""
	if time.Since(start) > e.spec.interval() {
		e.late++
	}
	var events []*event.Event
	sampled := map[string]bool{}
	for _, t := range targets {
		sampled[t.Pod.Ref()] = true
	}
	e.crossed, e.pending, events = crossings(e.crossed, e.pending, checks, sampled, start)
	if len(e.rounds) == maxRounds {
		e.rounds = slices.Delete(e.rounds, 0, 1)
	}
	e.rounds = append(e.rounds, Round{At: start.UTC(), Rows: rows})
	e.mu.Unlock()

	if m.events != nil {
		for _, ev := range events {
			ev.Time, ev.RecordingName = start.UTC(), e.spec.Name
			m.events.Publish(ev)
		}
	}
}

// check is a threshold compared with the metric of one container in one sample.
type check struct {
	threshold, metric, pod, container string
	value, limit                      float64
	hasValue, over                    bool
	hold                              time.Duration // for_s
}

func (c check) event(name string) *event.Event {
	return &event.Event{
		EventName: name, Pod: c.pod, Container: c.container, ThresholdName: c.threshold,
		Metric: c.metric, MetricValue: new(c.value), ThresholdValue: new(c.limit),
	}
}

// crossings returns the thresholds crossed now, the pending changes of state and the events since
// crossed. A change takes effect once it has held for the threshold's for_s.
func crossings(crossed map[string]check, pending map[string]time.Time, checks map[string]check,
	sampled map[string]bool, now time.Time) (map[string]check, map[string]time.Time, []*event.Event) {
	nowCrossed := map[string]check{}
	nowPending := map[string]time.Time{}
	// A container without a value keeps its state while its pod is sampled (it may restart), then goes
	// silently. Its pending change starts over.
	for k, c := range crossed {
		if !checks[k].hasValue && sampled[c.pod] {
			nowCrossed[k] = c
		}
	}
	var events []*event.Event
	for _, k := range slices.Sorted(maps.Keys(checks)) {
		c := checks[k]
		if !c.hasValue {
			continue
		}
		old, was := crossed[k]
		if c.over == was {
			if was {
				nowCrossed[k] = c
			}
			continue
		}
		since, ok := pending[k]
		if !ok {
			since = now
		}
		if now.Sub(since) < c.hold {
			nowPending[k] = since
			if was {
				nowCrossed[k] = old
			}
			continue
		}
		if c.over {
			nowCrossed[k] = c
			events = append(events, c.event(event.ThresholdCrossed))
		} else {
			events = append(events, c.event(event.ThresholdCleared))
		}
	}
	return nowCrossed, nowPending, events
}

// thresholds checks every threshold on every container in rows, by "<threshold>:<pod>/<container>".
func (e *entry) thresholds(rows []resource.PodStats) map[string]check {
	out := map[string]check{}
	if len(e.spec.Thresholds) == 0 {
		return out
	}
	for _, row := range rows {
		for _, c := range row.Containers {
			m, err := resource.KeepFields(c, nil)
			if err != nil {
				continue
			}
			name, _ := m["container"].(string)
			for _, t := range e.spec.Thresholds {
				ck := check{threshold: t.Name, metric: t.Metric, pod: row.Pod, container: name,
					hold: time.Duration(t.ForS * float64(time.Second))}
				ck.value, ck.hasValue = lookup(m, strings.Split(t.Metric, "."))
				if t.Above != nil {
					ck.limit, ck.over = *t.Above, ck.hasValue && ck.value > *t.Above
				} else {
					ck.limit, ck.over = *t.Below, ck.hasValue && ck.value < *t.Below
				}
				out[fmt.Sprintf("%s:%s/%s", t.Name, row.Pod, name)] = ck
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
	st.Crossed = slices.AppendSeq([]string{}, maps.Keys(e.crossed))
	slices.Sort(st.Crossed)
	if n := len(e.rounds); n > 0 {
		st.Latest = e.rounds[n-1].Rows
		for _, r := range st.Latest {
			st.Pods = append(st.Pods, r.Pod)
		}
		st.First, st.Last = new(e.rounds[0].At), new(e.rounds[n-1].At)
	}
	return &Recording{Spec: e.spec, Created: e.created, Expires: e.expires, Status: st}
}
