// Package fault keeps named network faults in memory and reconciles them
// continuously against the pods on this node. Actions are installed by
// backends: tc (tc.go: netem, and BPF match conditions and DNS answers from
// cond.go) and nftables (nft.go: reject). kill.go resets connections once.
package fault

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"teletap/internal/pods"
)

// install is one place a fault applies: one side of one pod.
type install struct {
	pod    *pods.Pod
	egress bool
	mt     pods.Match
}

type faultEntry struct {
	spec    Spec
	created time.Time
	expires *time.Time
	status  Status
	last    []install // last successful resolution, kept on transient errors
	cond    *condProg // BPF program of the match conditions, nil if none
}

type Manager struct {
	r       *pods.Resolver
	onPods  func([]*pods.Pod)
	mu      sync.Mutex
	order   []string
	faults  map[string]*faultEntry
	tc      map[string]*tcIface // sandbox + interface -> installed qdiscs
	nft     map[string]*nftNS   // sandbox -> installed nftables table
	trigger chan struct{}
}

// New returns a fault manager. onPods, if not nil, is called with the local
// pods on every reconcile pass.
func New(r *pods.Resolver, onPods func([]*pods.Pod)) *Manager {
	return &Manager{
		r:       r,
		onPods:  onPods,
		faults:  map[string]*faultEntry{},
		tc:      map[string]*tcIface{},
		nft:     map[string]*nftNS{},
		trigger: make(chan struct{}, 1),
	}
}

// Trigger schedules an immediate reconcile pass (coalesced).
func (m *Manager) Trigger() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// InstallPod synchronously installs any matching active faults onto a single
// newly created pod (called from the NRI RunPodSandbox hook before containers
// start). Resolution reads from the in-memory selector watch cache so this
// completes in milliseconds without API calls.
func (m *Manager) InstallPod(p *pods.Pod) {
	if p == nil || p.HostNetwork {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.order) == 0 {
		return
	}

	single := []*pods.Pod{p}
	tcWant := map[string][]tcEntry{}
	tcNew := map[string]*tcIface{}
	var nftWant []nftEntry
	for _, name := range m.order {
		e := m.faults[name]
		if e.spec.Disabled {
			continue
		}
		installs, err := m.resolve(ctx, e, single)
		if err != nil {
			slog.Warn("nri fast-path resolve failed", "fault", name, "pod", p.Ref(), "err", err)
			continue
		}
		for _, in := range installs {
			if e.spec.Action.Reject {
				nftWant = append(nftWant, nftEntry{Fault: name, Egress: in.egress, Match: in.mt})
				continue
			}
			t := &tcIface{pid: in.pod.PID, dev: "eth0", pod: in.pod.Ref(), direction: Egress}
			if !in.egress {
				t = &tcIface{pid: 0, dev: in.pod.HostVeth, pod: in.pod.Ref(), direction: Ingress}
			}
			key := in.pod.Sandbox + "/" + t.dev
			var netem NetemSpec
			if e.spec.Action.Netem != nil {
				netem = *e.spec.Action.Netem
			}
			tcWant[key] = append(tcWant[key], tcEntry{Fault: name, Match: in.mt, Netem: netem, Prog: e.cond.prog()})
			tcNew[key] = t
		}
	}
	for key, want := range tcWant {
		t, ok := m.tc[key]
		if !ok {
			t = tcNew[key]
			m.tc[key] = t
		}
		if err := t.apply(want); err != nil {
			slog.Warn("nri fast-path tc apply failed", "pod", p.Ref(), "interface", t.dev, "err", err)
		} else {
			slog.Info("nri fast-path installed tc fault", "pod", p.Ref(), "interface", t.dev, "faults", entryFaults(want))
		}
	}
	if len(nftWant) > 0 {
		n, ok := m.nft[p.Sandbox]
		if !ok {
			n = &nftNS{pid: p.PID, pod: p.Ref()}
			m.nft[p.Sandbox] = n
		}
		if err := n.apply(nftWant); err != nil {
			slog.Warn("nri fast-path nft apply failed", "pod", p.Ref(), "err", err)
		} else {
			slog.Info("nri fast-path installed reject fault", "pod", p.Ref())
		}
	}
}

// Run reconciles on trigger events and every interval until the process ends.
func (m *Manager) Run(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-m.trigger:
		}
		m.mu.Lock()
		m.reconcile()
		m.mu.Unlock()
	}
}

// Put creates or updates a fault. A new fault goes last in order.
func (m *Manager) Put(spec Spec) (*Fault, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.set(spec); err != nil {
		return nil, err
	}
	slog.Info("fault set", "fault", spec.Name, "spec", specJSON(spec))
	m.reconcile()
	return m.view(m.faults[spec.Name]), nil
}

// Replace sets the complete, ordered list of faults. Unchanged faults stay
// installed untouched.
func (m *Manager) Replace(specs []Spec) ([]*Fault, error) {
	names := map[string]bool{}
	for i := range specs {
		if err := specs[i].validate(); err != nil {
			return nil, fmt.Errorf("fault %q: %w", specs[i].Name, err)
		}
		if names[specs[i].Name] {
			return nil, fmt.Errorf("duplicate fault name %q", specs[i].Name)
		}
		names[specs[i].Name] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range slices.Clone(m.order) {
		if !names[name] {
			m.remove(name)
		}
	}
	m.order = nil
	var err error
	for _, spec := range specs {
		if err = m.set(spec); err != nil {
			err = fmt.Errorf("fault %q: %w", spec.Name, err)
			break
		}
	}
	slog.Info("faults replaced", "faults", m.order)
	m.reconcile()
	return m.viewAll(), err
}

// Clear removes all faults and returns them as they were.
func (m *Manager) Clear() []*Fault {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := m.viewAll()
	for _, name := range slices.Clone(m.order) {
		m.remove(name)
	}
	slog.Info("faults cleared")
	m.reconcile()
	return removed
}

func (m *Manager) set(spec Spec) error {
	e, ok := m.faults[spec.Name]
	if !ok || !specEqual(e.spec, spec) {
		cond, err := loadCond(spec)
		if err != nil {
			return err
		}
		if !ok {
			e = &faultEntry{created: time.Now()}
			m.faults[spec.Name] = e
		}
		e.cond.close()
		e.cond = cond
		e.last = nil // selectors may have changed
	}
	if !slices.Contains(m.order, spec.Name) {
		m.order = append(m.order, spec.Name)
	}
	e.spec = spec
	e.expires = nil
	if spec.TTLSec > 0 {
		exp := time.Now().Add(time.Duration(spec.TTLSec * float64(time.Second)))
		e.expires = &exp
	}
	return nil
}

// Delete removes a fault and returns it as it was.
func (m *Manager) Delete(name string) (*Fault, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.faults[name]
	if !ok {
		return nil, false
	}
	v := m.view(e)
	m.remove(name)
	slog.Info("fault deleted", "fault", name)
	m.reconcile()
	return v, true
}

func (m *Manager) remove(name string) {
	if e, ok := m.faults[name]; ok {
		e.cond.close() // the kernel keeps attached programs until the filters go
	}
	delete(m.faults, name)
	m.order = slices.DeleteFunc(m.order, func(n string) bool { return n == name })
}

func (m *Manager) Get(name string) (*Fault, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.faults[name]
	if !ok {
		return nil, false
	}
	return m.view(e), true
}

func (m *Manager) List() []*Fault {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.viewAll()
}

func (m *Manager) viewAll() []*Fault {
	out := []*Fault{}
	for _, name := range m.order {
		out = append(out, m.view(m.faults[name]))
	}
	return out
}

func (m *Manager) view(e *faultEntry) *Fault {
	f := &Fault{Spec: e.spec, Created: e.created, Expires: e.expires, Status: e.status}
	f.Status.Installs = []Install{}
	f.Status.Matched, f.Status.Answered = e.cond.hits()
	for _, t := range sortedValues(m.tc) {
		f.Status.Installs = append(f.Status.Installs, t.stats()[e.spec.Name]...)
	}
	for _, n := range sortedValues(m.nft) {
		f.Status.Installs = append(f.Status.Installs, n.stats()[e.spec.Name]...)
	}
	return f
}

// Shutdown removes everything teletap installed.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range slices.Clone(m.order) {
		m.remove(name)
	}
	m.reconcile()
}

// reconcile makes the installed qdiscs and nftables rules match the faults.
// Called with m.mu held.
func (m *Manager) reconcile() {
	ctx, cancel := ctxTimeout()
	defer cancel()

	now := time.Now()
	for _, name := range slices.Clone(m.order) {
		if e := m.faults[name]; e.expires != nil && now.After(*e.expires) {
			slog.Info("fault expired", "fault", name)
			m.remove(name)
		}
	}
	m.syncWatches(ctx)
	local, err := m.r.List(ctx)
	if err != nil {
		slog.Error("reconcile: listing pods failed, keeping current state", "err", err)
		return
	}
	if m.onPods != nil {
		m.onPods(local)
	}
	alive := map[string]bool{}
	for _, p := range local {
		alive[p.Sandbox] = true
	}

	tcWant := map[string][]tcEntry{}
	tcNew := map[string]*tcIface{}
	nftWant := map[string][]nftEntry{}
	nftNew := map[string]*nftNS{}
	for _, name := range m.order {
		e := m.faults[name]
		e.status.Node = m.r.Node
		e.status.Pods = []string{}
		if e.spec.Disabled {
			e.status.Error = ""
			continue
		}
		installs, err := m.resolve(ctx, e, local)
		if err != nil {
			if e.status.Error != err.Error() {
				slog.Warn("resolving fault failed, keeping last state", "fault", name, "err", err)
			}
			e.status.Error = err.Error()
			installs = nil
			for _, in := range e.last {
				if alive[in.pod.Sandbox] {
					installs = append(installs, in)
				}
			}
		} else {
			e.status.Error = ""
			e.last = installs
		}
		for _, in := range installs {
			if !slices.Contains(e.status.Pods, in.pod.Ref()) {
				e.status.Pods = append(e.status.Pods, in.pod.Ref())
			}
			if e.spec.Action.Reject {
				key := in.pod.Sandbox
				nftWant[key] = append(nftWant[key], nftEntry{Fault: name, Egress: in.egress, Match: in.mt})
				nftNew[key] = &nftNS{pid: in.pod.PID, pod: in.pod.Ref()}
				continue
			}
			t := &tcIface{pid: in.pod.PID, dev: "eth0", pod: in.pod.Ref(), direction: Egress}
			if !in.egress {
				t = &tcIface{pid: 0, dev: in.pod.HostVeth, pod: in.pod.Ref(), direction: Ingress}
			}
			key := in.pod.Sandbox + "/" + t.dev
			var netem NetemSpec
			if e.spec.Action.Netem != nil {
				netem = *e.spec.Action.Netem
			}
			entry := tcEntry{Fault: name, Match: in.mt, Netem: netem, Prog: e.cond.prog()}
			tcWant[key] = append(tcWant[key], entry)
			tcNew[key] = t
		}
	}

	errs := map[string][]string{}
	note := func(faults []string, err error) {
		for _, f := range faults {
			errs[f] = append(errs[f], err.Error())
		}
	}
	for key, want := range tcWant {
		t, ok := m.tc[key]
		if !ok {
			t = tcNew[key]
			m.tc[key] = t
		}
		if err := t.apply(want); err != nil {
			slog.Warn("applying tc faults failed", "pod", t.pod, "interface", t.dev, "err", err)
			note(entryFaults(want), fmt.Errorf("%s %s: %w", t.pod, t.dev, err))
		}
	}
	for key, t := range m.tc {
		if _, ok := tcWant[key]; !ok {
			t.apply(nil) // pod gone or no faults left, errors expected if gone
			delete(m.tc, key)
		}
	}
	for key, want := range nftWant {
		n, ok := m.nft[key]
		if !ok {
			n = nftNew[key]
			m.nft[key] = n
		}
		if err := n.apply(want); err != nil {
			slog.Warn("applying reject faults failed", "pod", n.pod, "err", err)
			var fs []string
			for _, w := range want {
				fs = append(fs, w.Fault)
			}
			note(fs, fmt.Errorf("%s: %w", n.pod, err))
		}
	}
	for key, n := range m.nft {
		if _, ok := nftWant[key]; !ok {
			if alive[key] {
				n.apply(nil)
			}
			delete(m.nft, key)
		}
	}
	for name, es := range errs {
		if e, ok := m.faults[name]; ok {
			if e.status.Error != "" {
				es = append([]string{e.status.Error}, es...)
			}
			e.status.Error = strings.Join(es, ", ")
		}
	}
}

func (m *Manager) syncWatches(ctx context.Context) {
	var sels []pods.Selector
	for _, name := range m.order {
		e := m.faults[name]
		if e.spec.Disabled {
			continue
		}
		if ps, err := pods.ParseSelectors(e.spec.Pods); err == nil {
			sels = append(sels, ps...)
		}
		if ps, err := pods.ParseSelectors(e.spec.Peers); err == nil {
			sels = append(sels, ps...)
		}
	}
	m.r.SyncSelectors(ctx, sels)
}

// resolve computes where a fault is installed on this node.
func (m *Manager) resolve(ctx context.Context, e *faultEntry, local []*pods.Pod) (
	[]install, error,
) {
	targets, mt, err := m.r.Resolve(ctx, e.spec.Selection, local)
	if err != nil {
		return nil, err
	}
	e.status.PeerNets = []string{}
	for _, n := range mt.Nets {
		e.status.PeerNets = append(e.status.PeerNets, n.String())
	}
	e.status.Ports = mt.Ports
	egress, ingress := e.spec.sides()
	var out []install
	for _, p := range targets {
		if p.HostNetwork {
			continue // no own interfaces to install on
		}
		if egress {
			out = append(out, install{pod: p, egress: true, mt: mt})
		}
		if ingress {
			if p.HostVeth == "" {
				return nil, fmt.Errorf("%s: host veth not found", p.Ref())
			}
			out = append(out, install{pod: p, egress: false, mt: mt})
		}
	}
	return out, nil
}

// CleanupStale removes qdiscs and nftables tables left by a previous
// instance, in the node netns and in the netns of all local pods.
func (m *Manager) CleanupStale() {
	ctx, cancel := ctxTimeout()
	defer cancel()
	cleanupTC(0)
	local, err := m.r.List(ctx)
	if err != nil {
		slog.Error("cleanup: listing pods failed", "err", err)
		return
	}
	for _, p := range local {
		if !p.HostNetwork {
			cleanupTC(p.PID)
			cleanupNft(p.PID)
		}
	}
}

// ctxTimeout is the deadline for one reconcile pass or request resolution.
func ctxTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func specEqual(a, b Spec) bool {
	return specJSON(a) == specJSON(b)
}

func specJSON(s Spec) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func sortedValues[V any](m map[string]V) []V {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]V, 0, len(m))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}
