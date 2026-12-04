// Package fault keeps named network faults in memory and reconciles them
// continuously against the pods on this node. Actions are installed by
// backends: tc (tc.go: netem qdiscs and the TCX classifier of classify.c,
// which also makes DNS answers and resets), nftables (nft.go: reject),
// cgroup connect hooks (redirect.go) and teletap itself on sockets
// (closer.go: close=fin). kill.go ends connections once.
package fault

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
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
	last    []install   // last successful resolution, kept on transient errors
	id      uint32      // changes with the spec: key of classifier state and counters
	target  pods.Target // resolved redirect target
}

type Manager struct {
	r       *pods.Resolver
	onPods  func([]*pods.Pod)
	mu      sync.Mutex
	order   []string
	faults  map[string]*faultEntry
	tc      map[string]*tcIface  // sandbox + interface -> installed qdiscs
	nft     map[string]*nftNS    // sandbox -> installed nftables table
	redir   map[string]*redirPod // sandbox -> connect programs on the pod's cgroup
	nextID  uint32
	fin     map[string]*finState // fault -> connections of a close="fin" fault
	trigger chan struct{}
	pending []pendingChange // since the last reconcile, sent at its end
	cleaned bool            // the pods' leftovers of a previous instance are removed

	subMu sync.Mutex
	subs  map[chan Change]struct{}
}

// Change is a fault installed (created), updated, removed or expired.
type Change struct {
	Time  time.Time
	Kind  string   // installed, updated, removed, expired
	Fault *Fault   // after the change; as it was for removed and expired
	Pods  []string // the local pods it affected before or affects after the change
}

// pendingChange is a change waiting for the reconcile that resolves its pods.
type pendingChange struct {
	Change
	name string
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
		redir:   map[string]*redirPod{},
		fin:     map[string]*finState{},
		trigger: make(chan struct{}, 1),
		subs:    map[chan Change]struct{}{},
	}
}

// Subscribe returns a channel receiving fault changes, sent after the
// reconcile that applies them. Changes are dropped for a subscriber that
// falls behind, so it can't stall the manager.
func (m *Manager) Subscribe() chan Change {
	ch := make(chan Change, 64)
	m.subMu.Lock()
	m.subs[ch] = struct{}{}
	m.subMu.Unlock()
	return ch
}

func (m *Manager) Unsubscribe(ch chan Change) {
	m.subMu.Lock()
	delete(m.subs, ch)
	m.subMu.Unlock()
}

func (m *Manager) subscribed() bool {
	m.subMu.Lock()
	defer m.subMu.Unlock()
	return len(m.subs) > 0
}

// changed records a change of fault name, to be sent after the next
// reconcile. Called with m.mu held, before the change is made.
func (m *Manager) changed(kind, name string) {
	e := m.faults[name]
	if e == nil || !m.subscribed() {
		return
	}
	c := pendingChange{Change: Change{Time: time.Now(), Kind: kind, Pods: slices.Clone(e.status.Pods)}, name: name}
	if kind == "removed" || kind == "expired" {
		c.Fault = m.view(e)
	}
	m.pending = append(m.pending, c)
}

// notify sends the pending changes, with installed and updated faults as they
// are now. Called with m.mu held, after reconcile.
func (m *Manager) notify() {
	pending := m.pending
	m.pending = nil
	m.subMu.Lock()
	defer m.subMu.Unlock()
	for _, c := range pending {
		if c.Fault == nil {
			e := m.faults[c.name]
			if e == nil {
				continue // removed again since
			}
			c.Fault = m.view(e)
			for _, p := range c.Fault.Status.Pods {
				if !slices.Contains(c.Pods, p) {
					c.Pods = append(c.Pods, p)
				}
			}
		}
		for ch := range m.subs {
			select {
			case ch <- c.Change:
			default: // slow subscriber: drop rather than block
			}
		}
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
	var redirWant []redirEntry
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
		if e.spec.isFin() {
			continue // its connections are picked when established
		}
		for _, in := range installs {
			if e.spec.Action.Redirect != "" {
				redirWant = append(redirWant, e.redirEntry(in))
				continue
			}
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
			tcWant[key] = append(tcWant[key], e.tcEntry(in.mt, netem))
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
	if len(redirWant) > 0 {
		rp, ok := m.redir[p.Sandbox]
		if !ok {
			rp = &redirPod{pid: p.PID, pod: p.Ref()}
			m.redir[p.Sandbox] = rp
		}
		if err := rp.apply(redirWant); err != nil {
			slog.Warn("nri fast-path redirect apply failed", "pod", p.Ref(), "err", err)
		} else {
			slog.Info("nri fast-path installed redirect fault", "pod", p.Ref())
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
			m.remove(name, "removed")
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
		m.remove(name, "removed")
	}
	slog.Info("faults cleared")
	m.reconcile()
	return removed
}

func (m *Manager) set(spec Spec) error {
	e, ok := m.faults[spec.Name]
	if !ok || !specEqual(e.spec, spec) {
		if !ok {
			e = &faultEntry{created: time.Now()}
			m.faults[spec.Name] = e
			m.changed("installed", spec.Name)
		} else {
			m.changed("updated", spec.Name)
		}
		m.nextID++
		e.id = m.nextID // counting starts over
		e.last = nil    // selectors may have changed
		if st := m.fin[spec.Name]; st != nil {
			st.stop()
			delete(m.fin, spec.Name) // count again under the new spec
		}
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
	m.remove(name, "removed")
	slog.Info("fault deleted", "fault", name)
	m.reconcile()
	return v, true
}

func (m *Manager) remove(name, kind string) {
	m.changed(kind, name)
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
	for _, t := range sortedValues(m.tc) {
		if slices.ContainsFunc(t.installed, func(te tcEntry) bool { return te.ID == e.id }) {
			c := t.state.counts(e.id)
			f.Status.Matched += c.Matched
			f.Status.Answered += c.Answered
			f.Status.Connections += c.Flows
		}
	}
	for _, t := range sortedValues(m.tc) {
		f.Status.Installs = append(f.Status.Installs, t.stats()[e.spec.Name]...)
	}
	for _, n := range sortedValues(m.nft) {
		f.Status.Installs = append(f.Status.Installs, n.stats()[e.spec.Name]...)
	}
	if st := m.fin[e.spec.Name]; st != nil {
		f.Status.Connections = st.closed
		for _, c := range st.conns {
			if c.timer != nil {
				f.Status.Matched++
			}
		}
		if st.err != "" {
			f.Status.Error = strings.TrimPrefix(f.Status.Error+", close: "+st.err, ", ")
		}
	}
	for _, rp := range sortedValues(m.redir) {
		if c, ok := rp.counts()[e.spec.Name]; ok {
			f.Status.Matched += c[0]
			f.Status.Connections += c[1]
			f.Status.Installs = append(f.Status.Installs,
				Install{Pod: rp.pod, Interface: "cgroup", Direction: Egress, Packets: c[1]})
		}
	}
	return f
}

// Shutdown removes everything teletap installed.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range slices.Clone(m.order) {
		m.remove(name, "removed")
	}
	m.reconcile()
}

// reconcile makes the installed qdiscs and nftables rules match the faults.
// Called with m.mu held.
func (m *Manager) reconcile() {
	ctx, cancel := ctxTimeout()
	defer cancel()
	defer m.notify()

	now := time.Now()
	for _, name := range slices.Clone(m.order) {
		if e := m.faults[name]; e.expires != nil && now.After(*e.expires) {
			slog.Info("fault expired", "fault", name)
			m.remove(name, "expired")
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
	if !m.cleaned {
		m.cleaned = true
		m.cleanupPods(local)
	}
	alive := map[string]bool{}
	for _, p := range local {
		alive[p.Sandbox] = true
	}

	tcWant := map[string][]tcEntry{}
	tcNew := map[string]*tcIface{}
	nftWant := map[string][]nftEntry{}
	nftNew := map[string]*nftNS{}
	redirWant := map[string][]redirEntry{}
	redirNew := map[string]*redirPod{}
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
		if e.spec.isFin() {
			for _, in := range installs {
				if !slices.Contains(e.status.Pods, in.pod.Ref()) {
					e.status.Pods = append(e.status.Pods, in.pod.Ref())
				}
			}
			m.syncFin(name, e, installs)
			continue
		}
		for _, in := range installs {
			if !slices.Contains(e.status.Pods, in.pod.Ref()) {
				e.status.Pods = append(e.status.Pods, in.pod.Ref())
			}
			if e.spec.Action.Redirect != "" {
				key := in.pod.Sandbox
				redirWant[key] = append(redirWant[key], e.redirEntry(in))
				redirNew[key] = &redirPod{pid: in.pod.PID, pod: in.pod.Ref()}
				continue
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
			entry := e.tcEntry(in.mt, netem)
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
	for key, want := range redirWant {
		rp, ok := m.redir[key]
		if !ok {
			rp = redirNew[key]
			m.redir[key] = rp
		}
		if err := rp.apply(want); err != nil {
			slog.Warn("applying redirect faults failed", "pod", rp.pod, "err", err)
			var fs []string
			for _, w := range want {
				fs = append(fs, w.Fault)
			}
			note(fs, fmt.Errorf("%s: %w", rp.pod, err))
		}
	}
	for key, rp := range m.redir {
		if _, ok := redirWant[key]; !ok {
			rp.apply(nil)
			delete(m.redir, key)
		}
	}
	for name, st := range m.fin {
		if e := m.faults[name]; e == nil || !e.spec.isFin() || e.spec.Disabled {
			st.stop()
			delete(m.fin, name)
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
		if t := e.spec.Action.Redirect; t != "" {
			if addr, _, err := pods.ParseTarget(t); err == nil && net.ParseIP(addr) == nil {
				if sel, err := pods.ParseSelector(addr); err == nil {
					sels = append(sels, sel)
				}
			}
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
	if t := e.spec.Action.Redirect; t != "" {
		if e.target, err = m.r.Target(ctx, t); err != nil {
			return nil, err
		}
	}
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

// CleanupStale removes qdiscs left by a previous instance in the node netns.
// Those in the pods' netns, and their nftables tables, are removed by the
// first reconcile pass that lists the pods, before it installs anything: the
// pods are known only once NRI has synchronized.
func (m *Manager) CleanupStale() {
	cleanupTC(0)
}

// cleanupPods removes qdiscs and nftables tables left by a previous instance
// in the netns of the pods. Pods we already installed into (a new pod, from
// NRI before this pass) are skipped: they have no leftovers.
func (m *Manager) cleanupPods(local []*pods.Pod) {
	for _, p := range local {
		_, tc := m.tc[p.Sandbox+"/eth0"]
		_, nft := m.nft[p.Sandbox]
		if !p.HostNetwork && !tc && !nft {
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

// redirEntry is the fault's redirect for one install.
func (e *faultEntry) redirEntry(in install) redirEntry {
	pct := 0
	if e.spec.Match != nil {
		pct = e.spec.Match.ConnectionsPct
	}
	return redirEntry{Fault: e.spec.Name, Match: in.mt, Pct: pct, Target: e.target}
}

// tcEntry is the fault's install on one interface.
func (e *faultEntry) tcEntry(mt pods.Match, netem NetemSpec) tcEntry {
	return tcEntry{Fault: e.spec.Name, ID: e.id, Match: mt, Netem: netem, Cond: e.spec.Match,
		Close: e.spec.Action.Close, DNSAnswer: e.spec.Action.DNSAnswer}
}
