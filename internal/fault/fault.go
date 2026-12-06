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

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/inject"
	"github.com/tsaarni/teletap/internal/pods"
)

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
	last    []install
	id      uint32
	target  pods.Target
	// peers and ports as last resolved, for the status of network faults.
	peerNets []string
	ports    []uint16
}

// Manager holds the faults and keeps the kernel state (tc, nftables, redirects, cgroup files, traced
// processes) in line with them, on a timer, on Trigger, and on changes.
type Manager struct {
	r       *pods.Resolver
	onPods  func([]*pods.Pod)
	mu      sync.Mutex
	order   []string
	faults  map[string]*faultEntry
	tc      map[string]*tcIface
	nft     map[string]*nftNS
	redir   map[string]*redirPod
	cgroups map[string]*cgroupFile
	inject  *inject.Tracer
	events  *event.Hub
	nextID  uint32
	fin     map[string]*finState
	trigger chan struct{}
	pending []pendingChange
	cleaned bool

	subMu sync.Mutex
	subs  map[chan Change]struct{}
}

// Change describes a fault that was installed, updated, removed or expired.
type Change struct {
	Time  time.Time
	Kind  string
	Fault *Fault
	Pods  []string
}

type pendingChange struct {
	Change
	name string
}

// New returns a Manager. onPods, if not nil, receives the pod list on each reconcile.
func New(r *pods.Resolver, onPods func([]*pods.Pod)) *Manager {
	m := &Manager{
		r:       r,
		onPods:  onPods,
		faults:  map[string]*faultEntry{},
		tc:      map[string]*tcIface{},
		nft:     map[string]*nftNS{},
		redir:   map[string]*redirPod{},
		cgroups: map[string]*cgroupFile{},
		fin:     map[string]*finState{},
		trigger: make(chan struct{}, 1),
		subs:    map[chan Change]struct{}{},
	}
	m.inject = inject.New(m.injected)
	return m
}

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

func (m *Manager) changed(kind, name string) {
	e := m.faults[name]
	if e == nil || !m.subscribed() {
		return
	}
	c := pendingChange{Time: time.Now(), Kind: kind, Pods: slices.Clone(e.status.Pods), name: name}
	if kind == "removed" || kind == "expired" {
		c.Fault = m.view(e)
	}
	m.pending = append(m.pending, c)
}

func (m *Manager) notify() {
	pending := m.pending
	m.pending = nil
	m.subMu.Lock()
	defer m.subMu.Unlock()
	for _, c := range pending {
		if c.Fault == nil {
			e := m.faults[c.name]
			if e == nil {
				continue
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
			default:
			}
		}
	}
}

func (m *Manager) Trigger() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// InstallPod applies the faults that match a new pod right away, ahead of the next reconcile, so the first
// packets of the pod are covered. Faults that act on whole connections (close=fin) or on containers
// (cgroup, syscall) are left to reconcile.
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
		if e.spec.isFin() || e.spec.onContainers() {
			continue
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

// Run reconciles every interval and on Trigger. It does not return.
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

// Put creates or updates a fault by name and applies it. Putting an unchanged spec keeps its state.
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

// Replace makes specs the complete set of faults and removes the others. On error, the specs before the
// failing one stay in place.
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

// Clear removes all faults and returns them.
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
		e.id = m.nextID
		e.last = nil
		if st := m.fin[spec.Name]; st != nil {
			st.stop()
			delete(m.fin, spec.Name)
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

// Delete removes a fault by name and returns it.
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

// Get returns the fault, or false if no fault has that name.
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
	if e.spec.Action.Cgroup != nil {
		f.Status.Cgroups = append([]CgroupInstall{}, e.status.Cgroups...)
		return f
	}
	if e.spec.Action.Syscall != nil {
		f.Status.Syscalls = []SyscallInstall{}
		if !e.spec.Disabled {
			f.Status.Syscalls = syscallInstalls(m.inject.Status(), e.id)
		}
		return f
	}
	n := &NetworkStatus{
		PeerNets: append([]string{}, e.peerNets...), Ports: append([]uint16{}, e.ports...), Installs: []Install{},
	}
	f.Status.Network = n
	for _, t := range sortedValues(m.tc) {
		if slices.ContainsFunc(t.installed, func(te tcEntry) bool { return te.ID == e.id }) {
			c := t.state.counts(e.id)
			n.Matched += c.Matched
			n.Answered += c.Answered
			n.Connections += c.Flows
		}
	}
	for _, t := range sortedValues(m.tc) {
		n.Installs = append(n.Installs, t.stats()[e.spec.Name]...)
	}
	for _, nf := range sortedValues(m.nft) {
		n.Installs = append(n.Installs, nf.stats()[e.spec.Name]...)
	}
	if st := m.fin[e.spec.Name]; st != nil {
		n.Connections = st.closed
		for _, c := range st.conns {
			if c.timer != nil {
				n.Matched++
			}
		}
		if st.err != "" {
			f.Status.Error = strings.TrimPrefix(f.Status.Error+", close: "+st.err, ", ")
		}
	}
	for _, rp := range sortedValues(m.redir) {
		if c, ok := rp.counts()[e.spec.Name]; ok {
			n.Matched += c[0]
			n.Connections += c[1]
			n.Installs = append(n.Installs,
				Install{Pod: rp.pod, Interface: "connect", Direction: Egress, Packets: c[1]})
		}
	}
	return f
}

// Shutdown removes all faults and their kernel state, restores the cgroup files they changed, and stops
// tracing processes.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range slices.Clone(m.order) {
		m.remove(name, "removed")
	}
	m.reconcile()
	// reconcile keeps the current state when it cannot list the pods. Cgroup files need no pods to restore.
	m.syncCgroups(nil)
	m.inject.Close()
}

func (m *Manager) reconcile() {
	ctx, cancel := ctxTimeout()
	defer cancel()
	defer m.notify()

	m.expire()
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

	w := m.collectWanted(ctx, local, alive)

	errs := map[string][]string{}
	note := func(faults []string, err error) {
		for _, f := range faults {
			errs[f] = append(errs[f], err.Error())
		}
	}
	syncGroup(m.tc, w.tc, w.tcNew, note, groupOps[tcEntry, *tcIface]{
		label:   func(t *tcIface) string { return t.pod + " " + t.dev },
		faultOf: func(e tcEntry) string { return e.Fault },
		stale:   func(_ string, t *tcIface) { t.apply(nil) },
	})
	syncGroup(m.nft, w.nft, w.nftNew, note, groupOps[nftEntry, *nftNS]{
		label:   func(n *nftNS) string { return n.pod },
		faultOf: func(e nftEntry) string { return e.Fault },
		stale: func(key string, n *nftNS) {
			if alive[key] {
				n.apply(nil)
			}
		},
	})
	m.inject.Set(w.rules, syscallTargets(w.syscall))
	cgInstalls, cgErrs := m.syncCgroups(w.cgroup)
	for name, e := range m.faults {
		e.status.Cgroups = cgInstalls[name]
	}
	for name, es := range cgErrs {
		errs[name] = append(errs[name], es...)
	}
	syncGroup(m.redir, w.redir, w.redirNew, note, groupOps[redirEntry, *redirPod]{
		label:   func(r *redirPod) string { return r.pod },
		faultOf: func(e redirEntry) string { return e.Fault },
		stale:   func(_ string, r *redirPod) { r.apply(nil) },
	})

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

func (m *Manager) expire() {
	now := time.Now()
	for _, name := range slices.Clone(m.order) {
		if e := m.faults[name]; e.expires != nil && now.After(*e.expires) {
			slog.Info("fault expired", "fault", name)
			m.remove(name, "expired")
		}
	}
}

// wanted is the desired kernel state per backend, keyed by sandbox (or
// sandbox/device for tc), plus the objects to create for new keys.
type wanted struct {
	tc       map[string][]tcEntry
	tcNew    map[string]*tcIface
	nft      map[string][]nftEntry
	nftNew   map[string]*nftNS
	redir    map[string][]redirEntry
	redirNew map[string]*redirPod
	cgroup   []cgroupWant
	syscall  map[string]*syscallWant
	// rules are those of all enabled syscall faults, matching or not.
	rules []*inject.Rule
}

func (m *Manager) collectWanted(ctx context.Context, local []*pods.Pod, alive map[string]bool) *wanted {
	w := &wanted{
		tc:       map[string][]tcEntry{},
		tcNew:    map[string]*tcIface{},
		nft:      map[string][]nftEntry{},
		nftNew:   map[string]*nftNS{},
		redir:    map[string][]redirEntry{},
		redirNew: map[string]*redirPod{},
		syscall:  map[string]*syscallWant{},
	}
	bySandbox := map[string]*pods.Pod{}
	for _, p := range local {
		bySandbox[p.Sandbox] = p
	}
	for _, name := range m.order {
		e := m.faults[name]
		e.status.Node = m.r.Node
		e.status.Pods = []string{}
		if e.spec.Disabled {
			e.status.Error = ""
			continue
		}
		installs := m.resolveOrKeep(ctx, name, e, local, alive)
		for _, in := range installs {
			if !slices.Contains(e.status.Pods, in.pod.Ref()) {
				e.status.Pods = append(e.status.Pods, in.pod.Ref())
			}
		}
		if e.spec.isFin() {
			m.syncFin(name, e, installs)
			continue
		}
		if e.spec.Action.Cgroup != nil {
			cw, errs := cgroupWants(e, installs, bySandbox)
			if len(errs) > 0 {
				e.status.Error = strings.TrimPrefix(e.status.Error+", "+strings.Join(errs, ", "), ", ")
			}
			w.cgroup = append(w.cgroup, cw...)
			continue
		}
		if e.spec.Action.Syscall != nil {
			r := e.rule()
			w.rules = append(w.rules, r)
			addSyscallWants(w.syscall, r, e, installs, bySandbox)
			continue
		}
		for _, in := range installs {
			w.add(name, e, in)
		}
	}
	return w
}

// resolveOrKeep resolves the fault. On failure it returns the last known
// installs whose pods are still alive.
func (m *Manager) resolveOrKeep(ctx context.Context, name string, e *faultEntry, local []*pods.Pod, alive map[string]bool) []install {
	installs, err := m.resolve(ctx, e, local)
	if err == nil {
		e.status.Error = ""
		e.last = installs
		return installs
	}
	if e.status.Error != err.Error() {
		slog.Warn("resolving fault failed, keeping last state", "fault", name, "err", err)
	}
	e.status.Error = err.Error()
	var kept []install
	for _, in := range e.last {
		if alive[in.pod.Sandbox] {
			kept = append(kept, in)
		}
	}
	return kept
}

func (w *wanted) add(name string, e *faultEntry, in install) {
	if e.spec.Action.Redirect != "" {
		key := in.pod.Sandbox
		w.redir[key] = append(w.redir[key], e.redirEntry(in))
		w.redirNew[key] = &redirPod{pid: in.pod.PID, pod: in.pod.Ref()}
		return
	}
	if e.spec.Action.Reject {
		key := in.pod.Sandbox
		w.nft[key] = append(w.nft[key], nftEntry{Fault: name, Egress: in.egress, Match: in.mt})
		w.nftNew[key] = &nftNS{pid: in.pod.PID, pod: in.pod.Ref()}
		return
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
	w.tc[key] = append(w.tc[key], e.tcEntry(in.mt, netem))
	w.tcNew[key] = t
}

type groupOps[E any, T interface{ apply([]E) error }] struct {
	label   func(T) string
	faultOf func(E) string
	stale   func(key string, t T)
}

// syncGroup applies the wanted entries to each backend object, creating
// missing ones from fresh, and tears down objects with no entries left.
func syncGroup[E any, T interface{ apply([]E) error }](
	cur map[string]T, want map[string][]E, fresh map[string]T,
	note func([]string, error), ops groupOps[E, T],
) {
	for key, entries := range want {
		t, ok := cur[key]
		if !ok {
			t = fresh[key]
			cur[key] = t
		}
		if err := t.apply(entries); err != nil {
			slog.Warn("applying faults failed", "target", ops.label(t), "err", err)
			var fs []string
			for _, e := range entries {
				fs = append(fs, ops.faultOf(e))
			}
			note(fs, fmt.Errorf("%s: %w", ops.label(t), err))
		}
	}
	for key, t := range cur {
		if _, ok := want[key]; !ok {
			ops.stale(key, t)
			delete(cur, key)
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

func (m *Manager) resolve(ctx context.Context, e *faultEntry, local []*pods.Pod) (
	[]install, error,
) {
	targets, mt, err := m.r.Resolve(ctx, e.spec.Selection, local)
	if err != nil {
		return nil, err
	}
	if e.spec.onContainers() {
		out := make([]install, len(targets))
		for i, p := range targets {
			out[i] = install{pod: p}
		}
		return out, nil
	}
	e.peerNets = nil
	for _, n := range mt.Nets {
		e.peerNets = append(e.peerNets, n.String())
	}
	e.ports = mt.Ports
	if t := e.spec.Action.Redirect; t != "" {
		if e.target, err = m.r.Target(ctx, t); err != nil {
			return nil, err
		}
	}
	egress, ingress := e.spec.sides()
	var out []install
	for _, p := range targets {
		if p.HostNetwork {
			continue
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

func (m *Manager) CleanupStale() {
	cleanupTC(0)
}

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

func (e *faultEntry) redirEntry(in install) redirEntry {
	pct := 0
	if e.spec.Match != nil {
		pct = e.spec.Match.ConnectionsPct
	}
	return redirEntry{Fault: e.spec.Name, Match: in.mt, Pct: pct, Target: e.target}
}

func (e *faultEntry) tcEntry(mt pods.Match, netem NetemSpec) tcEntry {
	return tcEntry{Fault: e.spec.Name, ID: e.id, Match: mt, Netem: netem, Cond: e.spec.Match,
		Close: e.spec.Action.Close, DNSAnswer: e.spec.Action.DNSAnswer}
}
