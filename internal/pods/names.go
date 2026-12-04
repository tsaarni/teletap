package pods

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Names for IPs, as recorded in captures: pods <pod>.<namespace>.pod,
// Services <svc>.<namespace>.svc. Valid host names that don't collide with
// cluster DNS (.cluster.local).

const (
	// nameRefresh is how often the names may be listed again on a miss.
	// Misses count too: external and node IPs never resolve.
	nameRefresh = 30 * time.Second
	// nameTimeout bounds a refresh, which callers may wait for.
	nameTimeout = 5 * time.Second
)

// nameCache maps IPs to names, refreshed lazily on a miss at most once every
// nameRefresh. The zero value is ready to use.
type nameCache struct {
	// load lists the names; nil: the Resolver's loadNames. now is the clock;
	// nil: time.Now. Both for tests.
	load func(context.Context) (map[netip.Addr]string, error)
	now  func() time.Time

	mu      sync.Mutex
	names   map[netip.Addr]string // replaced as a whole on refresh, never modified
	last    time.Time             // when the last refresh started; zero: never
	pending chan struct{}         // closed when the refresh in progress ends; nil: none
}

// NameOf returns the name of a pod or Service IP: <pod>.<namespace>.pod or
// <svc>.<namespace>.svc (ClusterIPs). Endpoint IPs of Services are pod IPs
// and get the pod's name. hostNetwork pods are left out: they share the
// node's IP. Without the Kubernetes API, only local pods are known.
//
// On a miss the names are listed again, at most once every 30 s; the call
// waits for that, at most 5 s. Hits only take a lock.
func (r *Resolver) NameOf(ip netip.Addr) (string, bool) {
	c := &r.names
	ip = ip.Unmap()
	c.mu.Lock()
	if name, ok := c.names[ip]; ok {
		c.mu.Unlock()
		return name, true
	}
	if c.pending == nil && (c.last.IsZero() || c.clock().Sub(c.last) >= nameRefresh) {
		c.last, c.pending = c.clock(), make(chan struct{})
		c.mu.Unlock()
		r.refreshNames() // without the lock: hits go on meanwhile
		c.mu.Lock()
	} else if wait := c.pending; wait != nil {
		c.mu.Unlock()
		<-wait // another caller's refresh, bounded by its timeout
		c.mu.Lock()
	}
	name, ok := c.names[ip]
	c.mu.Unlock()
	return name, ok
}

// IsClusterIP tells whether ip is a Service ClusterIP, by its name (see
// NameOf, which it may wait for).
func (r *Resolver) IsClusterIP(ip netip.Addr) bool {
	name, ok := r.NameOf(ip)
	return ok && strings.HasSuffix(name, ".svc")
}

func (c *nameCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// refreshNames lists the names and ends the pending refresh. On an error the
// old names stay.
func (r *Resolver) refreshNames() {
	c := &r.names
	load := c.load
	if load == nil {
		load = r.loadNames
	}
	ctx, cancel := context.WithTimeout(context.Background(), nameTimeout)
	defer cancel()
	start := time.Now()
	names, err := load(ctx)
	if err != nil {
		slog.Warn("listing pod and Service names failed", "err", err)
	} else {
		slog.Debug("listed pod and Service names", "ips", len(names), "took", time.Since(start))
	}
	c.mu.Lock()
	if err == nil {
		c.names = names
	}
	close(c.pending)
	c.pending = nil
	c.mu.Unlock()
}

// loadNames lists all pods and Services, or without the Kubernetes API the
// local pods.
func (r *Resolver) loadNames(ctx context.Context) (map[netip.Addr]string, error) {
	if r.kube == nil {
		ps, err := r.List(ctx)
		if err != nil {
			return nil, err
		}
		return nameMap(ps, nil), nil
	}
	ps, err := r.kube.listPods(ctx)
	if err != nil {
		return nil, err
	}
	svcs, err := r.Services(ctx, "")
	if err != nil {
		return nil, err
	}
	return nameMap(ps, svcs), nil
}

// nameMap maps the IPs of pods (except hostNetwork ones) and the ClusterIPs
// of Services to names.
func nameMap(ps []*Pod, svcs []Service) map[netip.Addr]string {
	names := map[netip.Addr]string{}
	add := func(ip, name string) {
		if a, err := netip.ParseAddr(ip); err == nil {
			names[a.Unmap()] = name
		}
	}
	for _, s := range svcs {
		for _, ip := range s.ClusterIPs {
			add(ip, s.Name+"."+s.Namespace+".svc")
		}
	}
	for _, p := range ps {
		if p.HostNetwork {
			continue
		}
		for _, ip := range p.IPs {
			add(ip, PodName(p.Namespace, p.Name))
		}
	}
	return names
}

// PodName is a pod's name for its IPs: <pod>.<namespace>.pod.
func PodName(namespace, name string) string { return name + "." + namespace + ".pod" }

// listPods lists the pods of all namespaces that have or may get IPs (not
// finished ones, whose IPs may be reused), with their IPs only. It is served
// from the API server's cache (resourceVersion 0).
func (k *KubeClient) listPods(ctx context.Context) ([]*Pod, error) {
	list, err := k.cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, err
	}
	out := make([]*Pod, 0, len(list.Items))
	for i := range list.Items {
		if p := kubePodAddrs(&list.Items[i]); p != nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// kubePodAddrs is a pod's name and IPs, or nil for a finished pod.
func kubePodAddrs(p *corev1.Pod) *Pod {
	if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return nil
	}
	return &Pod{
		Namespace: p.Namespace, Name: p.Name, Node: p.Spec.NodeName,
		IPs: podIPStrings(p), HostNetwork: p.Spec.HostNetwork,
	}
}
