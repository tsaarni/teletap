// Package pods tracks local pods on this node through NRI, and resolves
// selectors to local pods and to peer addresses through the Kubernetes API.
package pods

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"teletap/internal/netns"
)

// ErrNoMatch means a selector matched no pod on this node. It may match pods
// on other nodes.
var ErrNoMatch = errors.New("no matching pod on this node")

// ErrKubeUnavailable means teletap is running without Kubernetes API access.
var ErrKubeUnavailable = errors.New("kubernetes API unavailable")

// Pod is a pod sandbox running on this node.
type Pod struct {
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	Node        string            `json:"node"`
	Labels      map[string]string `json:"labels"`
	IPs         []string          `json:"ips"`
	HostNetwork bool              `json:"host_network"`
	HostVeth    string            `json:"host_veth,omitempty"`
	PID         int               `json:"pid"`
	Sandbox     string            `json:"-"`
}

func (p *Pod) Ref() string { return p.Namespace + "/" + p.Name }

// Resolver lists local pods (via NRI) and resolves selectors.
type Resolver struct {
	Node string
	nri  *NRI
	kube *KubeClient // nil outside a cluster: pods by name/labels and IP peers only

	names nameCache // for NameOf
}

func NewResolver(node string, kube *KubeClient) *Resolver {
	return &Resolver{Node: node, kube: kube}
}

// SetNRI attaches the NRI pod/container cache to Resolver.
func (r *Resolver) SetNRI(n *NRI) { r.nri = n }

// Services returns Kubernetes Services (optionally filtered to one namespace)
// with their ClusterIPs, endpoint addresses, and port mappings.
func (r *Resolver) Services(ctx context.Context, namespace string) ([]Service, error) {
	if r.kube == nil {
		return nil, ErrKubeUnavailable
	}
	return r.kube.listServices(ctx, namespace)
}

// SyncSelectors starts/stops scoped Kubernetes watches for active fault selectors.
func (r *Resolver) SyncSelectors(ctx context.Context, sels []Selector) {
	if r.kube != nil {
		r.kube.SyncSelectors(ctx, sels)
	}
}

// SetOnKubeChange registers a callback fired when any watched Kubernetes object changes.
func (r *Resolver) SetOnKubeChange(fn func()) {
	if r.kube != nil {
		r.kube.SetOnChange(fn)
	}
}

// WatchNodePods starts watching local node pods for dynamic label updates.
func (r *Resolver) WatchNodePods() {
	if r.kube != nil {
		r.kube.WatchNodePods(r.Node)
	}
}

// Close stops background Kubernetes watches.
func (r *Resolver) Close() {
	if r.kube != nil {
		r.kube.Close()
	}
}

// List returns the ready pod sandboxes on this node from the NRI cache,
// overlaid with live Kubernetes labels when available.
func (r *Resolver) List(_ context.Context) ([]*Pod, error) {
	if r.nri == nil {
		return nil, errors.New("nri not configured")
	}
	ps, err := r.nri.List()
	if err != nil || r.kube == nil {
		return ps, err
	}
	for _, p := range ps {
		if lbls, ok := r.kube.PodLabels(p.Namespace, p.Name); ok {
			p.Labels = lbls
		}
	}
	return ps, nil
}

// hostVeth returns the name of the node-side peer of the pod's eth0.
func hostVeth(pid int) (string, error) {
	h, err := netns.Handle(pid)
	if err != nil {
		return "", err
	}
	defer h.Close()
	link, err := h.LinkByName("eth0")
	if err != nil {
		return "", err
	}
	if link.Attrs().ParentIndex == 0 {
		return "", fmt.Errorf("eth0 of pid %d has no peer", pid)
	}
	ifc, err := net.InterfaceByIndex(link.Attrs().ParentIndex)
	if err != nil {
		return "", err
	}
	return ifc.Name, nil
}

// One resolves a selector to exactly one local pod.
func (r *Resolver) One(ctx context.Context, ref string) (*Pod, error) {
	if ref == "" {
		return nil, errors.New("pod is required")
	}
	sel, err := ParseSelector(ref)
	if err != nil {
		return nil, err
	}
	all, err := r.List(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := r.Local(ctx, []Selector{sel}, all)
	if err != nil {
		return nil, err
	}
	switch len(pods) {
	case 0:
		return nil, fmt.Errorf("%s: %w %s", ref, ErrNoMatch, r.Node)
	case 1:
		return pods[0], nil
	}
	var names []string
	for _, p := range pods {
		names = append(names, p.Ref())
	}
	return nil, fmt.Errorf("%s matches %d pods on this node: %v", ref, len(pods), names)
}

// MatchQuery resolves peer selectors and port numbers given as strings, as in
// query parameters.
func (r *Resolver) MatchQuery(ctx context.Context, peers, ports []string) (Match, error) {
	var ps []uint16
	for _, p := range ports {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil || v == 0 {
			return Match{}, fmt.Errorf("invalid port %q", p)
		}
		ps = append(ps, uint16(v))
	}
	sels, err := ParseSelectors(peers)
	if err != nil {
		return Match{}, err
	}
	return r.Peers(ctx, sels, ps)
}

// Containers maps processes of a pod to container names.
func (r *Resolver) Containers(_ context.Context, sandbox string) ContainerSet {
	if r.nri == nil {
		return ContainerSet{sandbox: "(pause)"}
	}
	return r.nri.Containers(sandbox)
}

// ContainerSet maps container IDs to names. Processes are matched to
// containers through their cgroup path, which contains the container ID.
type ContainerSet map[string]string

// Lookup returns the name of the container that process pid runs in, or "-".
func (cs ContainerSet) Lookup(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "-"
	}
	keys := make([]string, 0, len(cs))
	for id := range cs {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		if strings.Contains(string(b), id) {
			return cs[id]
		}
	}
	return "-"
}
