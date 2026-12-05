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

var ErrNoMatch = errors.New("no matching pod on this node")

var ErrKubeUnavailable = errors.New("kubernetes API unavailable")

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

type Resolver struct {
	Node string
	nri  *NRI
	kube *KubeClient

	names nameCache
}

func NewResolver(node string, kube *KubeClient) *Resolver {
	return &Resolver{Node: node, kube: kube}
}

func (r *Resolver) SetNRI(n *NRI) { r.nri = n }

func (r *Resolver) Services(ctx context.Context, namespace string) ([]Service, error) {
	if r.kube == nil {
		return nil, ErrKubeUnavailable
	}
	return r.kube.listServices(ctx, namespace)
}

func (r *Resolver) SyncSelectors(ctx context.Context, sels []Selector) {
	if r.kube != nil {
		r.kube.SyncSelectors(ctx, sels)
	}
}

func (r *Resolver) SetOnKubeChange(fn func()) {
	if r.kube != nil {
		r.kube.SetOnChange(fn)
	}
}

func (r *Resolver) WatchNodePods() {
	if r.kube != nil {
		r.kube.WatchNodePods(r.Node)
	}
}

func (r *Resolver) Close() {
	if r.kube != nil {
		r.kube.Close()
	}
}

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

func (r *Resolver) Containers(_ context.Context, sandbox string) ContainerSet {
	if r.nri == nil {
		return ContainerSet{sandbox: "(pause)"}
	}
	return r.nri.Containers(sandbox)
}

type ContainerSet map[string]string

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
