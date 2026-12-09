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
	"time"

	"github.com/tsaarni/teletap/internal/netns"
)

var ErrNoMatch = errors.New("no matching pod on this node")

var ErrKubeUnavailable = errors.New("kubernetes API unavailable")

// Pod describes a workload on this node: its IPs, labels and the process whose network namespace it uses.
type Pod struct {
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	Node        string            `json:"node"`
	Labels      map[string]string `json:"labels"`
	IPs         []string          `json:"ips"`
	HostNetwork bool              `json:"host_network"`
	HostVeth    string            `json:"host_veth,omitempty"`
	PID         int               `json:"pid"`
	Containers  []Container       `json:"containers"`
	Sandbox     string            `json:"-"`
}

// Container is a container of a pod, without the pod sandbox. PID, Cgroup and Started are zero when it is not running.
type Container struct {
	Name    string    `json:"name"`
	ID      string    `json:"id"`
	PID     int       `json:"pid,omitempty"`
	Cgroup  string    `json:"cgroup,omitempty"`
	Started time.Time `json:"started,omitzero"`
}

func (p *Pod) Ref() string { return p.Namespace + "/" + p.Name }

// Resolver finds local pods and resolves selectors to pods and addresses. The Kubernetes client is optional. Without it only IP selectors and local pods work.
type Resolver struct {
	Node string
	nri  *NRI
	kube *KubeClient

	names nameCache
}

// NewResolver returns a Resolver for the given node. kube may be nil.
func NewResolver(node string, kube *KubeClient) *Resolver {
	return &Resolver{Node: node, kube: kube}
}

func (r *Resolver) SetNRI(n *NRI) { r.nri = n }

// Services lists the Services that the selectors select, all without selectors. A namespace selects
// its Services, labels match Service labels. It returns ErrKubeUnavailable without a Kubernetes client.
func (r *Resolver) Services(ctx context.Context, sels []Selector) ([]Service, error) {
	if r.kube == nil {
		return nil, ErrKubeUnavailable
	}
	for _, sel := range sels {
		if sel.Net != nil {
			return nil, fmt.Errorf("services %q: must select Services, not addresses", sel.Raw)
		}
	}
	all, err := r.kube.listServices(ctx)
	if err != nil || len(sels) == 0 {
		return all, err
	}
	out := []Service{}
	matched := make([]bool, len(sels))
	for _, s := range all {
		hit := false
		for i, sel := range sels {
			if sel.Name == s.Name && sel.Namespace == s.Namespace ||
				sel.Labels != nil && sel.matches(s.Namespace, s.Labels) {
				matched[i], hit = true, true
			}
		}
		if hit {
			out = append(out, s)
		}
	}
	for i, sel := range sels {
		switch {
		case matched[i]:
		case sel.Name != "":
			return nil, fmt.Errorf("%s: no such Service", sel.Raw)
		default:
			if err := r.checkNamespace(ctx, sel); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// SyncSelectors starts Kubernetes watches for the selectors and stops the ones no longer needed.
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

// WatchNodePods starts tracking labels of the pods on this node, so label selectors see changes.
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

// List returns the pods on this node, with labels from the Kubernetes API when available. It fails until NRI has synchronized.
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

// One returns the single local pod that ref selects. It is an error if none or several match.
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

// MatchQuery builds a Match from peer selectors and port strings, as given in query parameters.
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

// Containers returns the container names of a pod sandbox by container ID.
func (r *Resolver) Containers(_ context.Context, sandbox string) ContainerSet {
	if r.nri == nil {
		return ContainerSet{sandbox: PauseContainer}
	}
	return r.nri.Containers(sandbox)
}

// ContainerSet maps container IDs to container names.
type ContainerSet map[string]string

// PauseContainer is the name of the pod sandbox in a ContainerSet.
const PauseContainer = "(pause)"

// Lookup returns the name of the container that process pid belongs to, or "-" if unknown.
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
