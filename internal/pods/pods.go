// Package pods finds the pods on this node through CRI, and resolves
// selectors to local pods and to peer addresses through the Kubernetes API.
package pods

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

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

// Resolver lists local pods and resolves selectors.
type Resolver struct {
	Node string
	cri  runtimeapi.RuntimeServiceClient
	kube *KubeClient // nil outside a cluster: pods by name/labels and IP peers only
}

func NewResolver(node string, cri runtimeapi.RuntimeServiceClient, kube *KubeClient) *Resolver {
	return &Resolver{Node: node, cri: cri, kube: kube}
}

// Services returns Kubernetes Services (optionally filtered to one namespace)
// with their ClusterIPs, endpoint addresses, and port mappings.
func (r *Resolver) Services(ctx context.Context, namespace string) ([]Service, error) {
	if r.kube == nil {
		return nil, ErrKubeUnavailable
	}
	return r.kube.listServices(ctx, namespace)
}

// List returns the ready pod sandboxes on this node.
func (r *Resolver) List(ctx context.Context) ([]*Pod, error) {
	resp, err := r.cri.ListPodSandbox(ctx, &runtimeapi.ListPodSandboxRequest{
		Filter: &runtimeapi.PodSandboxFilter{
			State: &runtimeapi.PodSandboxStateValue{State: runtimeapi.PodSandboxState_SANDBOX_READY},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("cri ListPodSandbox: %w", err)
	}
	pods := []*Pod{}
	for _, sb := range resp.Items {
		p, err := r.sandboxToPod(ctx, sb)
		if err != nil {
			continue // sandbox may have gone away meanwhile
		}
		pods = append(pods, p)
	}
	return pods, nil
}

func (r *Resolver) sandboxToPod(ctx context.Context, sb *runtimeapi.PodSandbox) (*Pod, error) {
	req := &runtimeapi.PodSandboxStatusRequest{PodSandboxId: sb.Id, Verbose: true}
	st, err := r.cri.PodSandboxStatus(ctx, req)
	if err != nil {
		return nil, err
	}
	var info struct {
		Pid int `json:"pid"`
	}
	if err := json.Unmarshal([]byte(st.Info["info"]), &info); err != nil {
		return nil, fmt.Errorf("parse sandbox info: %w", err)
	}
	p := &Pod{
		Namespace: sb.Metadata.Namespace,
		Name:      sb.Metadata.Name,
		Node:      r.Node,
		Labels:    map[string]string{},
		IPs:       []string{},
		PID:       info.Pid,
		Sandbox:   sb.Id,
	}
	for k, v := range sb.Labels {
		if !strings.HasPrefix(k, "io.kubernetes.") {
			p.Labels[k] = v
		}
	}
	if l := st.Status.GetLinux(); l != nil {
		p.HostNetwork = l.GetNamespaces().GetOptions().GetNetwork() == runtimeapi.NamespaceMode_NODE
	}
	if n := st.Status.GetNetwork(); n != nil && n.Ip != "" {
		p.IPs = append(p.IPs, n.Ip)
		for _, a := range n.AdditionalIps {
			p.IPs = append(p.IPs, a.Ip)
		}
	}
	if !p.HostNetwork {
		p.HostVeth, _ = hostVeth(p.PID)
	}
	return p, nil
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
func (r *Resolver) Containers(ctx context.Context, sandbox string) ContainerSet {
	set := ContainerSet{sandbox: "(pause)"}
	resp, err := r.cri.ListContainers(ctx, &runtimeapi.ListContainersRequest{
		Filter: &runtimeapi.ContainerFilter{PodSandboxId: sandbox},
	})
	if err != nil {
		return set
	}
	for _, c := range resp.Containers {
		set[c.Id] = c.Metadata.Name
	}
	return set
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
