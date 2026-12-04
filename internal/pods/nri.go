package pods

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
)

// NRI connects to the node's NRI socket (containerd or CRI-O) as an external
// plugin. It maintains a live local pod & container cache and runs a
// synchronous callback on RunPodSandbox so faults are installed before any
// container in the pod starts.
type NRI struct {
	node       string
	sock       string
	onPodAdded func(*Pod) // called synchronously in RunPodSandbox; must be fast
	onChange   func()     // called asynchronously to trigger a full reconcile

	mu         sync.RWMutex
	synced     bool
	pods       map[string]*Pod              // sandbox ID -> *Pod
	containers map[string]map[string]string // sandbox ID -> container ID -> container name
}

// NewNRI creates an NRI plugin handle. Call Run(ctx) in a goroutine to connect.
func NewNRI(node, sock string, onPodAdded func(*Pod), onChange func()) *NRI {
	return &NRI{
		node:       node,
		sock:       sock,
		onPodAdded: onPodAdded,
		onChange:   onChange,
		pods:       map[string]*Pod{},
		containers: map[string]map[string]string{},
	}
}

// Run connects to the NRI socket and reconnects on disconnect until ctx is done.
func (n *NRI) Run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		s, err := stub.New(n,
			stub.WithPluginName("teletap"),
			stub.WithPluginIdx("90"),
			stub.WithSocketPath(n.sock),
			stub.WithOnClose(func() {
				n.mu.Lock()
				n.synced = false
				n.mu.Unlock()
			}),
		)
		if err != nil {
			slog.Warn("nri stub creation failed", "socket", n.sock, "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}
		slog.Info("nri connecting", "socket", n.sock)
		if err := s.Run(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("nri disconnected, reconnecting", "err", err)
		}
		n.mu.Lock()
		n.synced = false
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// List returns the cached pods, or an error if NRI is not yet synchronized.
func (n *NRI) List() ([]*Pod, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if !n.synced {
		return nil, errors.New("nri not synchronized")
	}
	out := make([]*Pod, 0, len(n.pods))
	for _, p := range n.pods {
		cp := *p
		out = append(out, &cp)
	}
	return out, nil
}

// Containers returns the container ID -> name map for a pod sandbox.
func (n *NRI) Containers(sandbox string) ContainerSet {
	set := ContainerSet{sandbox: "(pause)"}
	n.mu.RLock()
	defer n.mu.RUnlock()
	for id, name := range n.containers[sandbox] {
		set[id] = name
	}
	return set
}

func (n *NRI) Synchronize(_ context.Context, sandboxes []*api.PodSandbox, ctrs []*api.Container) ([]*api.ContainerUpdate, error) {
	nextPods := make(map[string]*Pod, len(sandboxes))
	for _, sb := range sandboxes {
		if p := n.sandboxToPod(sb); p != nil {
			nextPods[p.Sandbox] = p
		}
	}
	nextCtrs := make(map[string]map[string]string, len(nextPods))
	for _, c := range ctrs {
		sbID := c.GetPodSandboxId()
		if nextCtrs[sbID] == nil {
			nextCtrs[sbID] = map[string]string{}
		}
		nextCtrs[sbID][c.GetId()] = c.GetName()
	}
	n.mu.Lock()
	n.pods = nextPods
	n.containers = nextCtrs
	n.synced = true
	n.mu.Unlock()
	slog.Info("nri synchronized", "pods", len(nextPods), "containers", len(ctrs))
	if n.onChange != nil {
		n.onChange()
	}
	return nil, nil
}

// RunPodSandbox fires synchronously after CNI sets up the pod's network and
// before kubelet creates any container in the pod. Always returns nil so a
// teletap error never blocks or fails pod creation.
func (n *NRI) RunPodSandbox(_ context.Context, sb *api.PodSandbox) error {
	p := n.sandboxToPod(sb)
	if p == nil {
		return nil
	}
	n.mu.Lock()
	n.pods[p.Sandbox] = p
	n.mu.Unlock()

	if !p.HostNetwork && n.onPodAdded != nil {
		cp := *p
		n.onPodAdded(&cp)
	}
	if n.onChange != nil {
		n.onChange()
	}
	return nil
}

// StopPodSandbox drops a stopped pod at once: its sandbox may be removed much
// later, and until then its selectors would still match it. Its containers
// stay known until the removal.
func (n *NRI) StopPodSandbox(_ context.Context, sb *api.PodSandbox) error {
	n.mu.Lock()
	delete(n.pods, sb.GetId())
	n.mu.Unlock()
	if n.onChange != nil {
		n.onChange()
	}
	return nil
}

func (n *NRI) RemovePodSandbox(_ context.Context, sb *api.PodSandbox) error {
	n.mu.Lock()
	delete(n.pods, sb.GetId())
	delete(n.containers, sb.GetId())
	n.mu.Unlock()
	if n.onChange != nil {
		n.onChange()
	}
	return nil
}

func (n *NRI) CreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	sbID := pod.GetId()
	n.mu.Lock()
	if n.containers[sbID] == nil {
		n.containers[sbID] = map[string]string{}
	}
	n.containers[sbID][ctr.GetId()] = ctr.GetName()
	n.mu.Unlock()
	return nil, nil, nil
}

func (n *NRI) RemoveContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	n.mu.Lock()
	if m := n.containers[pod.GetId()]; m != nil {
		delete(m, ctr.GetId())
	}
	n.mu.Unlock()
	return nil
}

func (n *NRI) sandboxToPod(sb *api.PodSandbox) *Pod {
	pid := int(sb.GetPid())
	netnsPath := nriNetNS(sb)
	if pid == 0 && netnsPath == "" {
		return nil // stopped sandbox reported by Synchronize
	}
	hostNet := netnsPath == ""
	if !hostNet && pid == 0 {
		slog.Warn("nri skipping sandbox with pid 0", "pod", sb.GetNamespace()+"/"+sb.GetName(), "sandbox", sb.GetId())
		return nil
	}
	p := &Pod{
		Namespace:   sb.GetNamespace(),
		Name:        sb.GetName(),
		Node:        n.node,
		Labels:      map[string]string{},
		IPs:         append([]string{}, sb.GetIps()...),
		HostNetwork: hostNet,
		PID:         pid,
		Sandbox:     sb.GetId(),
	}
	for k, v := range sb.GetLabels() {
		if strings.HasPrefix(k, "io.kubernetes.") || strings.HasPrefix(k, "io.cri-containerd.") || k == "oci_runtime_type" {
			continue
		}
		p.Labels[k] = v
	}
	if !p.HostNetwork {
		p.HostVeth, _ = hostVeth(p.PID)
	}
	return p
}

func nriNetNS(sb *api.PodSandbox) string {
	for _, ns := range sb.GetLinux().GetNamespaces() {
		if ns.GetType() == "network" {
			return ns.GetPath()
		}
	}
	return ""
}
