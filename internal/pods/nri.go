package pods

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
)

// NRI tracks the pods and containers on this node through the container runtime's NRI plugin interface. It is the source of local pods.
type NRI struct {
	node        string
	sock        string
	onPodAdded  func(*Pod)
	onChange    func()
	onContainer func(ContainerChange)

	mu         sync.RWMutex
	synced     bool
	pods       map[string]*Pod
	containers map[string]map[string]*Container
}

// ContainerChange is a container that started or stopped, or one already running when NRI synchronized.
type ContainerChange struct {
	Pod       string
	Container Container
	Stopped   bool
	ExitCode  int
	Reason    string
	// Existing is set for containers running at synchronization: they did not start now.
	Existing bool
}

// NewNRI returns an NRI for the runtime socket sock. The callbacks, which may be nil, run when a pod
// starts, the pod set changes, and a container starts or stops.
func NewNRI(node, sock string, onPodAdded func(*Pod), onChange func(), onContainer func(ContainerChange)) *NRI {
	return &NRI{
		node:        node,
		sock:        sock,
		onPodAdded:  onPodAdded,
		onChange:    onChange,
		onContainer: onContainer,
		pods:        map[string]*Pod{},
		containers:  map[string]map[string]*Container{},
	}
}

// Run connects to the runtime and reconnects until ctx ends.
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

// List returns a copy of the current pods. It fails until the first synchronization after connecting.
func (n *NRI) List() ([]*Pod, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if !n.synced {
		return nil, errors.New("nri not synchronized")
	}
	out := make([]*Pod, 0, len(n.pods))
	for _, p := range n.pods {
		cp := *p
		cp.Containers = make([]Container, 0, len(n.containers[p.Sandbox]))
		for _, c := range n.containers[p.Sandbox] {
			cp.Containers = append(cp.Containers, *c)
		}
		slices.SortFunc(cp.Containers, func(a, b Container) int { return strings.Compare(a.Name, b.Name) })
		out = append(out, &cp)
	}
	return out, nil
}

// Containers returns the containers of a pod sandbox by container ID. The sandbox itself is listed as "(pause)".
func (n *NRI) Containers(sandbox string) ContainerSet {
	set := ContainerSet{sandbox: PauseContainer}
	n.mu.RLock()
	defer n.mu.RUnlock()
	for id, c := range n.containers[sandbox] {
		set[id] = c.Name
	}
	return set
}

// Synchronize replaces the known pods and containers with the runtime's list after connecting.
func (n *NRI) Synchronize(_ context.Context, sandboxes []*api.PodSandbox, ctrs []*api.Container) ([]*api.ContainerUpdate, error) {
	nextPods := make(map[string]*Pod, len(sandboxes))
	for _, sb := range sandboxes {
		if p := n.sandboxToPod(sb); p != nil {
			nextPods[p.Sandbox] = p
		}
	}
	podRefs := make(map[string]string, len(sandboxes))
	for _, sb := range sandboxes {
		podRefs[sb.GetId()] = sandboxRef(sb)
	}
	nextCtrs := make(map[string]map[string]*Container, len(nextPods))
	var running []ContainerChange
	for _, c := range ctrs {
		sbID := c.GetPodSandboxId()
		if nextCtrs[sbID] == nil {
			nextCtrs[sbID] = map[string]*Container{}
		}
		ctr := nriContainer(c)
		nextCtrs[sbID][c.GetId()] = ctr
		if ctr.PID != 0 {
			running = append(running, ContainerChange{Pod: podRefs[sbID], Container: *ctr, Existing: true})
		}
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
	for _, c := range running {
		n.containerChanged(c)
	}
	return nil, nil
}

// RunPodSandbox records a started pod and calls onPodAdded for it unless it uses the host network.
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

// StopPodSandbox drops a stopped pod.
func (n *NRI) StopPodSandbox(_ context.Context, sb *api.PodSandbox) error {
	n.mu.Lock()
	delete(n.pods, sb.GetId())
	n.mu.Unlock()
	if n.onChange != nil {
		n.onChange()
	}
	return nil
}

// RemovePodSandbox drops a removed pod and its containers.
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

// CreateContainer records a new container.
func (n *NRI) CreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	n.setContainer(pod.GetId(), nriContainer(ctr))
	return nil, nil, nil
}

// PostStartContainer records the process of a started container.
func (n *NRI) PostStartContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	c := nriContainer(ctr)
	n.setContainer(pod.GetId(), c)
	n.containerChanged(ContainerChange{Pod: sandboxRef(pod), Container: *c})
	return nil
}

// StopContainer records that a container has no process.
func (n *NRI) StopContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) ([]*api.ContainerUpdate, error) {
	c := nriContainer(ctr)
	stopped := *c
	c.PID, c.Cgroup, c.Started = 0, "", time.Time{}
	n.setContainer(pod.GetId(), c)
	n.containerChanged(ContainerChange{
		Pod: sandboxRef(pod), Container: stopped, Stopped: true,
		ExitCode: int(ctr.GetExitCode()), Reason: ctr.GetStatusReason(),
	})
	return nil, nil
}

func (n *NRI) containerChanged(c ContainerChange) {
	if n.onContainer != nil {
		n.onContainer(c)
	}
}

func sandboxRef(sb *api.PodSandbox) string { return sb.GetNamespace() + "/" + sb.GetName() }

func (n *NRI) setContainer(sandbox string, c *Container) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.containers[sandbox] == nil {
		n.containers[sandbox] = map[string]*Container{}
	}
	n.containers[sandbox][c.ID] = c
}

// nriContainer converts an NRI container. Its cgroup is read from its process, as NRI gives the runtime's
// cgroup path, which is in systemd unit notation with the systemd cgroup driver.
func nriContainer(ctr *api.Container) *Container {
	c := &Container{Name: ctr.GetName(), ID: ctr.GetId()}
	if ctr.GetState() == api.ContainerState_CONTAINER_STOPPED || ctr.GetPid() == 0 {
		return c
	}
	c.PID = int(ctr.GetPid())
	c.Cgroup, _ = ProcessCgroup(c.PID)
	if ns := ctr.GetStartedAt(); ns > 0 {
		c.Started = time.Unix(0, ns).UTC()
	}
	return c
}

// RemoveContainer drops a container.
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
		return nil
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
