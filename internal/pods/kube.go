package pods

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

var errNotFound = errors.New("not found")

// KubeClient reads pods, Services and EndpointSlices from the Kubernetes API and watches the ones that selectors refer to.
type KubeClient struct {
	cs *kubernetes.Clientset

	mu         sync.Mutex
	watches    map[watchKey]*watchedSelector
	onChange   func()
	nodeStopCh chan struct{}
	nodeLabels map[string]map[string]string
}

// NewKubeClient connects with the in-cluster configuration. It fails outside a cluster.
func NewKubeClient() (*KubeClient, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &KubeClient{
		cs:         cs,
		watches:    map[watchKey]*watchedSelector{},
		nodeLabels: map[string]map[string]string{},
	}, nil
}

func (k *KubeClient) SetOnChange(fn func()) {
	k.mu.Lock()
	k.onChange = fn
	k.mu.Unlock()
}

func (k *KubeClient) notify() {
	k.mu.Lock()
	fn := k.onChange
	k.mu.Unlock()
	if fn != nil {
		fn()
	}
}

type watchKey struct {
	kind string
	ns   string
	key  string
}

type watchedSelector struct {
	stopCh chan struct{}
	synced []cache.InformerSynced

	pods       cache.Store
	svcs       cache.Store
	slices     cache.Store
	namespaces cache.Store
}

func (w *watchedSelector) isSynced() bool {
	for _, fn := range w.synced {
		if !fn() {
			return false
		}
	}
	return len(w.synced) > 0
}

// SyncSelectors starts watches for the pod, Service and label selectors and stops the others. It waits briefly for the caches to fill.
func (k *KubeClient) SyncSelectors(ctx context.Context, sels []Selector) {
	want := map[watchKey]bool{}
	for _, sel := range sels {
		if sel.Net != nil {
			continue
		}
		if sel.Labels != nil {
			want[watchKey{kind: "label", ns: sel.Namespace, key: sel.Labels.String()}] = true
			if sel.Namespace != "" {
				want[watchKey{kind: "namespace", key: sel.Namespace}] = true
			}
		} else if sel.Name != "" {
			want[watchKey{kind: "name", ns: sel.Namespace, key: sel.Name}] = true
		}
	}

	var added []*watchedSelector
	k.mu.Lock()
	for key, w := range k.watches {
		if !want[key] {
			close(w.stopCh)
			delete(k.watches, key)
			slog.Debug("stopped kube watch", "kind", key.kind, "ns", key.ns, "key", key.key)
		}
	}
	for key := range want {
		if _, ok := k.watches[key]; ok {
			continue
		}
		w := k.startWatch(key)
		k.watches[key] = w
		added = append(added, w)
		slog.Debug("started kube watch", "kind", key.kind, "ns", key.ns, "key", key.key)
	}
	k.mu.Unlock()

	if len(added) == 0 {
		return
	}
	var syncs []cache.InformerSynced
	for _, w := range added {
		syncs = append(syncs, w.synced...)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cache.WaitForCacheSync(waitCtx.Done(), syncs...)
}

// WatchNodePods tracks labels of all pods on node. It runs the onChange callback when the labels of a known pod change.
func (k *KubeClient) WatchNodePods(node string) {
	if node == "" {
		return
	}
	k.mu.Lock()
	if k.nodeStopCh != nil {
		k.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	k.nodeStopCh = stopCh
	k.mu.Unlock()

	setLabels := func(p *corev1.Pod) bool {
		key := p.Namespace + "/" + p.Name
		cp := maps.Clone(p.Labels)
		if cp == nil {
			cp = map[string]string{}
		}
		k.mu.Lock()
		prev, existed := k.nodeLabels[key]
		changed := existed && !maps.Equal(prev, cp)
		k.nodeLabels[key] = cp
		k.mu.Unlock()
		return changed
	}
	delLabels := func(obj any) {
		p, ok := obj.(*corev1.Pod)
		if !ok {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				p, _ = d.Obj.(*corev1.Pod)
			}
		}
		if p == nil {
			return
		}
		k.mu.Lock()
		delete(k.nodeLabels, p.Namespace+"/"+p.Name)
		k.mu.Unlock()
	}

	lw := cache.NewFilteredListWatchFromClient(
		k.cs.CoreV1().RESTClient(), "pods", metav1.NamespaceAll,
		func(o *metav1.ListOptions) { o.FieldSelector = "spec.nodeName=" + node },
	)
	_, ctrl := cache.NewInformerWithOptions(cache.InformerOptions{
		ListerWatcher: lw,
		ObjectType:    &corev1.Pod{},
		Handler: cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				if p, ok := obj.(*corev1.Pod); ok && setLabels(p) {
					k.notify()
				}
			},
			UpdateFunc: func(_, newObj any) {
				if p, ok := newObj.(*corev1.Pod); ok && setLabels(p) {
					k.notify()
				}
			},
			DeleteFunc: delLabels,
		},
	})
	go ctrl.Run(stopCh)
}

// PodLabels returns the labels of a pod on this node, if it is known.
func (k *KubeClient) PodLabels(ns, name string) (map[string]string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	lbls, ok := k.nodeLabels[ns+"/"+name]
	if !ok {
		return nil, false
	}
	return maps.Clone(lbls), true
}

func (k *KubeClient) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.nodeStopCh != nil {
		close(k.nodeStopCh)
		k.nodeStopCh = nil
	}
	for key, w := range k.watches {
		close(w.stopCh)
		delete(k.watches, key)
	}
}

func (k *KubeClient) startWatch(key watchKey) *watchedSelector {
	w := &watchedSelector{stopCh: make(chan struct{})}
	podHandler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { k.notify() },
		DeleteFunc: func(any) { k.notify() },
		UpdateFunc: func(oldObj, newObj any) {
			oldP, ok1 := oldObj.(*corev1.Pod)
			newP, ok2 := newObj.(*corev1.Pod)
			if ok1 && ok2 && slices.Equal(podIPStrings(oldP), podIPStrings(newP)) {
				return
			}
			k.notify()
		},
	}
	anyHandler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { k.notify() },
		UpdateFunc: func(any, any) { k.notify() },
		DeleteFunc: func(any) { k.notify() },
	}

	start := func(getter cache.Getter, resource string, objType runtime.Object, mod func(*metav1.ListOptions), h cache.ResourceEventHandler) cache.Store {
		lw := cache.NewFilteredListWatchFromClient(getter, resource, key.ns, mod)
		store, ctrl := cache.NewInformerWithOptions(cache.InformerOptions{
			ListerWatcher: lw,
			ObjectType:    objType,
			Handler:       h,
		})
		w.synced = append(w.synced, ctrl.HasSynced)
		go ctrl.Run(w.stopCh)
		return store
	}

	coreREST := k.cs.CoreV1().RESTClient()
	discREST := k.cs.DiscoveryV1().RESTClient()

	switch key.kind {
	case "label":
		w.pods = start(coreREST, "pods", &corev1.Pod{}, func(o *metav1.ListOptions) {
			o.LabelSelector = key.key
		}, podHandler)
	case "name":
		w.svcs = start(coreREST, "services", &corev1.Service{}, func(o *metav1.ListOptions) {
			o.FieldSelector = "metadata.name=" + key.key
		}, anyHandler)
		w.slices = start(discREST, "endpointslices", &discoveryv1.EndpointSlice{}, func(o *metav1.ListOptions) {
			o.LabelSelector = "kubernetes.io/service-name=" + key.key
		}, anyHandler)
		w.pods = start(coreREST, "pods", &corev1.Pod{}, func(o *metav1.ListOptions) {
			o.FieldSelector = "metadata.name=" + key.key
		}, podHandler)
	case "namespace":
		w.namespaces = start(coreREST, "namespaces", &corev1.Namespace{}, func(o *metav1.ListOptions) {
			o.FieldSelector = "metadata.name=" + key.key
		}, anyHandler)
	}
	return w
}

func (k *KubeClient) getWatch(key watchKey) *watchedSelector {
	k.mu.Lock()
	w := k.watches[key]
	k.mu.Unlock()
	if w != nil && w.isSynced() {
		return w
	}
	return nil
}

type kubePod struct {
	name string
	addr []string
}

func (p *kubePod) ips() []string { return p.addr }

func podIPStrings(p *corev1.Pod) []string {
	var out []string
	for _, ip := range p.Status.PodIPs {
		if ip.IP != "" {
			out = append(out, ip.IP)
		}
	}
	if len(out) == 0 && p.Status.PodIP != "" {
		out = append(out, p.Status.PodIP)
	}
	return out
}

func (k *KubeClient) pod(ctx context.Context, ns, name string) (*kubePod, error) {
	if w := k.getWatch(watchKey{kind: "name", ns: ns, key: name}); w != nil {
		for _, obj := range w.pods.List() {
			p := obj.(*corev1.Pod)
			if p.Name == name {
				return &kubePod{name: p.Name, addr: podIPStrings(p)}, nil
			}
		}
		return nil, errNotFound
	}
	p, err := k.cs.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, errNotFound
		}
		return nil, err
	}
	return &kubePod{name: p.Name, addr: podIPStrings(p)}, nil
}

func (k *KubeClient) namespace(ctx context.Context, name string) error {
	if w := k.getWatch(watchKey{kind: "namespace", key: name}); w != nil {
		if len(w.namespaces.List()) == 0 {
			return errNotFound
		}
		return nil
	}
	_, err := k.cs.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return errNotFound
	}
	return err
}

func (k *KubeClient) podsBySelector(ctx context.Context, ns, selector string) ([]kubePod, error) {
	if w := k.getWatch(watchKey{kind: "label", ns: ns, key: selector}); w != nil {
		var out []kubePod
		for _, obj := range w.pods.List() {
			p := obj.(*corev1.Pod)
			out = append(out, kubePod{name: p.Name, addr: podIPStrings(p)})
		}
		return out, nil
	}
	list, err := k.cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return nil, err
	}
	out := make([]kubePod, 0, len(list.Items))
	for i := range list.Items {
		p := &list.Items[i]
		out = append(out, kubePod{name: p.Name, addr: podIPStrings(p)})
	}
	return out, nil
}

type portMap struct{ Port, Target uint16 }

type serviceInfo struct {
	ClusterIPs []string
	IPs        []string
	Ports      []portMap
	Selector   map[string]string
}

func (k *KubeClient) service(ctx context.Context, ns, name string) (*serviceInfo, error) {
	if w := k.getWatch(watchKey{kind: "name", ns: ns, key: name}); w != nil {
		var svc *corev1.Service
		for _, obj := range w.svcs.List() {
			s := obj.(*corev1.Service)
			if s.Name == name {
				svc = s
				break
			}
		}
		if svc == nil {
			return nil, errNotFound
		}
		var slicesList []*discoveryv1.EndpointSlice
		for _, obj := range w.slices.List() {
			slicesList = append(slicesList, obj.(*discoveryv1.EndpointSlice))
		}
		return buildServiceInfo(svc, slicesList), nil
	}

	svc, err := k.cs.CoreV1().Services(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, errNotFound
		}
		return nil, err
	}
	sl, err := k.cs.DiscoveryV1().EndpointSlices(ns).List(ctx, metav1.ListOptions{
		LabelSelector: "kubernetes.io/service-name=" + name,
	})
	if err != nil {
		return nil, err
	}
	slicesList := make([]*discoveryv1.EndpointSlice, len(sl.Items))
	for i := range sl.Items {
		slicesList[i] = &sl.Items[i]
	}
	return buildServiceInfo(svc, slicesList), nil
}

func buildServiceInfo(svc *corev1.Service, slicesList []*discoveryv1.EndpointSlice) *serviceInfo {
	info := &serviceInfo{Selector: svc.Spec.Selector}
	for _, ip := range svc.Spec.ClusterIPs {
		if ip != "" && ip != "None" {
			info.IPs = append(info.IPs, ip)
			info.ClusterIPs = append(info.ClusterIPs, ip)
		}
	}
	for _, s := range slicesList {
		for _, e := range s.Endpoints {
			info.IPs = append(info.IPs, e.Addresses...)
		}
	}
	for _, sp := range svc.Spec.Ports {
		port := uint16(sp.Port)
		found := false
		for _, s := range slicesList {
			for _, ep := range s.Ports {
				epName := ""
				if ep.Name != nil {
					epName = *ep.Name
				}
				if ep.Port != nil && epName == sp.Name {
					info.Ports = append(info.Ports, portMap{port, uint16(*ep.Port)})
					found = true
				}
			}
		}
		if !found {
			if sp.TargetPort.Type == intstr.Int && sp.TargetPort.IntVal != 0 {
				info.Ports = append(info.Ports, portMap{port, uint16(sp.TargetPort.IntVal)})
			} else if sp.TargetPort.IntVal == 0 && sp.TargetPort.StrVal == "" {
				info.Ports = append(info.Ports, portMap{port, port})
			}
		}
	}
	return info
}

// Service is a Kubernetes Service with its ClusterIPs and endpoint addresses.
type Service struct {
	Namespace  string            `json:"namespace"`
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels"`
	Type       string            `json:"type"`
	ClusterIPs []string          `json:"cluster_ips"`
	Endpoints  []string          `json:"endpoints"`
	Ports      []ServicePort     `json:"ports"`
}

// ServicePort is a Service port with the port that the endpoints listen on.
type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol"`
	Port       uint16 `json:"port"`
	TargetPort uint16 `json:"target_port,omitempty"`
}

func (k *KubeClient) listServices(ctx context.Context) ([]Service, error) {
	svcList, err := k.cs.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	sliceList, err := k.cs.DiscoveryV1().EndpointSlices("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}

	type svcKey struct{ ns, name string }
	bySvc := map[svcKey][]*discoveryv1.EndpointSlice{}
	for i := range sliceList.Items {
		s := &sliceList.Items[i]
		if name := s.Labels["kubernetes.io/service-name"]; name != "" {
			key := svcKey{s.Namespace, name}
			bySvc[key] = append(bySvc[key], s)
		}
	}

	out := make([]Service, 0, len(svcList.Items))
	for i := range svcList.Items {
		item := &svcList.Items[i]
		svc := Service{
			Namespace:  item.Namespace,
			Name:       item.Name,
			Labels:     map[string]string{},
			Type:       string(item.Spec.Type),
			ClusterIPs: []string{},
			Endpoints:  []string{},
			Ports:      []ServicePort{},
		}
		maps.Copy(svc.Labels, item.Labels)
		for _, ip := range item.Spec.ClusterIPs {
			if ip != "" && ip != "None" {
				svc.ClusterIPs = append(svc.ClusterIPs, ip)
			}
		}

		eps := bySvc[svcKey{svc.Namespace, svc.Name}]
		svc.Endpoints = endpointAddrs(eps)
		for _, sp := range item.Spec.Ports {
			svc.Ports = append(svc.Ports, servicePort(sp, eps))
		}
		out = append(out, svc)
	}

	slices.SortFunc(out, func(a, b Service) int {
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

func endpointAddrs(slicesIn []*discoveryv1.EndpointSlice) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range slicesIn {
		for _, e := range s.Endpoints {
			for _, addr := range e.Addresses {
				if !seen[addr] {
					seen[addr] = true
					out = append(out, addr)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func servicePort(sp corev1.ServicePort, eps []*discoveryv1.EndpointSlice) ServicePort {
	proto := strings.ToLower(string(sp.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	target := endpointPort(sp.Name, eps)
	if target == 0 {
		if sp.TargetPort.Type == intstr.Int && sp.TargetPort.IntVal != 0 {
			target = uint16(sp.TargetPort.IntVal)
		} else if sp.TargetPort.IntVal == 0 && sp.TargetPort.StrVal == "" {
			target = uint16(sp.Port)
		}
	}
	return ServicePort{Name: sp.Name, Protocol: proto, Port: uint16(sp.Port), TargetPort: target}
}

func endpointPort(name string, eps []*discoveryv1.EndpointSlice) uint16 {
	for _, s := range eps {
		for _, ep := range s.Ports {
			epName := ""
			if ep.Name != nil {
				epName = *ep.Name
			}
			if ep.Port != nil && epName == name {
				return uint16(*ep.Port)
			}
		}
	}
	return 0
}
