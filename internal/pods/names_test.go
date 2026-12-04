package pods

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	ipA   = netip.MustParseAddr("10.244.1.5")
	ipSvc = netip.MustParseAddr("10.96.0.10")
	ipExt = netip.MustParseAddr("1.1.1.1")
)

// fakeNames is a Resolver whose names come from load, counting the lists,
// with a clock set by the test.
type fakeNames struct {
	r     *Resolver
	loads atomic.Int32
	now   time.Time
}

func newFakeNames(load func(n int32) (map[netip.Addr]string, error)) *fakeNames {
	f := &fakeNames{r: NewResolver("node", nil), now: time.Unix(1000, 0)}
	f.r.names.now = func() time.Time { return f.now }
	f.r.names.load = func(context.Context) (map[netip.Addr]string, error) {
		return load(f.loads.Add(1))
	}
	return f
}

func (f *fakeNames) check(t *testing.T, ip netip.Addr, wantName string, wantLoads int32) {
	t.Helper()
	name, ok := f.r.NameOf(ip)
	if name != wantName || ok != (wantName != "") {
		t.Errorf("NameOf(%s) = %q, %v; want %q", ip, name, ok, wantName)
	}
	if n := f.loads.Load(); n != wantLoads {
		t.Errorf("NameOf(%s): %d lists, want %d", ip, n, wantLoads)
	}
}

// TestNameOfRefresh: the first lookup lists the names; hits don't list
// again; misses list again at most once every 30 s.
func TestNameOfRefresh(t *testing.T) {
	f := newFakeNames(func(n int32) (map[netip.Addr]string, error) {
		m := map[netip.Addr]string{ipA: "a.demo.pod", ipSvc: "kube-dns.kube-system.svc"}
		if n >= 2 {
			m[netip.MustParseAddr("10.244.1.6")] = "b.demo.pod" // a new pod
		}
		return m, nil
	})
	f.check(t, ipA, "a.demo.pod", 1)
	f.check(t, netip.MustParseAddr("::ffff:10.244.1.5"), "a.demo.pod", 1) // IPv4-mapped
	f.check(t, ipSvc, "kube-dns.kube-system.svc", 1)
	f.check(t, ipExt, "", 1) // just listed
	f.now = f.now.Add(29 * time.Second)
	f.check(t, ipExt, "", 1)
	f.check(t, netip.MustParseAddr("10.244.1.6"), "", 1) // not yet
	f.now = f.now.Add(time.Second)
	f.check(t, ipExt, "", 2) // 30 s: listed again, still a miss
	f.check(t, netip.MustParseAddr("10.244.1.6"), "b.demo.pod", 2)
	f.check(t, ipExt, "", 2)
	f.check(t, ipA, "a.demo.pod", 2)
}

// TestNameOfError: a failed list keeps the old names and counts against the
// rate limit.
func TestNameOfError(t *testing.T) {
	f := newFakeNames(func(n int32) (map[netip.Addr]string, error) {
		if n == 2 {
			return nil, errors.New("api down")
		}
		return map[netip.Addr]string{ipA: "a.demo.pod"}, nil
	})
	f.check(t, ipA, "a.demo.pod", 1)
	f.now = f.now.Add(time.Minute)
	f.check(t, ipExt, "", 2) // fails
	f.check(t, ipA, "a.demo.pod", 2)
	f.check(t, ipExt, "", 2)
}

// TestNameOfConcurrent: callers missing during a refresh wait for it instead
// of listing again; hits don't wait.
func TestNameOfConcurrent(t *testing.T) {
	release := make(chan struct{})
	f := newFakeNames(func(n int32) (map[netip.Addr]string, error) {
		if n == 2 {
			<-release
		}
		return map[netip.Addr]string{ipA: "a.demo.pod", ipSvc: "x.y.svc"}, nil
	})
	f.check(t, ipA, "a.demo.pod", 1)
	f.now = f.now.Add(time.Minute) // set before the goroutines: no race on f.now
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if name, ok := f.r.NameOf(ipExt); ok {
				t.Errorf("got %q", name)
			}
		})
	}
	for f.loads.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	f.check(t, ipA, "a.demo.pod", 2) // a hit during the refresh
	close(release)
	wg.Wait()
	if n := f.loads.Load(); n != 2 {
		t.Errorf("%d lists, want 2", n)
	}
}

func TestNameMap(t *testing.T) {
	ps := []*Pod{
		{Namespace: "demo", Name: "a", IPs: []string{"10.244.1.5", "fd00::5"}},
		{Namespace: "kube-system", Name: "kube-proxy-x", IPs: []string{"172.18.0.2"}, HostNetwork: true},
		{Namespace: "demo", Name: "web.v1", IPs: []string{"10.244.1.7"}}, // dots in pod names are fine
	}
	svcs := []Service{{Namespace: "demo", Name: "echo", ClusterIPs: []string{"10.96.1.1", "fd00:96::1"},
		Endpoints: []string{"10.244.1.5"}}}
	got := nameMap(ps, svcs)
	want := map[string]string{
		"10.244.1.5": "a.demo.pod", // an endpoint: the pod's name
		"fd00::5":    "a.demo.pod",
		"10.244.1.7": "web.v1.demo.pod",
		"10.96.1.1":  "echo.demo.svc",
		"fd00:96::1": "echo.demo.svc",
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for ip, name := range want {
		if got[netip.MustParseAddr(ip)] != name {
			t.Errorf("%s: got %q, want %q", ip, got[netip.MustParseAddr(ip)], name)
		}
	}
}

func TestKubePodAddrs(t *testing.T) {
	pod := func(phase corev1.PodPhase, hostNet bool) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "a"},
			Spec:       corev1.PodSpec{HostNetwork: hostNet},
			Status: corev1.PodStatus{Phase: phase, PodIP: "10.244.1.5",
				PodIPs: []corev1.PodIP{{IP: "10.244.1.5"}, {IP: "fd00::5"}}},
		}
	}
	if p := kubePodAddrs(pod(corev1.PodSucceeded, false)); p != nil {
		t.Errorf("finished pod: %+v", p)
	}
	p := kubePodAddrs(pod(corev1.PodRunning, true))
	if p == nil || !p.HostNetwork || len(p.IPs) != 2 {
		t.Errorf("running hostNetwork pod: %+v", p)
	}
	if m := nameMap([]*Pod{p}, nil); len(m) != 0 {
		t.Errorf("hostNetwork pod named: %v", m)
	}
}

// TestNameOfNoKube: without the Kubernetes API, local pods from NRI.
func TestNameOfNoKube(t *testing.T) {
	r := NewResolver("node", nil)
	r.SetNRI(&NRI{synced: true, pods: map[string]*Pod{
		"s1": {Namespace: "demo", Name: "a", IPs: []string{"10.244.1.5"}},
		"s2": {Namespace: "kube-system", Name: "kube-proxy-x", IPs: []string{"172.18.0.2"}, HostNetwork: true},
	}})
	if name, ok := r.NameOf(ipA); !ok || name != "a.demo.pod" {
		t.Errorf("got %q, %v", name, ok)
	}
	if name, ok := r.NameOf(netip.MustParseAddr("172.18.0.2")); ok {
		t.Errorf("hostNetwork pod: got %q", name)
	}
}

func TestIsClusterIP(t *testing.T) {
	f := newFakeNames(func(int32) (map[netip.Addr]string, error) {
		return map[netip.Addr]string{ipA: "a.demo.pod", ipSvc: "kube-dns.kube-system.svc"}, nil
	})
	if !f.r.IsClusterIP(ipSvc) || f.r.IsClusterIP(ipA) || f.r.IsClusterIP(ipExt) {
		t.Error("only the Service's IP is a ClusterIP")
	}
}
