package pods

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

var errNotFound = errors.New("not found")

// KubeClient is a minimal read-only Kubernetes API client using the
// in-cluster service account, to avoid pulling in client-go.
type KubeClient struct {
	base string
	hc   *http.Client
}

func NewKubeClient() (*KubeClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return nil, errors.New("not running in a cluster")
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &KubeClient{
		base: "https://" + net.JoinHostPort(host, port),
		hc: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		},
	}, nil
}

func (k *KubeClient) get(ctx context.Context, path string, out any) error {
	token, err := os.ReadFile(saDir + "/token") // re-read: tokens rotate
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", k.base+path, nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := k.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return errNotFound
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GET %s: %s: %s", path, resp.Status, b)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type kubePod struct {
	Metadata struct{ Name string }
	Status   struct {
		PodIPs []struct{ IP string }
	}
}

func (p *kubePod) ips() []string {
	var out []string
	for _, ip := range p.Status.PodIPs {
		out = append(out, ip.IP)
	}
	return out
}

func (k *KubeClient) pod(ctx context.Context, ns, name string) (*kubePod, error) {
	var p kubePod
	if err := k.get(ctx, fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", ns, name), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (k *KubeClient) podsBySelector(ctx context.Context, ns, selector string) ([]kubePod, error) {
	var list struct{ Items []kubePod }
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s", ns, url.QueryEscape(selector))
	if err := k.get(ctx, path, &list); err != nil {
		return nil, err
	}
	return list.Items, nil
}

type portMap struct{ Port, Target uint16 }

type serviceInfo struct {
	IPs      []string // ClusterIPs and endpoint addresses
	Ports    []portMap
	Selector map[string]string
}

// service returns the ClusterIPs and endpoints of a Service, so that traffic
// is matched both before and after kube-proxy DNAT, and its port mapping.
func (k *KubeClient) service(ctx context.Context, ns, name string) (*serviceInfo, error) {
	var svc struct {
		Spec struct {
			ClusterIPs []string
			Selector   map[string]string
			Ports      []struct {
				Name       string
				Port       uint16
				TargetPort json.RawMessage
			}
		}
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/services/%s", ns, name)
	if err := k.get(ctx, path, &svc); err != nil {
		return nil, err
	}
	var slices struct {
		Items []struct {
			Endpoints []struct{ Addresses []string }
			Ports     []struct {
				Name *string
				Port *uint16
			}
		}
	}
	sel := url.QueryEscape("kubernetes.io/service-name=" + name)
	path = fmt.Sprintf("/apis/discovery.k8s.io/v1/namespaces/%s/endpointslices?labelSelector=%s",
		ns, sel)
	if err := k.get(ctx, path, &slices); err != nil {
		return nil, err
	}
	info := &serviceInfo{Selector: svc.Spec.Selector}
	for _, ip := range svc.Spec.ClusterIPs {
		if ip != "None" {
			info.IPs = append(info.IPs, ip)
		}
	}
	for _, s := range slices.Items {
		for _, e := range s.Endpoints {
			info.IPs = append(info.IPs, e.Addresses...)
		}
	}
	for _, sp := range svc.Spec.Ports {
		found := false
		for _, s := range slices.Items {
			for _, ep := range s.Ports {
				name := ""
				if ep.Name != nil {
					name = *ep.Name
				}
				if ep.Port != nil && name == sp.Name {
					info.Ports = append(info.Ports, portMap{sp.Port, *ep.Port})
					found = true
				}
			}
		}
		var target uint16
		if !found && json.Unmarshal(sp.TargetPort, &target) == nil && target != 0 {
			info.Ports = append(info.Ports, portMap{sp.Port, target})
		} else if !found && len(sp.TargetPort) == 0 {
			info.Ports = append(info.Ports, portMap{sp.Port, sp.Port})
		}
	}
	return info, nil
}

// Service is a Kubernetes Service with its ClusterIPs, resolved endpoint IPs,
// and port mappings.
type Service struct {
	Namespace  string        `json:"namespace"`
	Name       string        `json:"name"`
	Type       string        `json:"type"`
	ClusterIPs []string      `json:"cluster_ips"`
	Endpoints  []string      `json:"endpoints"`
	Ports      []ServicePort `json:"ports"`
}

type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol"`
	Port       uint16 `json:"port"`
	TargetPort uint16 `json:"target_port,omitempty"`
}

// listServices returns all Services (or those in one namespace) with their
// ClusterIPs, endpoint addresses, and port mappings.
func (k *KubeClient) listServices(ctx context.Context, namespace string) ([]Service, error) {
	svcPath := "/api/v1/services"
	slicePath := "/apis/discovery.k8s.io/v1/endpointslices"
	if namespace != "" {
		ns := url.PathEscape(namespace)
		svcPath = fmt.Sprintf("/api/v1/namespaces/%s/services", ns)
		slicePath = fmt.Sprintf("/apis/discovery.k8s.io/v1/namespaces/%s/endpointslices", ns)
	}

	var svcList struct {
		Items []struct {
			Metadata struct {
				Namespace string
				Name      string
			}
			Spec struct {
				Type       string
				ClusterIPs []string
				Ports      []struct {
					Name       string
					Protocol   string
					Port       uint16
					TargetPort json.RawMessage
				}
			}
		}
	}
	if err := k.get(ctx, svcPath, &svcList); err != nil {
		return nil, err
	}

	type epSlice struct {
		Metadata struct {
			Namespace string
			Labels    map[string]string
		}
		Endpoints []struct{ Addresses []string }
		Ports     []struct {
			Name *string
			Port *uint16
		}
	}
	var sliceList struct{ Items []epSlice }
	if err := k.get(ctx, slicePath, &sliceList); err != nil {
		return nil, err
	}

	type svcKey struct{ ns, name string }
	bySvc := map[svcKey][]epSlice{}
	for _, s := range sliceList.Items {
		if name := s.Metadata.Labels["kubernetes.io/service-name"]; name != "" {
			key := svcKey{s.Metadata.Namespace, name}
			bySvc[key] = append(bySvc[key], s)
		}
	}

	out := make([]Service, 0, len(svcList.Items))
	for _, item := range svcList.Items {
		svc := Service{
			Namespace:  item.Metadata.Namespace,
			Name:       item.Metadata.Name,
			Type:       item.Spec.Type,
			ClusterIPs: []string{},
			Endpoints:  []string{},
			Ports:      []ServicePort{},
		}
		for _, ip := range item.Spec.ClusterIPs {
			if ip != "" && ip != "None" {
				svc.ClusterIPs = append(svc.ClusterIPs, ip)
			}
		}

		eps := bySvc[svcKey{svc.Namespace, svc.Name}]
		seenEP := map[string]bool{}
		for _, s := range eps {
			for _, e := range s.Endpoints {
				for _, addr := range e.Addresses {
					if !seenEP[addr] {
						seenEP[addr] = true
						svc.Endpoints = append(svc.Endpoints, addr)
					}
				}
			}
		}
		slices.Sort(svc.Endpoints)

		for _, sp := range item.Spec.Ports {
			proto := strings.ToLower(sp.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			var target uint16
			for _, s := range eps {
				for _, ep := range s.Ports {
					epName := ""
					if ep.Name != nil {
						epName = *ep.Name
					}
					if ep.Port != nil && epName == sp.Name {
						target = *ep.Port
						break
					}
				}
				if target != 0 {
					break
				}
			}
			if target == 0 {
				var num uint16
				if json.Unmarshal(sp.TargetPort, &num) == nil && num != 0 {
					target = num
				} else if len(sp.TargetPort) == 0 {
					target = sp.Port
				}
			}
			svc.Ports = append(svc.Ports, ServicePort{
				Name:       sp.Name,
				Protocol:   proto,
				Port:       sp.Port,
				TargetPort: target,
			})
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
