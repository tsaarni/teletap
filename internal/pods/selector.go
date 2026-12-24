package pods

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Selector picks pods, or addresses when Net is set. Exactly one of Name, Labels and Net is set.
type Selector struct {
	Raw string
	// Namespace is empty for all namespaces (*/labels) and for addresses.
	Namespace string
	// Name is a Service, or a Pod if no Service has the name.
	Name string
	// Labels is labels.Everything() for a whole namespace.
	Labels labels.Selector
	Net    *net.IPNet
}

const selectorForms = "want namespace, namespace/name, namespace/labels, */labels, IP or CIDR"

// ParseSelector parses a namespace (all its pods), namespace/name (a Service, else a Pod),
// namespace/labels or */labels, an IP or a CIDR. "shop/canary" is a name, not a label key.
func ParseSelector(s string) (Selector, error) {
	sel := Selector{Raw: s}
	if ip := net.ParseIP(s); ip != nil {
		bits := 8 * len(ip)
		sel.Net = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		return sel, nil
	}
	if _, n, err := net.ParseCIDR(s); err == nil {
		sel.Net = n
		return sel, nil
	}
	invalid := func(why string) (Selector, error) {
		return sel, fmt.Errorf("invalid selector %q: %s; %s", s, why, selectorForms)
	}
	ns, rest, hasRest := strings.Cut(s, "/")
	if ns != "*" {
		if len(validation.IsDNS1123Label(ns)) > 0 {
			return invalid(fmt.Sprintf("%q is not a namespace", ns))
		}
		sel.Namespace = ns
	}
	isName := len(validation.IsDNS1123Subdomain(rest)) == 0
	switch {
	case ns == "*" && (!hasRest || isName):
		return invalid("* needs labels")
	case !hasRest:
		sel.Labels = labels.Everything()
		return sel, nil
	case isName:
		sel.Name = rest
		return sel, nil
	}
	l, err := labels.Parse(rest)
	if err != nil {
		return invalid(err.Error())
	}
	if l.Empty() {
		return invalid("empty label selector")
	}
	sel.Labels = l
	return sel, nil
}

// ParseSelectors parses all selectors, failing on the first invalid one.
func ParseSelectors(ss []string) ([]Selector, error) {
	var out []Selector
	for _, s := range ss {
		sel, err := ParseSelector(s)
		if err != nil {
			return nil, err
		}
		out = append(out, sel)
	}
	return out, nil
}

// matches reports whether a label selector selects an object with these labels in namespace ns.
func (sel Selector) matches(ns string, lbls map[string]string) bool {
	return (sel.Namespace == "" || ns == sel.Namespace) && sel.Labels.Matches(labels.Set(lbls))
}

// checkNamespace returns an error if the selector names a namespace that does not exist.
func (r *Resolver) checkNamespace(ctx context.Context, sel Selector) error {
	if r.kube == nil || sel.Namespace == "" {
		return nil
	}
	err := r.kube.namespace(ctx, sel.Namespace)
	if errors.Is(err, errNotFound) {
		return fmt.Errorf("%s: no such namespace %s", sel.Raw, sel.Namespace)
	}
	return err
}

// ErrNoSuchName is the error for a selector with a name that is neither a Service nor a Pod.
var ErrNoSuchName = errors.New("no such Service or Pod")

// Local returns the pods from the list that the selectors select, sorted by name. A Service name
// selects its backing pods. Address selectors are ignored. A namespace that does not exist, or a
// name that is neither a Service nor a Pod (ErrNoSuchName), is an error.
func (r *Resolver) Local(ctx context.Context, sels []Selector, pods []*Pod) ([]*Pod, error) {
	set := map[*Pod]bool{}
	for _, sel := range sels {
		switch {
		case sel.Net != nil:
			continue
		case sel.Labels != nil:
			found := false
			for _, p := range pods {
				if sel.matches(p.Namespace, p.Labels) {
					set[p], found = true, true
				}
			}
			if !found {
				if err := r.checkNamespace(ctx, sel); err != nil {
					return nil, err
				}
			}
		default:
			found := false
			for _, p := range pods {
				if p.Namespace == sel.Namespace && p.Name == sel.Name {
					set[p], found = true, true
				}
			}
			if found || r.kube == nil {
				continue
			}
			svc, err := r.kube.service(ctx, sel.Namespace, sel.Name)
			if err == nil {
				if len(svc.Selector) > 0 {
					bySvc := Selector{Namespace: sel.Namespace, Labels: labels.SelectorFromSet(svc.Selector)}
					for _, p := range pods {
						if bySvc.matches(p.Namespace, p.Labels) {
							set[p] = true
						}
					}
				}
				continue
			}
			if !errors.Is(err, errNotFound) {
				return nil, err
			}
			if _, err := r.kube.pod(ctx, sel.Namespace, sel.Name); errors.Is(err, errNotFound) {
				return nil, fmt.Errorf("%s: %w", sel.Raw, ErrNoSuchName)
			} else if err != nil {
				return nil, err
			}
		}
	}
	out := []*Pod{}
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref() < out[j].Ref() })
	return out, nil
}

// Match is a filter on the remote address and port of traffic. An empty list matches everything.
type Match struct {
	Nets  []*net.IPNet
	Ports []uint16
}

func (m Match) String() string {
	var b strings.Builder
	for _, n := range m.Nets {
		b.WriteString(n.String() + " ")
	}
	b.WriteString("|")
	for _, p := range m.Ports {
		fmt.Fprintf(&b, " %d", p)
	}
	return b.String()
}

func (m Match) Matches(remote net.IP, ports ...uint16) bool {
	return m.MatchesAddr(remote) && m.MatchesPorts(ports...)
}

func (m Match) MatchesAddr(ip net.IP) bool {
	if len(m.Nets) == 0 {
		return true
	}
	return ip != nil && slices.ContainsFunc(m.Nets, func(n *net.IPNet) bool { return n.Contains(ip) })
}

func (m Match) MatchesPorts(ports ...uint16) bool {
	if len(m.Ports) == 0 {
		return true
	}
	return slices.ContainsFunc(ports, func(p uint16) bool { return slices.Contains(m.Ports, p) })
}

// Selection says which pods to act on (Pods, all local pods if empty) and which traffic to match by remote peers and ports.
type Selection struct {
	Pods  StrList  `json:"pods,omitempty"`
	Peers StrList  `json:"peers,omitempty"`
	Ports []uint16 `json:"ports,omitempty"`
}

// Validate checks that the selection parses and selects pods, not addresses.
func (s Selection) Validate() error {
	sels, err := ParseSelectors(s.Pods)
	if err != nil {
		return err
	}
	for _, sel := range sels {
		if sel.Net != nil {
			return fmt.Errorf("pods %q: must select pods, not addresses", sel.Raw)
		}
	}
	if _, err := ParseSelectors(s.Peers); err != nil {
		return err
	}
	if slices.Contains(s.Ports, 0) {
		return errors.New("port 0 is not valid")
	}
	return nil
}

// Resolve returns the local pods and the traffic match for a selection. Ports of a selected Service are extended with its target ports.
func (r *Resolver) Resolve(ctx context.Context, s Selection, local []*Pod) ([]*Pod, Match, error) {
	podSels, err := ParseSelectors(s.Pods)
	if err != nil {
		return nil, Match{}, err
	}
	peerSels, err := ParseSelectors(s.Peers)
	if err != nil {
		return nil, Match{}, err
	}
	targets := local
	if len(podSels) > 0 {
		if targets, err = r.Local(ctx, podSels, local); err != nil {
			return nil, Match{}, err
		}
	}
	mt, err := r.Peers(ctx, peerSels, s.Ports)
	if err != nil {
		return nil, Match{}, err
	}
	if len(peerSels) > 0 && len(mt.Nets) == 0 {
		return nil, Match{}, errors.New("peers resolved to no addresses")
	}
	if len(s.Ports) > 0 && r.kube != nil {
		var maps []portMap
		for _, sel := range podSels {
			if sel.Labels == nil {
				svc, err := r.kube.service(ctx, sel.Namespace, sel.Name)
				// The name of a pod.
				if errors.Is(err, errNotFound) {
					continue
				}
				if err != nil {
					return nil, Match{}, err
				}
				maps = append(maps, svc.Ports...)
			}
		}
		mt.Ports = expandPorts(mt.Ports, maps)
	}
	return targets, mt, nil
}

// Peers resolves peer selectors to a Match. Service and pod peers become their IP addresses, and Service ports are added to ports with their target ports.
func (r *Resolver) Peers(ctx context.Context, sels []Selector, ports []uint16) (Match, error) {
	set := map[string]*net.IPNet{}
	add := func(n *net.IPNet) {
		if v4 := n.IP.To4(); v4 != nil {
			n = &net.IPNet{IP: v4, Mask: n.Mask[len(n.Mask)-4:]}
		}
		set[n.String()] = n
	}
	addIPs := func(ips []string) {
		for _, s := range ips {
			if ip := net.ParseIP(s); ip != nil {
				add(&net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
			}
		}
	}
	var portMaps []portMap
	for _, sel := range sels {
		if sel.Net != nil {
			add(sel.Net)
			continue
		}
		if r.kube == nil {
			return Match{}, fmt.Errorf("%s: kube API unavailable, give peers as IPs", sel.Raw)
		}
		if sel.Labels != nil {
			pods, err := r.kube.podsBySelector(ctx, sel.Namespace, sel.Labels.String())
			if err != nil {
				return Match{}, err
			}
			if len(pods) == 0 {
				if err := r.checkNamespace(ctx, sel); err != nil {
					return Match{}, err
				}
			}
			for _, p := range pods {
				addIPs(p.ips())
			}
			continue
		}
		svc, err := r.kube.service(ctx, sel.Namespace, sel.Name)
		if err == nil {
			addIPs(svc.IPs)
			portMaps = append(portMaps, svc.Ports...)
			continue
		}
		if !errors.Is(err, errNotFound) {
			return Match{}, err
		}
		pod, err := r.kube.pod(ctx, sel.Namespace, sel.Name)
		if errors.Is(err, errNotFound) {
			return Match{}, fmt.Errorf("%s: %w", sel.Raw, ErrNoSuchName)
		} else if err != nil {
			return Match{}, err
		}
		addIPs(pod.ips())
	}
	mt := Match{}
	for _, n := range set {
		mt.Nets = append(mt.Nets, n)
	}
	sort.Slice(mt.Nets, func(i, j int) bool { return mt.Nets[i].String() < mt.Nets[j].String() })
	mt.Ports = expandPorts(ports, portMaps)
	return mt, nil
}

func expandPorts(ports []uint16, maps []portMap) []uint16 {
	set := map[uint16]bool{}
	for _, p := range ports {
		set[p] = true
	}
	for _, pm := range maps {
		if set[pm.Port] || set[pm.Target] {
			set[pm.Port], set[pm.Target] = true, true
		}
	}
	out := []uint16{}
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// StrList is a list of strings that also accepts a single string in JSON.
type StrList []string

func (l *StrList) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte(`"`)) {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*l = StrList{s}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(l))
}
