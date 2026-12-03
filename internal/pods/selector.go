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
)

// A Selector names pods or addresses, the same way everywhere:
//
//	namespace/name          a Service (its pods, as peer its ClusterIPs and
//	                        endpoints), or a Pod if no Service has the name
//	namespace/key=value,... pods with these labels
//	name, key=value         same, in namespace "default"
//	10.0.0.5, 10.0.0.0/16   addresses (only as peer)
type Selector struct {
	Raw       string
	Namespace string
	Name      string
	Labels    map[string]string
	Net       *net.IPNet // set for addresses
}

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
	sel.Namespace, sel.Name = "default", s
	if ns, rest, ok := strings.Cut(s, "/"); ok {
		sel.Namespace, sel.Name = ns, rest
	}
	if sel.Namespace == "" || sel.Name == "" {
		return sel, fmt.Errorf("invalid selector %q: want namespace/name or namespace/key=value", s)
	}
	if strings.Contains(sel.Name, "=") {
		sel.Labels = map[string]string{}
		for _, kv := range strings.Split(sel.Name, ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return sel, fmt.Errorf("invalid label selector in %q", s)
			}
			sel.Labels[k] = v
		}
		sel.Name = ""
	}
	return sel, nil
}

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

func (sel Selector) labelString() string {
	var parts []string
	for k, v := range sel.Labels {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (sel Selector) matchesLabels(p *Pod) bool {
	if p.Namespace != sel.Namespace {
		return false
	}
	for k, v := range sel.Labels {
		if p.Labels[k] != v {
			return false
		}
	}
	return true
}

// Local returns the pods among pods (this node's) selected by sels. A name
// that is neither a Service nor a Pod anywhere in the cluster is an error. A
// pod that exists on another node is not.
func (r *Resolver) Local(ctx context.Context, sels []Selector, pods []*Pod) ([]*Pod, error) {
	set := map[*Pod]bool{}
	for _, sel := range sels {
		switch {
		case sel.Net != nil:
			continue
		case sel.Labels != nil:
			for _, p := range pods {
				if sel.matchesLabels(p) {
					set[p] = true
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
					bySvc := Selector{Namespace: sel.Namespace, Labels: svc.Selector}
					for _, p := range pods {
						if bySvc.matchesLabels(p) {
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
				return nil, fmt.Errorf("%s: no such Service or Pod", sel.Raw)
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

// Match selects traffic by peer address and port.
type Match struct {
	Nets  []*net.IPNet // empty: any peer
	Ports []uint16     // empty: any port, else TCP/UDP with this port on either side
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

// Matches reports whether traffic with this remote address and these ports
// is selected.
func (m Match) Matches(remote net.IP, ports ...uint16) bool {
	return m.MatchesAddr(remote) && m.MatchesPorts(ports...)
}

// MatchesAddr reports whether ip is one of the peers.
func (m Match) MatchesAddr(ip net.IP) bool {
	if len(m.Nets) == 0 {
		return true
	}
	return ip != nil && slices.ContainsFunc(m.Nets, func(n *net.IPNet) bool { return n.Contains(ip) })
}

// MatchesPorts reports whether one of ports is selected.
func (m Match) MatchesPorts(ports ...uint16) bool {
	if len(m.Ports) == 0 {
		return true
	}
	return slices.ContainsFunc(ports, func(p uint16) bool { return slices.Contains(m.Ports, p) })
}

// Selection selects traffic the same way for faults, kill and inspection:
// on the local pods matching Pods, with Peers at the other end (any if
// empty), using one of Ports on either side (any if empty).
type Selection struct {
	Pods  StrList  `json:"pods,omitempty"`
	Peers StrList  `json:"peers,omitempty"`
	Ports []uint16 `json:"ports,omitempty"`
}

// Validate checks the selectors: pods must select pods, not addresses.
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

// Resolve returns the pods among local selected by s.Pods (all of local if
// empty) and the match for the other end. Ports are expanded with the
// port/targetPort pairs of Services named in Pods or Peers.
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
				if svc, err := r.kube.service(ctx, sel.Namespace, sel.Name); err == nil {
					maps = append(maps, svc.Ports...)
				}
			}
		}
		mt.Ports = expandPorts(mt.Ports, maps)
	}
	return targets, mt, nil
}

// Peers resolves peer selectors cluster-wide into addresses, and expands
// ports with the port/targetPort pairs of selected Services.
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
			pods, err := r.kube.podsBySelector(ctx, sel.Namespace, sel.labelString())
			if err != nil {
				return Match{}, err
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
			return Match{}, fmt.Errorf("%s: no such Service or Pod", sel.Raw)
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

// expandPorts adds the other side of each Service port/targetPort pair that
// has one side in ports.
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

// StrList is a JSON string or list of strings.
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
