package pods

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Target is where a redirect sends connections: one address per family, and
// a port (0 = keep the port the application connected to).
type Target struct {
	IPs  []net.IP
	Port uint16
}

// ParseTarget splits a redirect target into the address part and the port:
// "ns/name", "ns/name:port", "10.0.0.5", "10.0.0.5:80", "fd00::5" or
// "[fd00::5]:80".
func ParseTarget(s string) (addr string, port uint16, err error) {
	if ip := net.ParseIP(s); ip != nil {
		return s, 0, nil
	}
	addr = s
	if i := strings.LastIndex(s, ":"); i >= 0 {
		p, perr := strconv.ParseUint(s[i+1:], 10, 16)
		if perr != nil || p == 0 {
			return "", 0, fmt.Errorf("invalid port in redirect target %q", s)
		}
		addr, port = strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]"), uint16(p)
	}
	if net.ParseIP(addr) != nil {
		return addr, port, nil
	}
	sel, err := ParseSelector(addr)
	if err != nil {
		return "", 0, fmt.Errorf("redirect target: %w", err)
	}
	if sel.Labels != nil {
		return "", 0, fmt.Errorf("redirect target %q: want a Service, a Pod or an address, not labels", s)
	}
	return addr, port, nil
}

// Target resolves a redirect target. A Service resolves to its ClusterIPs,
// so that connections are still load-balanced to its endpoints, and a port
// is the Service's port. A Pod resolves to its IPs.
func (r *Resolver) Target(ctx context.Context, s string) (Target, error) {
	addr, port, err := ParseTarget(s)
	if err != nil {
		return Target{}, err
	}
	t := Target{Port: port}
	if ip := net.ParseIP(addr); ip != nil {
		t.IPs = []net.IP{ip}
		return t, nil
	}
	if r.kube == nil {
		return Target{}, fmt.Errorf("redirect target %s: kube API unavailable, give an address", addr)
	}
	sel, _ := ParseSelector(addr)
	var ips []string
	svc, err := r.kube.service(ctx, sel.Namespace, sel.Name)
	switch {
	case err == nil:
		if len(svc.ClusterIPs) == 0 {
			return Target{}, fmt.Errorf("redirect target %s: headless Service, no ClusterIP", addr)
		}
		ips = svc.ClusterIPs
	case errors.Is(err, errNotFound):
		pod, err := r.kube.pod(ctx, sel.Namespace, sel.Name)
		if errors.Is(err, errNotFound) {
			return Target{}, fmt.Errorf("redirect target %s: no such Service or Pod", addr)
		} else if err != nil {
			return Target{}, err
		}
		ips = pod.ips()
	default:
		return Target{}, err
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			t.IPs = append(t.IPs, ip)
		}
	}
	if len(t.IPs) == 0 {
		return Target{}, fmt.Errorf("redirect target %s: no addresses", addr)
	}
	return t, nil
}
