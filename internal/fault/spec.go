package fault

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"teletap/internal/pods"
)

// Spec is a named, desired fault, in three parts:
//
//   - which traffic: the selection (pods, peers, ports) and the direction,
//     seen from the pods: egress (pods -> peers, default), ingress
//     (peers -> pods) or both,
//   - which packets of it: Match, optional conditions checked by BPF,
//   - what happens to them: Action, exactly one of netem, reject or
//     dns_answer.
//
// Faults are kept in memory, in order, and reconciled continuously against
// the pods on this node, so they follow pod restarts, rollouts and IP
// changes. Each packet gets at most one tc fault (netem, dns_answer), the
// first matching one in order. Reject applies before them.
type Spec struct {
	Name string `json:"name"`
	pods.Selection
	Direction string       `json:"direction,omitempty"`
	Match     *PacketMatch `json:"match,omitempty"`
	Action    Action       `json:"action"`
	Disabled  bool         `json:"disabled,omitempty"` // keep the fault but do not install it
	TTLSec    float64      `json:"ttl_s,omitempty"`    // remove after this many seconds, 0 = never
}

// PacketMatch narrows a fault to some packets.
type PacketMatch struct {
	// TCP segments with any of these: syn, synack, fin, rst.
	TCPFlags []string `json:"tcp_flags,omitempty"`
	// TCP payload beyond this many bytes per flow and direction.
	AfterBytes uint64 `json:"after_bytes,omitempty"`
	// DNS over UDP about these names or their subdomains.
	DNSNames []string `json:"dns_names,omitempty"`
}

// Action is what happens to the matched packets: exactly one field is set.
type Action struct {
	Netem     *NetemSpec `json:"netem,omitempty"`      // delay, loss, rate, ...
	Reject    bool       `json:"reject,omitempty"`     // TCP reset, ICMP port unreachable for others
	DNSAnswer string     `json:"dns_answer,omitempty"` // nxdomain, servfail, refused or nodata
}

const (
	Egress  = "egress"
	Ingress = "ingress"
	Both    = "both"
)

var tcpKinds = map[string]uint8{"syn": 1, "synack": 2, "fin": 4, "rst": 8}

var dnsRcodes = map[string]uint8{"nodata": 0, "servfail": 2, "nxdomain": 3, "refused": 5}

func (s *Spec) validate() error {
	if s.Name == "" || strings.ContainsAny(s.Name, "/ ") {
		return fmt.Errorf("invalid fault name %q", s.Name)
	}
	if len(s.Pods) == 0 {
		return errors.New("pods is required")
	}
	if err := s.Selection.Validate(); err != nil {
		return err
	}
	switch s.Direction {
	case "", Egress, Ingress, Both:
	default:
		return fmt.Errorf("invalid direction %q: want egress, ingress or both", s.Direction)
	}
	if s.TTLSec < 0 {
		return errors.New("ttl_s must not be negative")
	}
	a := s.Action
	n := 0
	for _, set := range []bool{a.Netem != nil, a.Reject, a.DNSAnswer != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("action needs exactly one of netem, reject or dns_answer")
	}
	if a.Netem != nil {
		if err := a.Netem.validate(); err != nil {
			return fmt.Errorf("netem: %w", err)
		}
	}
	if m := s.Match; m != nil {
		if err := m.validate(); err != nil {
			return fmt.Errorf("match: %w", err)
		}
		if a.Reject {
			return errors.New("reject cannot be combined with match")
		}
	}
	if a.DNSAnswer != "" {
		if _, ok := dnsRcodes[a.DNSAnswer]; !ok {
			return fmt.Errorf("invalid dns_answer %q: want nxdomain, servfail, refused or nodata",
				a.DNSAnswer)
		}
		if s.Match == nil || len(s.Match.DNSNames) == 0 {
			return errors.New("dns_answer needs match.dns_names")
		}
	}
	return nil
}

func (m *PacketMatch) validate() error {
	tcp := len(m.TCPFlags) > 0 || m.AfterBytes > 0
	if tcp && len(m.DNSNames) > 0 {
		return errors.New("tcp and dns conditions cannot be combined")
	}
	if !tcp && len(m.DNSNames) == 0 {
		return errors.New("empty match")
	}
	for _, f := range m.TCPFlags {
		if _, ok := tcpKinds[f]; !ok {
			return fmt.Errorf("invalid tcp flag %q: want syn, synack, fin or rst", f)
		}
	}
	if len(m.DNSNames) > 64 {
		return errors.New("at most 64 dns_names")
	}
	for _, n := range m.DNSNames {
		if _, err := dnsWire(n); err != nil {
			return err
		}
	}
	return nil
}

// direction returns where to install: egress and/or ingress.
func (s *Spec) sides() (egress, ingress bool) {
	switch s.Direction {
	case Ingress:
		return false, true
	case Both:
		return true, true
	}
	return true, false
}

// Fault is a Spec with its state on this node.
type Fault struct {
	Spec
	Created time.Time  `json:"created"`
	Expires *time.Time `json:"expires,omitempty"`
	Status  Status     `json:"status"`
}

type Status struct {
	Node     string    `json:"node"`
	Pods     []string  `json:"pods"`      // matched pods on this node
	PeerNets []string  `json:"peer_nets"` // resolved peers, empty = any
	Ports    []uint16  `json:"ports"`     // resolved ports, empty = any
	Installs []Install `json:"installs"`
	Matched  uint64    `json:"matched,omitempty"`  // packets meeting the match conditions
	Answered uint64    `json:"answered,omitempty"` // DNS queries answered
	Error    string    `json:"error,omitempty"`
}

// Install is one place a fault is installed, with its counters. For netem
// these are the packets passed and dropped by the netem qdisc, for reject the
// packets rejected.
type Install struct {
	Pod       string `json:"pod"`
	Interface string `json:"interface"` // eth0 in the pod, or the host-side veth for ingress
	Direction string `json:"direction"`
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	Drops     uint64 `json:"drops,omitempty"`
	Queued    uint32 `json:"queued,omitempty"`
}
