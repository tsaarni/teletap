package fault

import (
	"errors"
	"fmt"
	"slices"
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
//   - what happens to them: Action, exactly one of netem, reject,
//     dns_answer, close or redirect.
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
	// TCP segments once the flow is this many seconds old.
	AfterS float64 `json:"after_s,omitempty"`
	// Only this share of TCP connections, 1..100, picked by a hash of the
	// connection's addresses and ports: the same connections in every fault.
	ConnectionsPct int `json:"connections_pct,omitempty"`
	// DNS over UDP about these names or their subdomains.
	DNSNames []string `json:"dns_names,omitempty"`
}

// Action is what happens to the matched packets: exactly one field is set.
//
// Not supported yet, tried in prototypes:
//   - read_window (slow reader): bpf_setsockopt from a TCP iterator works on
//     existing sockets, but TCP_WINDOW_CLAMP alone has no effect (receive
//     autotuning resets it) and needs a small SO_RCVBUF too. Restoring leaves
//     the buffer locked (autotuning off), and a zero window is not reachable.
//   - segment_bytes (slicer): TCP_MAXSEG from sock_ops, new connections only.
//     Untested.
type Action struct {
	Netem     *NetemSpec `json:"netem,omitempty"`      // delay, loss, rate, ...
	Reject    bool       `json:"reject,omitempty"`     // TCP reset, ICMP port unreachable for others
	DNSAnswer string     `json:"dns_answer,omitempty"` // nxdomain, servfail, refused or nodata
	Close     string     `json:"close,omitempty"`      // reset: matching segments become resets; fin: teletap shuts the sockets down
	Redirect  string     `json:"redirect,omitempty"`   // send new connections elsewhere: ns/svc[:port] or ip[:port]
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
	for _, set := range []bool{a.Netem != nil, a.Reject, a.DNSAnswer != "", a.Close != "", a.Redirect != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("action needs exactly one of netem, reject, dns_answer, close or redirect")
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
	if a.Redirect != "" {
		if _, _, err := pods.ParseTarget(a.Redirect); err != nil {
			return err
		}
		if s.Direction != "" && s.Direction != Egress {
			return errors.New("redirect acts on the pods' own connections: direction must be egress")
		}
		if m := s.Match; m != nil && (len(m.TCPFlags) > 0 || m.AfterBytes > 0 || m.AfterS > 0 || len(m.DNSNames) > 0) {
			return errors.New("redirect decides at connect(): only connections_pct can be combined with it")
		}
	}
	if a.Close == "fin" {
		if s.Direction != "" && s.Direction != Egress {
			return errors.New("close=fin acts on whole connections: direction must be egress")
		}
		if m := s.Match; m != nil && (len(m.TCPFlags) > 0 || m.AfterBytes > 0 || len(m.DNSNames) > 0) {
			return errors.New("close=fin is decided per connection: only after_s and connections_pct can be combined with it (close=reset for after_bytes)")
		}
	}
	if a.Close != "" {
		if a.Close != "reset" && a.Close != "fin" {
			return fmt.Errorf("invalid close %q: want reset or fin", a.Close)
		}
		if m := s.Match; m != nil {
			if len(m.DNSNames) > 0 {
				return errors.New("close acts on TCP: it cannot be combined with dns_names")
			}
			if slices.ContainsFunc(m.TCPFlags, func(f string) bool { return f == "syn" || f == "synack" }) {
				return errors.New("close does not act on handshake segments (syn, synack)")
			}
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
	if m.AfterS < 0 {
		return errors.New("after_s must not be negative")
	}
	if m.ConnectionsPct < 0 || m.ConnectionsPct > 100 {
		return errors.New("connections_pct must be within 1..100")
	}
	tcp := len(m.TCPFlags) > 0 || m.AfterBytes > 0 || m.AfterS > 0 || m.ConnectionsPct > 0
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
	Node        string    `json:"node"`
	Pods        []string  `json:"pods"`      // matched pods on this node
	PeerNets    []string  `json:"peer_nets"` // resolved peers, empty = any
	Ports       []uint16  `json:"ports"`     // resolved ports, empty = any
	Installs    []Install `json:"installs"`
	Matched     uint64    `json:"matched,omitempty"`     // packets meeting the match conditions
	Connections uint64    `json:"connections,omitempty"` // TCP flows (per direction) that started to match
	Answered    uint64    `json:"answered,omitempty"`    // DNS queries answered
	Error       string    `json:"error,omitempty"`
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

// Summary describes the spec in one short line: action, direction, peers,
// ports and match conditions, e.g. "netem delay 100ms loss 5%; egress;
// peers demo/app=db; ports 5432".
func (s *Spec) Summary() string {
	var act string
	switch a := s.Action; {
	case a.Netem != nil:
		act = "netem" + a.Netem.summary()
	case a.Reject:
		act = "reject"
	case a.DNSAnswer != "":
		act = "dns_answer " + a.DNSAnswer
	case a.Close != "":
		act = "close " + a.Close
	case a.Redirect != "":
		act = "redirect to " + a.Redirect
	}
	dir := s.Direction
	if dir == "" {
		dir = Egress
	}
	parts := []string{act, dir}
	if len(s.Peers) > 0 {
		parts = append(parts, "peers "+strings.Join(s.Peers, ","))
	}
	if len(s.Ports) > 0 {
		ps := make([]string, len(s.Ports))
		for i, p := range s.Ports {
			ps[i] = fmt.Sprint(p)
		}
		parts = append(parts, "ports "+strings.Join(ps, ","))
	}
	if m := s.Match; m != nil {
		var ms []string
		if len(m.TCPFlags) > 0 {
			ms = append(ms, "tcp_flags "+strings.Join(m.TCPFlags, ","))
		}
		if m.AfterBytes > 0 {
			ms = append(ms, fmt.Sprintf("after_bytes %d", m.AfterBytes))
		}
		if m.AfterS > 0 {
			ms = append(ms, fmt.Sprintf("after %gs", m.AfterS))
		}
		if m.ConnectionsPct > 0 {
			ms = append(ms, fmt.Sprintf("%d%% of connections", m.ConnectionsPct))
		}
		if len(m.DNSNames) > 0 {
			ms = append(ms, "dns_names "+strings.Join(m.DNSNames, ","))
		}
		parts = append(parts, "match "+strings.Join(ms, " "))
	}
	if s.Disabled {
		parts = append(parts, "disabled")
	}
	return strings.Join(parts, "; ")
}

// summary is the set impairments, e.g. " delay 100ms loss 5%".
func (n NetemSpec) summary() string {
	var b strings.Builder
	add := func(format string, v any) { fmt.Fprintf(&b, " "+format, v) }
	if n.DelayMs > 0 {
		add("delay %gms", n.DelayMs)
	}
	if n.JitterMs > 0 {
		add("jitter %gms", n.JitterMs)
	}
	if n.LossPct > 0 {
		add("loss %g%%", n.LossPct)
	}
	if n.LossBurst > 1 {
		add("burst %g", n.LossBurst)
	}
	if n.DuplicatePct > 0 {
		add("duplicate %g%%", n.DuplicatePct)
	}
	if n.CorruptPct > 0 {
		add("corrupt %g%%", n.CorruptPct)
	}
	if n.ReorderPct > 0 {
		add("reorder %g%%", n.ReorderPct)
	}
	if n.RateKbit > 0 {
		add("rate %dkbit", n.RateKbit)
	}
	return b.String()
}
