package fault

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
)

// Spec is a fault: which pods and traffic it applies to, and the Action. Direction defaults to egress.
// Empty Containers (cgroup, syscall) and Processes (syscall) patterns match all.
type Spec struct {
	Name string `json:"name"`
	pods.Selection
	Containers pods.StrList `json:"containers,omitempty"`
	Processes  pods.StrList `json:"processes,omitempty"`
	Direction  string       `json:"direction,omitempty"`
	Match      *PacketMatch `json:"match,omitempty"`
	Action     Action       `json:"action"`
	Disabled   bool         `json:"disabled,omitempty"`
	TTLSec     float64      `json:"ttl_s,omitempty"`
}

// PacketMatch narrows a fault to some TCP or DNS traffic. TCP conditions and DNS names cannot be combined.
type PacketMatch struct {
	TCPFlags       []string `json:"tcp_flags,omitempty"`
	AfterBytes     uint64   `json:"after_bytes,omitempty"`
	AfterS         float64  `json:"after_s,omitempty"`
	ConnectionsPct int      `json:"connections_pct,omitempty"`
	DNSNames       []string `json:"dns_names,omitempty"`
}

// Action is what a fault does. Exactly one field is set.
type Action struct {
	Netem     *NetemSpec `json:"netem,omitempty"`
	Reject    bool       `json:"reject,omitempty"`
	DNSAnswer string     `json:"dns_answer,omitempty"`
	Close     string     `json:"close,omitempty"`
	Redirect  string     `json:"redirect,omitempty"`
	Cgroup    *Cgroup    `json:"cgroup,omitempty"`
	Syscall   *Syscall   `json:"syscall,omitempty"`
}

// Cgroup is the cgroup v2 settings a cgroup fault writes to each container. Zero values are not set.
type Cgroup struct {
	Freeze          bool    `json:"freeze,omitempty"`
	CPUMaxCores     float64 `json:"cpu_max_cores,omitempty"`
	CPUSetCPUs      string  `json:"cpuset_cpus,omitempty"`
	MemoryHighBytes uint64  `json:"memory_high_bytes,omitempty"`
	MemoryMaxBytes  uint64  `json:"memory_max_bytes,omitempty"`
	IOMax           *IOMax  `json:"io_max,omitempty"`
}

// IOMax is the io.max limits per disk, on the disks of Mountpoints, paths in the container, or on every
// disk of the node if empty. Zero limits are not set.
type IOMax struct {
	Mountpoints         pods.StrList `json:"mountpoints,omitempty"`
	ReadBytesPerS       uint64       `json:"read_bytes_per_s,omitempty"`
	WriteBytesPerS      uint64       `json:"write_bytes_per_s,omitempty"`
	ReadOperationsPerS  uint64       `json:"read_operations_per_s,omitempty"`
	WriteOperationsPerS uint64       `json:"write_operations_per_s,omitempty"`
}

const (
	Egress  = "egress"
	Ingress = "ingress"
	Both    = "both"
)

var tcpKinds = map[string]uint8{"syn": 1, "synack": 2, "fin": 4, "rst": 8}

var dnsRcodes = map[string]uint8{"nodata": 0, "servfail": 2, "nxdomain": 3, "refused": 5}

// validate checks a Spec before it is installed.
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
	for _, set := range []bool{a.Netem != nil, a.Reject, a.DNSAnswer != "", a.Close != "", a.Redirect != "", a.Cgroup != nil, a.Syscall != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("action needs exactly one of netem, reject, dns_answer, close, redirect, cgroup or syscall")
	}
	if a.Syscall != nil {
		return s.validateSyscall()
	}
	if len(s.Processes) > 0 {
		return errors.New("processes is only for syscall faults")
	}
	if a.Cgroup != nil {
		return s.validateCgroup()
	}
	if len(s.Containers) > 0 {
		return errors.New("containers is only for cgroup and syscall faults")
	}
	return s.validateNetwork()
}

// validateNetwork checks the action and match of a fault on traffic. Most of it rejects combinations that
// cannot work, such as a redirect with packet conditions: a redirect is decided at connect().
func (s *Spec) validateNetwork() error {
	a := s.Action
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

func (s *Spec) validateCgroup() error {
	if len(s.Peers) > 0 || len(s.Ports) > 0 || s.Direction != "" || s.Match != nil {
		return errors.New("a cgroup fault acts on containers: it takes no peers, ports, direction or match")
	}
	if err := resource.ValidatePatterns(s.Containers); err != nil {
		return fmt.Errorf("containers: %w", err)
	}
	if err := s.Action.Cgroup.validate(); err != nil {
		return fmt.Errorf("cgroup: %w", err)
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

// onContainers reports whether the fault acts on containers (cgroup) or their processes (syscall)
// instead of traffic.
func (s *Spec) onContainers() bool { return s.Action.Cgroup != nil || s.Action.Syscall != nil }

func (s *Spec) sides() (egress, ingress bool) {
	switch s.Direction {
	case Ingress:
		return false, true
	case Both:
		return true, true
	}
	return true, false
}

// Fault is a Spec with its creation time, expiry and current Status.
type Fault struct {
	Spec
	Created time.Time  `json:"created"`
	Expires *time.Time `json:"expires,omitempty"`
	Status  Status     `json:"status"`
}

// Status is a fault's state on this node: Network, Cgroups or Syscalls by the fault's action, the
// latter two never nil. Error says why it could not be applied.
type Status struct {
	Node     string           `json:"node"`
	Pods     []string         `json:"pods"`
	Network  *NetworkStatus   `json:"network,omitempty"`
	Cgroups  []CgroupInstall  `json:"cgroups,omitzero"`
	Syscalls []SyscallInstall `json:"syscalls,omitzero"`
	Error    string           `json:"error,omitempty"`
}

// NetworkStatus is the state of a network fault on this node: its resolved peers and ports, where it is
// installed, and its counters. Empty PeerNets or Ports match any.
type NetworkStatus struct {
	PeerNets    []string  `json:"peer_nets"`
	Ports       []uint16  `json:"ports"`
	Installs    []Install `json:"installs"`
	Matched     uint64    `json:"matched"`
	Connections uint64    `json:"connections"`
	Answered    uint64    `json:"answered"`
}

// Install is the kernel hook a fault uses on one pod, with its packet counts.
type Install struct {
	Pod       string `json:"pod"`
	Interface string `json:"interface"`
	Direction string `json:"direction"`
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	Drops     uint64 `json:"drops,omitempty"`
	Queued    uint32 `json:"queued,omitempty"`
}

// CgroupInstall is a cgroup file of a container that a fault sets, or would if HeldBy did not. For
// io.max it is the line of one Device.
type CgroupInstall struct {
	Pod         string   `json:"pod"`
	Container   string   `json:"container"`
	File        string   `json:"file"`
	Value       string   `json:"value,omitempty"`
	Original    string   `json:"original,omitempty"`
	Device      string   `json:"device,omitempty"`
	Mountpoints []string `json:"mountpoints,omitempty"`
	HeldBy      string   `json:"held_by,omitempty"`
	Overwritten bool     `json:"overwritten,omitempty"`
}

// Summary returns a one-line description of the fault.
func (s *Spec) Summary() string {
	if s.onContainers() {
		var parts []string
		if c := s.Action.Cgroup; c != nil {
			parts = append(parts, "cgroup"+c.summary())
		} else {
			parts = append(parts, "syscall"+s.Action.Syscall.summary())
		}
		if len(s.Containers) > 0 {
			parts = append(parts, "containers "+strings.Join(s.Containers, ","))
		}
		if len(s.Processes) > 0 {
			parts = append(parts, "processes "+strings.Join(s.Processes, ","))
		}
		if s.Disabled {
			parts = append(parts, "disabled")
		}
		return strings.Join(parts, "; ")
	}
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
