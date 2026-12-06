// Package event defines the events of pods that teletap streams in /events and writes to captures, and the
// hub that fans them out to subscribers.
package event

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Event is something that happened in a pod, named like the capture journal fields. In socket events the
// source is the pod's end. Empty fields are omitted.
type Event struct {
	Time           time.Time `json:"time"`
	Pod            string    `json:"pod"`
	EventName      string    `json:"event_name"`
	Transport      string    `json:"network_transport,omitempty"`
	SrcAddress     string    `json:"source_address,omitempty"`
	SrcPort        uint16    `json:"source_port,omitempty"`
	DstAddress     string    `json:"destination_address,omitempty"`
	DstPort        uint16    `json:"destination_port,omitempty"`
	CommunityID    string    `json:"community_id,omitempty"`
	TCPState       string    `json:"tcp_state,omitempty"`
	TCPOldState    string    `json:"tcp_old_state,omitempty"`
	DurationMs     float64   `json:"duration_ms,omitempty"`
	DropReason     string    `json:"drop_reason,omitempty"`
	Container      string    `json:"container,omitempty"`
	PID            int       `json:"pid,omitempty"`
	TID            int       `json:"tid,omitempty"`
	ParentPID      int       `json:"parent_pid,omitempty"`
	Command        string    `json:"command,omitempty"`
	Executable     string    `json:"executable,omitempty"`
	Args           []string  `json:"args,omitempty"`
	ExitCode       *int      `json:"exit_code,omitempty"`
	Signal         string    `json:"signal,omitempty"`
	Syscall        string    `json:"syscall,omitempty"`
	Errno          string    `json:"errno,omitempty"`
	Path           string    `json:"path,omitempty"`
	FaultName      string    `json:"fault_name,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	RecordingName  string    `json:"recording_name,omitempty"`
	ThresholdName  string    `json:"threshold_name,omitempty"`
	Metric         string    `json:"metric,omitempty"`
	MetricValue    *float64  `json:"metric_value,omitempty"`
	ThresholdValue *float64  `json:"threshold_value,omitempty"`
}

// Event names.
const (
	TCPConnect       = "tcp.connect"
	TCPState         = "tcp.state"
	TCPRetransmit    = "tcp.retransmit"
	TCPResetSent     = "tcp.reset_sent"
	TCPResetReceived = "tcp.reset_received"
	SkbDrop          = "skb.drop"
	ContainerStart   = "container.start"
	ContainerExit    = "container.exit"
	ContainerOOMKill = "container.oom_kill"
	ProcessExec      = "process.exec"
	ProcessExit      = "process.exit"
	SyscallError     = "syscall.error"
	ThreadHeld       = "thread.held"
	ThreadResumed    = "thread.resumed"
	ThresholdCrossed = "threshold.crossed"
	ThresholdCleared = "threshold.cleared"
)

// Network reports whether the event is about traffic, so that peer and port filters apply to it.
func (e *Event) Network() bool {
	return strings.HasPrefix(e.EventName, "tcp.") || strings.HasPrefix(e.EventName, "skb.")
}

// Source returns the source address and port, or the zero AddrPort if there is no address.
func (e *Event) Source() netip.AddrPort { return addrPort(e.SrcAddress, e.SrcPort) }

// Destination returns the destination address and port, or the zero AddrPort if there is no address.
func (e *Event) Destination() netip.AddrPort { return addrPort(e.DstAddress, e.DstPort) }

func addrPort(addr string, port uint16) netip.AddrPort {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(a, port)
}

// Hub fans events out to subscribers. A subscriber whose channel is full misses events.
type Hub struct {
	mu   sync.Mutex
	subs map[chan *Event]struct{}
}

// NewHub returns an empty Hub.
func NewHub() *Hub { return &Hub{subs: map[chan *Event]struct{}{}} }

// Subscribe returns a channel of all events from now on.
func (h *Hub) Subscribe() chan *Event {
	ch := make(chan *Event, 1024)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Unsubscribe(ch chan *Event) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

// Publish sends e to every subscriber without blocking.
func (h *Hub) Publish(e *Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
		}
	}
}
