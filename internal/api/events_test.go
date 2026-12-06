package api

import (
	"testing"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/trace"
)

func TestEventFilter(t *testing.T) {
	f := eventFilter{
		pods:       map[string]bool{"demo/a": true},
		containers: []string{"app*"},
		match:      pods.Match{Ports: []uint16{80}},
	}
	for _, tc := range []struct {
		e    event.Event
		keep bool
	}{
		{event.Event{Pod: "demo/a", EventName: event.ContainerExit, Container: "app1"}, true},
		{event.Event{Pod: "demo/b", EventName: event.ContainerExit, Container: "app1"}, false},
		{event.Event{Pod: "demo/a", EventName: event.ContainerExit, Container: "sidecar"}, false},
		// Ports filter network events only, containers only events with a container.
		{event.Event{Pod: "demo/a", EventName: event.ThresholdCrossed, Container: "app"}, true},
		{event.Event{Pod: "demo/a", EventName: event.TCPConnect, SrcAddress: "10.0.0.1", SrcPort: 40000,
			DstAddress: "10.0.0.2", DstPort: 80}, true},
		{event.Event{Pod: "demo/a", EventName: event.TCPConnect, SrcAddress: "10.0.0.1", SrcPort: 40000,
			DstAddress: "10.0.0.2", DstPort: 8080}, false},
	} {
		if got := f.keep(&tc.e); got != tc.keep {
			t.Errorf("%+v: keep = %v", tc.e, got)
		}
	}
	// syscall.error is left out unless asked for.
	sysErr := event.Event{Pod: "demo/a", EventName: event.SyscallError, Container: "app", Syscall: "connect", Errno: "ECONNREFUSED"}
	if f.keep(&sysErr) {
		t.Error("syscall.error kept by default")
	}
	sf, err := trace.NewSyscallFilter([]string{"connect"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.syscalls = sf
	if !f.keep(&sysErr) {
		t.Error("syscall.error dropped when asked for")
	}
	if f.keep(&event.Event{Pod: "demo/a", EventName: event.SyscallError, Container: "app", Syscall: "connect", Errno: "EAGAIN"}) {
		t.Error("EAGAIN kept without errnos")
	}
	f.syscalls = nil

	f.names = map[string]bool{event.ContainerStart: true}
	if f.keep(&event.Event{Pod: "demo/a", EventName: event.ContainerExit, Container: "app"}) {
		t.Error("event_names did not filter")
	}
}

func TestUnavailableEvents(t *testing.T) {
	s := &Server{TracingError: "no BTF"}
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{nil, ""},
		{[]string{"container.start", "threshold.crossed", "thread.held", "syscall.error"}, ""},
		{[]string{"container.start", "process.exec"}, "process.exec needs tracing, unavailable on this node: no BTF"},
		{[]string{"tcp.connect"}, "tcp.connect needs tracing, unavailable on this node: no BTF"},
	} {
		got := ""
		if err := s.unavailableEvents(tc.names); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%v: %q, want %q", tc.names, got, tc.want)
		}
	}
}

func TestTracingPart(t *testing.T) {
	if ok, why := (&Server{}).tracingPart((*trace.Tracer).ProcessError); ok || why != "tracing is unavailable" {
		t.Errorf("without tracing: %v %q", ok, why)
	}
}
