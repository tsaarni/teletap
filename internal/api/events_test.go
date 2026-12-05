package api

import (
	"testing"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/pods"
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
	f.names = map[string]bool{event.ContainerStart: true}
	if f.keep(&event.Event{Pod: "demo/a", EventName: event.ContainerExit, Container: "app"}) {
		t.Error("event_names did not filter")
	}
}
