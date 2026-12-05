package event

import "testing"

func TestHub(t *testing.T) {
	h := NewHub()
	a, b := h.Subscribe(), h.Subscribe()
	h.Publish(&Event{EventName: ContainerStart})
	if (<-a).EventName != ContainerStart || (<-b).EventName != ContainerStart {
		t.Fatal("subscribers missed the event")
	}
	h.Unsubscribe(b)
	for range cap(a) + 1 {
		h.Publish(&Event{EventName: TCPConnect})
	}
	if len(a) != cap(a) || len(b) != 0 {
		t.Errorf("full subscriber has %d, unsubscribed has %d", len(a), len(b))
	}
}

func TestNetwork(t *testing.T) {
	for name, want := range map[string]bool{TCPConnect: true, SkbDrop: true, ContainerExit: false, ThresholdCrossed: false} {
		if got := (&Event{EventName: name}).Network(); got != want {
			t.Errorf("%s: Network() = %v", name, got)
		}
	}
}
