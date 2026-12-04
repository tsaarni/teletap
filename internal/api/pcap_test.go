package api

import (
	"fmt"
	"strings"
	"testing"

	"teletap/internal/fault"
	"teletap/internal/inspect"
	"teletap/internal/trace"
)

func testFaults() []*fault.Fault {
	f := func(name string, a fault.Action, ps []string, ins ...fault.Install) *fault.Fault {
		return &fault.Fault{
			Spec:   fault.Spec{Name: name, Action: a},
			Status: fault.Status{Pods: ps, Installs: ins},
		}
	}
	return []*fault.Fault{
		f("slow", fault.Action{Netem: &fault.NetemSpec{DelayMs: 100, LossPct: 5}}, []string{"demo/a", "demo/b"},
			fault.Install{Pod: "demo/a", Interface: "eth0", Direction: "egress", Packets: 10, Drops: 2},
			fault.Install{Pod: "demo/b", Interface: "eth0", Direction: "egress", Packets: 99}),
		// close=fin: no installs, selected by Status.Pods.
		f("finish", fault.Action{Close: "fin"}, []string{"demo/a"}),
		f("other", fault.Action{Reject: true}, []string{"demo/b"},
			fault.Install{Pod: "demo/b", Interface: "eth0", Direction: "egress", Packets: 1}),
	}
}

func TestFaultLines(t *testing.T) {
	got := faultLines(testFaults(), "demo/a")
	want := []string{
		"fault slow: netem delay 100ms loss 5%; egress; installed egress eth0",
		"fault finish: close fin; egress",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFaultCounters(t *testing.T) {
	gs := faultCounters(testFaults(), "demo/a")
	got := fmt.Sprint(gs)
	want := "[{fault slow [{egress eth0 netem sent 10} {egress eth0 netem dropped 2} {matched (all pods) 0} " +
		"{connections (all pods) 0} {answered (all pods) 0}] true} " +
		"{fault finish [{matched 0} {connections 0} {answered 0}] true}]"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestTracerCounters(t *testing.T) {
	gs := tracerCounters([]trace.Counters{{Pod: "demo/a", Retransmits: 3,
		Drops: map[string]uint64{"TCP_INVALID_SEQUENCE": 4, "NO_SOCKET": 1, "PACKET_SOCK_ERROR": 2}}})
	if len(gs) != 2 || gs[0].Name != "tcp events" || gs[0].Counters[1] != (inspect.Counter{Name: "retransmits", Value: 3}) {
		t.Errorf("%v", gs)
	}
	if fmt.Sprint(gs[1].Counters) != "[{NO_SOCKET 1} {PACKET_SOCK_ERROR (capture sockets, incl. this one) 2} {TCP_INVALID_SEQUENCE 4}]" {
		t.Errorf("kernel drops %v", gs[1].Counters)
	}
}
