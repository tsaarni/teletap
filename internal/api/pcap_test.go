package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"teletap/internal/fault"
	"teletap/internal/inspect"
	"teletap/internal/netinfo"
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

func TestEventNote(t *testing.T) {
	ts := time.Unix(100, 0)
	for _, tc := range []struct {
		e    trace.Event
		msg  string
		flds string
	}{
		{trace.Event{Type: "connect", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.1", Port: 40000},
			Dst: &netinfo.Addr{IP: "10.0.0.2", Port: 80}, State: "ESTABLISHED", ConnectMs: 1.234},
			"connect tcp 10.0.0.1:40000 -> 10.0.0.2:80: 1.2 ms",
			"TYPE=connect PROTO=tcp SRC=10.0.0.1:40000 DST=10.0.0.2:80 STATE=ESTABLISHED CONNECT_MS=1.234"},
		{trace.Event{Type: "state", Proto: "tcp", Src: &netinfo.Addr{IP: "fd00::1", Port: 80},
			Dst: &netinfo.Addr{IP: "fd00::2", Port: 5000}, State: "CLOSE_WAIT", OldState: "ESTABLISHED"},
			"state tcp [fd00::1]:80 -> [fd00::2]:5000: ESTABLISHED -> CLOSE_WAIT",
			"TYPE=state PROTO=tcp SRC=[fd00::1]:80 DST=[fd00::2]:5000 STATE=CLOSE_WAIT OLD_STATE=ESTABLISHED"},
		{trace.Event{Type: "drop", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.2", Port: 80},
			Dst: &netinfo.Addr{IP: "10.0.0.1"}, Reason: "NO_SOCKET"},
			"drop tcp 10.0.0.2:80 -> 10.0.0.1: NO_SOCKET",
			"TYPE=drop PROTO=tcp SRC=10.0.0.2:80 DST=10.0.0.1 REASON=NO_SOCKET"},
		{trace.Event{Type: "retransmit", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.1", Port: 1}},
			"retransmit tcp 10.0.0.1:1 -> *",
			"TYPE=retransmit PROTO=tcp SRC=10.0.0.1:1 DST=*"},
	} {
		tc.e.Time = ts
		n := eventNote(&tc.e)
		var fs []string
		for _, f := range n.Fields {
			fs = append(fs, strings.TrimPrefix(f.Name, "TELETAP_")+"="+f.Value)
		}
		if n.Message != tc.msg || strings.Join(fs, " ") != tc.flds || !n.Time.Equal(ts) {
			t.Errorf("%+v:\n%q\n%q", tc.e, n.Message, strings.Join(fs, " "))
		}
		if n.Proto != tc.e.Proto || (tc.e.Src != nil) != n.Src.IsValid() || (tc.e.Dst != nil) != n.Dst.IsValid() {
			t.Errorf("%+v: flow %s %s %s", tc.e, n.Proto, n.Src, n.Dst)
		}
	}
}

// TestForwardNotes: only the pod's events and the changes of faults
// affecting it are forwarded.
func TestForwardNotes(t *testing.T) {
	events, changes := make(chan *trace.Event, 4), make(chan fault.Change, 4)
	out := make(chan inspect.Note, 8)
	ev := func(pod string) *trace.Event {
		return &trace.Event{Pod: pod, Type: "retransmit", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.1", Port: 1}}
	}
	f := testFaults()[0]
	events <- ev("demo/b")
	events <- ev("demo/a")
	changes <- fault.Change{Kind: "removed", Fault: f, Pods: []string{"demo/b"}}
	changes <- fault.Change{Kind: "installed", Fault: f, Pods: []string{"demo/b", "demo/a"}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { forwardNotes(ctx, "demo/a", events, changes, out); close(done) }()
	var got []string
	for range 2 {
		select {
		case n := <-out:
			got = append(got, n.Message)
		case <-time.After(5 * time.Second):
			t.Fatal("no note")
		}
	}
	cancel()
	<-done
	if len(out) != 0 {
		t.Errorf("extra note %+v", <-out)
	}
	want := map[string]bool{
		"retransmit tcp 10.0.0.1:1 -> *": true,
		"fault slow installed: netem delay 100ms loss 5%; egress; installed egress eth0": true,
	}
	for _, m := range got {
		if !want[m] {
			t.Errorf("note %q", m)
		}
	}
}
