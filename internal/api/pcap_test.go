package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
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
		"injected fault slow: netem delay 100ms loss 5%; egress; installed egress eth0",
		"injected fault finish: close fin; egress",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFaultCounters(t *testing.T) {
	gs := faultCounters(testFaults(), "demo/a")
	got := fmt.Sprint(gs)
	want := "[{injected fault slow [{matched (all pods) 0} {netem egress eth0 sent 10} {netem egress eth0 dropped 2} " +
		"{connections (all pods) 0} {answered (all pods) 0}] true} " +
		"{injected fault finish [{matched 0} {connections 0} {answered 0}] true}]"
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
			"TCP connected 10.0.0.1:40000 -> 10.0.0.2:80 in 1.2 ms",
			"TYPE=connect PROTO=tcp SRC=10.0.0.1:40000 DST=10.0.0.2:80 STATE=ESTABLISHED CONNECT_MS=1.234"},
		{trace.Event{Type: "state", Proto: "tcp", Src: &netinfo.Addr{IP: "fd00::1", Port: 80},
			Dst: &netinfo.Addr{IP: "fd00::2", Port: 5000}, State: "CLOSE_WAIT", OldState: "ESTABLISHED"},
			"TCP state [fd00::1]:80 -> [fd00::2]:5000: ESTABLISHED -> CLOSE_WAIT",
			"TYPE=state PROTO=tcp SRC=[fd00::1]:80 DST=[fd00::2]:5000 STATE=CLOSE_WAIT OLD_STATE=ESTABLISHED"},
		{trace.Event{Type: "drop", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.2", Port: 80},
			Dst: &netinfo.Addr{IP: "10.0.0.1"}, Reason: "NO_SOCKET"},
			"kernel drop TCP 10.0.0.2:80 -> 10.0.0.1: NO_SOCKET (no socket for the port)",
			"TYPE=drop PROTO=tcp SRC=10.0.0.2:80 DST=10.0.0.1 REASON=NO_SOCKET"},
		{trace.Event{Type: "retransmit", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.1", Port: 1}},
			"TCP retransmit 10.0.0.1:1 -> *",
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

// TestForward: only the notes kept are forwarded, until ctx is done, even
// when blocked sending.
func TestForward(t *testing.T) {
	events := make(chan *trace.Event, 4)
	out := make(chan inspect.Note) // unbuffered: the second note blocks
	ev := func(pod string) *trace.Event {
		return &trace.Event{Pod: pod, Type: "retransmit", Proto: "tcp", Src: &netinfo.Addr{IP: "10.0.0.1", Port: 1}}
	}
	for _, pod := range []string{"demo/b", "demo/a", "demo/a"} {
		events <- ev(pod)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		forward(ctx, events, out, func(e *trace.Event) (inspect.Note, bool) { return eventNote(e), e.Pod == "demo/a" })
		close(done)
	}()
	select {
	case n := <-out:
		if n.Message != "TCP retransmit 10.0.0.1:1 -> *" {
			t.Errorf("note %q", n.Message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no note")
	}
	for len(events) > 0 { // the second demo/a event taken
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

// TestAnnotatorStart: the fault and tracer annotators say what they record.
func TestAnnotatorStart(t *testing.T) {
	s := &Server{Faults: fault.New(nil, nil), TracingError: "no BTF"}
	a := s.faultAnnotator("demo/a")
	defer a.Close()
	if got := a.Start(); strings.Join(got, "|") != "injected faults at start: none|"+faultChangesNote {
		t.Errorf("faults: %q", got)
	}
	if got := s.tracerAnnotator("demo/a"); got.Events != nil || got.Close != nil ||
		strings.Join(got.Start(), "|") != "TCP events and process comments: not recorded, tracing is unavailable: no BTF" {
		t.Errorf("tracer: %q", got.Start())
	}
}

// TestProcessComments: the owner is looked up for the pod's end, by
// direction, and never retried.
func TestProcessComments(t *testing.T) {
	var queries []string
	a := processComments(func(proto uint8, local, remote netip.AddrPort) (inspect.Process, bool) {
		queries = append(queries, fmt.Sprint(proto, " ", local, " ", remote))
		if local.Port() == 5353 {
			return inspect.Process{PID: 7, Comm: "nslookup", Container: "app"}, true
		}
		return inspect.Process{}, false
	})
	ap := netip.MustParseAddrPort
	for _, tc := range []struct {
		f    inspect.Flow
		want string
	}{
		{inspect.Flow{Proto: 17, Src: ap("10.96.0.10:53"), Dst: ap("10.244.1.10:5353")}, "socket owner: nslookup pid 7 (container app)"},
		{inspect.Flow{Proto: 6, Src: ap("10.244.1.10:40001"), Dst: ap("10.244.1.7:8080"), Out: true}, ""},
	} {
		c, retry := a.Flow(tc.f)
		if strings.Join(c, "|") != tc.want || retry {
			t.Errorf("%+v: %q, retry %v", tc.f, c, retry)
		}
	}
	want := "17 10.244.1.10:5353 10.96.0.10:53|6 10.244.1.10:40001 10.244.1.7:8080"
	if strings.Join(queries, "|") != want {
		t.Errorf("queries %q", queries)
	}
}

// TestPcapTLSKeysParam: tls_keys needs pcapng, checked before the pod.
func TestPcapTLSKeysParam(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"pod=a&format=pcap&tls_keys=true", "tls_keys needs format=pcapng"},
		{"pod=a&tls_keys=yes", "invalid tls_keys"},
	} {
		rec := httptest.NewRecorder()
		(&Server{}).pcap(rec, httptest.NewRequest("GET", "/pcap?"+tc.query, nil))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: %d %s", tc.query, rec.Code, rec.Body)
		}
	}
	if on, err := tlsKeysParam("false", inspect.FormatPcap); on || err != nil {
		t.Errorf("tls_keys=false with pcap: %v %v", on, err)
	}
}

// TestTLSKeysUnavailable: without socket owners the capture says why it has
// no keys.
func TestTLSKeysUnavailable(t *testing.T) {
	s := &Server{TracingError: "no BTF"}
	owner, why := s.flowOwner(context.Background(), nil)
	a := tlsKeysAnnotator(owner, why)
	if a.Secrets != nil || strings.Join(a.Start(), "|") !=
		"TLS keys: none in this capture, the sockets' owning processes are unknown: tracing is unavailable: no BTF" {
		t.Errorf("%q", a.Start())
	}
}
