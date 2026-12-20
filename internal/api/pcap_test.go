package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsaarni/teletap/internal/event"
	"github.com/tsaarni/teletap/internal/fault"
	"github.com/tsaarni/teletap/internal/inspect"
	"github.com/tsaarni/teletap/internal/trace"
)

func testFaults() []*fault.Fault {
	f := func(name string, a fault.Action, ps []string, ins ...fault.Install) *fault.Fault {
		return &fault.Fault{
			Name: name, Action: a,
			Status: fault.Status{Pods: ps, Network: &fault.NetworkStatus{Installs: ins}},
		}
	}
	return []*fault.Fault{
		f("slow", fault.Action{Netem: &fault.NetemSpec{DelayMs: 100, LossPct: 5}}, []string{"demo/a", "demo/b"},
			fault.Install{Pod: "demo/a", Interface: "eth0", Direction: "egress", Packets: 10, Drops: 2},
			fault.Install{Pod: "demo/b", Interface: "eth0", Direction: "egress", Packets: 99}),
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
		e    event.Event
		msg  string
		flds string
	}{
		{event.Event{EventName: event.TCPConnect, Transport: "tcp", SrcAddress: "10.0.0.1", SrcPort: 40000,
			DstAddress: "10.0.0.2", DstPort: 80, CommunityID: "1:3k1SoWXs/FltHw2aBCgUTgbDQF4=",
			TCPState: "ESTABLISHED", DurationMs: 1.234},
			"TCP connected 10.0.0.1:40000 -> 10.0.0.2:80 in 1.2 ms",
			"EVENT_NAME=tcp.connect NETWORK_TRANSPORT=tcp SOURCE_ADDRESS=10.0.0.1 SOURCE_PORT=40000 " +
				"DESTINATION_ADDRESS=10.0.0.2 DESTINATION_PORT=80 COMMUNITY_ID=1:3k1SoWXs/FltHw2aBCgUTgbDQF4= " +
				"TCP_STATE=ESTABLISHED DURATION_MS=1.234"},
		{event.Event{EventName: event.TCPResetSent, Transport: "tcp", SrcAddress: "fd00::1", SrcPort: 80,
			DstAddress: "fd00::2", DstPort: 5000, CommunityID: "1:P8rC/OhoM9wI549ouPldUnZ5UzM=", TCPState: "CLOSE_WAIT"},
			"TCP RST sent [fd00::1]:80 -> [fd00::2]:5000 (CLOSE_WAIT)",
			"EVENT_NAME=tcp.reset_sent NETWORK_TRANSPORT=tcp SOURCE_ADDRESS=fd00::1 SOURCE_PORT=80 " +
				"DESTINATION_ADDRESS=fd00::2 DESTINATION_PORT=5000 COMMUNITY_ID=1:P8rC/OhoM9wI549ouPldUnZ5UzM= " +
				"TCP_STATE=CLOSE_WAIT"},
		{event.Event{EventName: event.SkbDrop, Transport: "tcp", SrcAddress: "10.0.0.2", SrcPort: 80,
			DstAddress: "10.0.0.1", DropReason: "NO_SOCKET"},
			"kernel drop TCP 10.0.0.2:80 -> 10.0.0.1: NO_SOCKET (no socket for the port)",
			"EVENT_NAME=skb.drop NETWORK_TRANSPORT=tcp SOURCE_ADDRESS=10.0.0.2 SOURCE_PORT=80 " +
				"DESTINATION_ADDRESS=10.0.0.1 DROP_REASON=NO_SOCKET"},
		{event.Event{EventName: event.TCPRetransmit, Transport: "tcp", SrcAddress: "10.0.0.1", SrcPort: 1},
			"TCP retransmit 10.0.0.1:1 -> *",
			"EVENT_NAME=tcp.retransmit NETWORK_TRANSPORT=tcp SOURCE_ADDRESS=10.0.0.1 SOURCE_PORT=1"},
		{event.Event{EventName: event.ContainerStart, Container: "app", PID: 123},
			"container app started, pid 123",
			"EVENT_NAME=container.start CONTAINER=app PID=123"},
		{event.Event{EventName: event.ContainerExit, Container: "app", ExitCode: new(137), Reason: "OOMKilled"},
			"container app exited with code 137: OOMKilled",
			"EVENT_NAME=container.exit CONTAINER=app EXIT_CODE=137 REASON=OOMKilled"},
		{event.Event{EventName: event.ContainerExit, Container: "app", ExitCode: new(0), Reason: "Completed"},
			"container app exited with code 0: Completed",
			"EVENT_NAME=container.exit CONTAINER=app EXIT_CODE=0 REASON=Completed"},
		{event.Event{EventName: event.ContainerOOMKill, Container: "app"},
			"OOM killer killed a process in container app",
			"EVENT_NAME=container.oom_kill CONTAINER=app"},
		{event.Event{EventName: event.ThresholdCrossed, Container: "app", RecordingName: "r", ThresholdName: "mem",
			Metric: "memory.limit_utilization_pct", MetricValue: new(93.1), ThresholdValue: new(90.0)},
			"threshold mem crossed: memory.limit_utilization_pct 93.1 > 90 (recording r)",
			"EVENT_NAME=threshold.crossed CONTAINER=app RECORDING_NAME=r THRESHOLD_NAME=mem " +
				"METRIC=memory.limit_utilization_pct METRIC_VALUE=93.1 THRESHOLD_VALUE=90"},
		{event.Event{EventName: event.ThresholdCleared, Container: "app", RecordingName: "r", ThresholdName: "idle",
			Metric: "cpu.usage_cores", MetricValue: new(0.5), ThresholdValue: new(0.1)},
			"threshold idle cleared: cpu.usage_cores 0.5, threshold 0.1 (recording r)",
			"EVENT_NAME=threshold.cleared CONTAINER=app RECORDING_NAME=r THRESHOLD_NAME=idle " +
				"METRIC=cpu.usage_cores METRIC_VALUE=0.5 THRESHOLD_VALUE=0.1"},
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
		if n.Proto != tc.e.Transport || (tc.e.SrcAddress != "") != n.Src.IsValid() ||
			(tc.e.DstAddress != "") != n.Dst.IsValid() {
			t.Errorf("%+v: flow %s %s %s", tc.e, n.Proto, n.Src, n.Dst)
		}
	}
}

func TestFaultNotes(t *testing.T) {
	fs := testFaults()
	start := faultCounters(fs[:1], "demo/a")
	fs[0].Status.Network.Matched = 7
	fs[0].Status.Network.Installs[0].Packets = 15
	ts := time.Unix(100, 0)
	fields := func(n inspect.Note) string {
		var out []string
		for _, f := range n.Fields {
			out = append(out, strings.TrimPrefix(f.Name, "TELETAP_")+"="+f.Value)
		}
		return strings.Join(out, "\n")
	}

	n := faultNote(ts, "active", fs[0], "demo/a")
	want := "EVENT_NAME=fault.active\nFAULT_NAME=slow\n" +
		`FAULT_SPEC={"name":"slow","action":{"netem":{"delay_ms":100,"loss_pct":5}}}`
	if n.Message != "injected fault slow active: netem delay 100ms loss 5%; egress; installed egress eth0" ||
		fields(n) != want || !n.Time.Equal(ts) || n.Proto != "" {
		t.Errorf("active: %q\n%s", n.Message, fields(n))
	}

	counters := func(f *fault.Fault) string {
		var n inspect.Note
		addFaultCounters(&n, f, "demo/a")
		return fields(n)
	}
	if got := counters(fs[0]); got != `FAULT_COUNTERS={"matched":7,"connections":0,"answered":0,`+
		`"installs":[{"pod":"demo/a","interface":"eth0","direction":"egress","packets":15,"bytes":0,"drops":2}]}` {
		t.Errorf("counters field: %s", got)
	}
	if got := counters(fs[1]); got != `FAULT_COUNTERS={"matched":0,"connections":0,"answered":0,"installs":[]}` {
		t.Errorf("counters field without installs: %s", got)
	}

	cg := &fault.Fault{Name: "stop", Action: fault.Action{Cgroup: &fault.Cgroup{Freeze: true}}, Status: fault.Status{
		Pods: []string{"demo/a"},
		Cgroups: []fault.CgroupInstall{
			{Pod: "demo/a", Container: "app", File: "cgroup.freeze", Value: "1"},
			{Pod: "demo/a", Container: "side", File: "cgroup.freeze", HeldBy: "other"},
			{Pod: "demo/b", Container: "app", File: "cgroup.freeze", Value: "1"},
		},
	}}
	if got := counters(cg); got != "" {
		t.Errorf("cgroup fault has counters: %s", got)
	}
	if got := faultDetail(cg, "demo/a"); got != "cgroup freeze; sets app cgroup.freeze=1, side cgroup.freeze held by other" {
		t.Errorf("cgroup detail: %q", got)
	}
	if gs := faultCounters([]*fault.Fault{cg}, "demo/a"); len(gs) != 0 {
		t.Errorf("cgroup fault counter groups: %v", gs)
	}
	if ns := faultCounterNotes(nil, []*fault.Fault{cg}, "demo/a"); len(ns) != 0 {
		t.Errorf("cgroup fault counter notes: %v", ns)
	}

	for kind, counters := range map[string]bool{"installed": false, "updated": false, "removed": true, "expired": true} {
		n := faultChangeNote(fault.Change{Time: ts, Kind: kind, Fault: fs[0]}, "demo/a")
		if strings.Contains(fields(n), "FAULT_COUNTERS={\"matched\":7,") != counters || !strings.Contains(fields(n), "EVENT_NAME=fault."+kind) {
			t.Errorf("%s: %s", kind, fields(n))
		}
	}

	notes := faultCounterNotes(start, fs[:2], "demo/a")
	if len(notes) != 2 {
		t.Fatalf("%d counter notes", len(notes))
	}
	for i, want := range []string{
		"injected fault slow: matched (all pods) 7, netem egress eth0 sent 5",
		"injected fault finish (added during capture): no change",
	} {
		if notes[i].Message != want || !strings.Contains(fields(notes[i]), "EVENT_NAME=fault.counters") ||
			!strings.Contains(fields(notes[i]), "FAULT_COUNTERS={") {
			t.Errorf("counters %d: %q\n%s", i, notes[i].Message, fields(notes[i]))
		}
	}
}

func TestForward(t *testing.T) {
	events := make(chan *event.Event, 4)
	out := make(chan inspect.Note)
	ev := func(pod string) *event.Event {
		return &event.Event{Pod: pod, EventName: event.TCPRetransmit, Transport: "tcp", SrcAddress: "10.0.0.1", SrcPort: 1}
	}
	for _, pod := range []string{"demo/b", "demo/a", "demo/a"} {
		events <- ev(pod)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		forward(ctx, events, out, func(e *event.Event) (inspect.Note, bool) { return eventNote(e), e.Pod == "demo/a" })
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
	for len(events) > 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestEventAnnotatorSkipsTCPState(t *testing.T) {
	s := &Server{Faults: fault.New(nil, nil), Events: event.NewHub()}
	a := s.eventAnnotator("demo/a")
	defer a.Close()
	out := make(chan inspect.Note, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Events(ctx, out)
	for _, name := range []string{event.TCPState, event.TCPRetransmit} {
		s.Events.Publish(&event.Event{Pod: "demo/a", EventName: name, Transport: "tcp", SrcAddress: "10.0.0.1", SrcPort: 1})
	}
	select {
	case n := <-out:
		if n.Message != "TCP retransmit 10.0.0.1:1 -> *" {
			t.Errorf("note %q", n.Message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no note")
	}
}

func TestAnnotatorStart(t *testing.T) {
	s := &Server{Faults: fault.New(nil, nil), Events: event.NewHub(), TracingError: "no BTF"}
	a := s.faultAnnotator("demo/a")
	defer a.Close()
	if got := a.Start(); strings.Join(got, "|") != "injected faults at start: none|"+faultChangesNote {
		t.Errorf("faults: %q", got)
	}
	ev := s.eventAnnotator("demo/a")
	defer ev.Close()
	if got := ev.Start(); strings.Join(got, "|") != eventsNote+"|TCP events and process comments: not recorded, tracing is unavailable: no BTF" {
		t.Errorf("events: %q", got)
	}
	if got := ev.End(); len(got) != 0 {
		t.Errorf("events end: %q", got)
	}
}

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

func TestTLSKeysUnavailable(t *testing.T) {
	s := &Server{TracingError: "no BTF"}
	owner, why := s.flowOwner(context.Background(), nil)
	a := s.tlsKeysAnnotator(nil, owner, why)
	if a.Secrets != nil || strings.Join(a.Start(), "|") != "TLS keys: none in this capture, tracing is unavailable: no BTF" {
		t.Errorf("%q", a.Start())
	}
}
