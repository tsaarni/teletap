package inspect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"teletap/internal/pcapng"
	"teletap/internal/pods"
)

// fakeSource returns pkts in order, then, if loop is set, pkts again forever,
// else read timeouts. before(i), if set, runs before packet i is returned.
// Each socketStats call returns the packets read since the previous call and
// the next of drops.
type fakeSource struct {
	pkts   [][]byte
	loop   bool
	before func(i int)
	drops  []uint32
	n      int
	read0  int           // n at the last socketStats
	done   chan struct{} // closed when pkts are used up (not looping)
	once   sync.Once
}

func (s *fakeSource) read(buf, oob []byte, snaplen int) (packet, error) {
	if s.n >= len(s.pkts) && !s.loop {
		if s.done != nil {
			s.once.Do(func() { close(s.done) })
		}
		time.Sleep(time.Millisecond)
		return packet{}, unix.EAGAIN
	}
	i := s.n % len(s.pkts)
	if s.before != nil {
		s.before(s.n)
	}
	s.n++
	n := copy(buf[vlanRoom:vlanRoom+snaplen], s.pkts[i])
	return packet{
		ts: time.Unix(1, int64(s.n)), data: buf[vlanRoom : vlanRoom+n],
		origLen: len(s.pkts[i]), pkttype: unix.PACKET_OUTGOING,
	}, nil
}

func (s *fakeSource) socketStats() (uint32, uint32, error) {
	var d uint32
	if len(s.drops) > 0 {
		d, s.drops = s.drops[0], s.drops[1:]
	}
	p := uint32(s.n-s.read0) + d
	s.read0 = s.n
	return p, d, nil
}

// frame is a TCP frame of size bytes between ports 1234 and port.
func frame(port uint16, size int) []byte {
	b := v4(ipv4(tcp, "10.0.0.1", "10.0.0.2", 0, ports(1234, port)))
	return append(b, make([]byte, size-len(b))...)
}

func testCapture() *Capture {
	return &Capture{pod: &pods.Pod{Namespace: "demo", Name: "a"}, pid: -1, ifc: Interface{Name: "eth0"}}
}

var port80 = func() *Filter { f, _ := NewFilter(pods.Match{Ports: []uint16{80}}, ""); return f }()

// TestReadLoopDrops checks drop attribution: user drops (queue full) and
// kernel drops go with the next queued packet; filtered-out packets are
// neither counted nor queued.
func TestReadLoopDrops(t *testing.T) {
	q := newQueue(2000) // two 1000-byte packets
	src := &fakeSource{
		pkts:  [][]byte{frame(80, 1000), frame(80, 1000), frame(22, 1000), frame(80, 1000), frame(80, 1000), frame(80, 1000)},
		drops: []uint32{5}, // read after the first user drop
	}
	src.before = func(i int) {
		if i == 5 { // the writer catches up
			for len(q.ch) > 0 {
				p := <-q.ch
				q.bytes.Add(-int64(len(p.data)))
			}
		}
	}
	var st streamStats
	reason, err := readLoop(context.Background(), src, q, port80, StreamOptions{Snaplen: MaxSnaplen, Count: 3},
		&st, time.Hour)
	if err != nil || reason != "count" {
		t.Fatalf("reason %q, err %v", reason, err)
	}
	if st.seen.Load() != 6 || st.matched.Load() != 5 || st.userDrops.Load() != 2 || st.kernelDrops.Load() != 5 {
		t.Errorf("seen %d matched %d user drops %d kernel drops %d, want 6 5 2 5",
			st.seen.Load(), st.matched.Load(), st.userDrops.Load(), st.kernelDrops.Load())
	}
	if len(q.ch) != 1 {
		t.Fatalf("%d queued, want 1", len(q.ch))
	}
	if p := <-q.ch; p.drops != 7 || len(p.data) != 1000 {
		t.Errorf("last packet: drops %d, %d bytes; want 7 (2 user + 5 kernel), 1000", p.drops, len(p.data))
	}
}

func TestQueuePush(t *testing.T) {
	q := newQueue(100)
	if !q.push(&packet{data: make([]byte, 60)}) || q.push(&packet{data: make([]byte, 41)}) {
		t.Fatal("byte limit not applied")
	}
	if !q.push(&packet{data: make([]byte, 40)}) || q.bytes.Load() != 100 {
		t.Errorf("queued bytes %d, want 100", q.bytes.Load())
	}
}

// ngBlock is a pcapng block read back by readNg.
type ngBlock struct {
	typ  uint32
	opts map[uint16][][]byte
	body []byte // systemd journal entries only
}

func (b ngBlock) u64(code uint16) uint64 {
	if v := b.opts[code]; len(v) > 0 && len(v[0]) == 8 {
		return binary.LittleEndian.Uint64(v[0])
	}
	return 0
}

func (b ngBlock) comments() []string {
	var out []string
	for _, v := range b.opts[pcapng.OptComment] {
		out = append(out, string(v))
	}
	return out
}

func readNg(t *testing.T, b []byte) []ngBlock {
	t.Helper()
	var blocks []ngBlock
	for len(b) > 0 {
		typ, n := binary.LittleEndian.Uint32(b), int(binary.LittleEndian.Uint32(b[4:]))
		if n < 12 || n > len(b) || binary.LittleEndian.Uint32(b[n-4:]) != uint32(n) {
			t.Fatalf("block %#x: bad length %d", typ, n)
		}
		body := b[8 : n-4]
		fixed := map[uint32]int{0x0A0D0D0A: 16, 1: 8, 5: 12}[typ]
		if typ == 6 {
			fixed = 20 + (int(binary.LittleEndian.Uint32(body[12:]))+3)/4*4
		}
		blk := ngBlock{typ: typ, opts: map[uint16][][]byte{}}
		if typ == 9 || typ == 10 { // no options
			blk.body, body = body, nil
		}
		for o := body[fixed:]; len(o) >= 4; {
			code, l := binary.LittleEndian.Uint16(o), int(binary.LittleEndian.Uint16(o[2:]))
			if code == 0 {
				break
			}
			blk.opts[code] = append(blk.opts[code], o[4:4+l])
			o = o[4+(l+3)/4*4:]
		}
		blocks = append(blocks, blk)
		b = b[n:]
	}
	return blocks
}

// byType counts blocks by type.
func byType(blocks []ngBlock, typ uint32) []ngBlock {
	var out []ngBlock
	for _, b := range blocks {
		if b.typ == typ {
			out = append(out, b)
		}
	}
	return out
}

// testWriter collects output. Writes after the first free ones wait for gate
// (if set) and then fail with err (if set).
type testWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	n    int
	free int
	gate chan struct{}
	err  error
}

func (w *testWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.n++
	blocked := w.n > w.free
	w.mu.Unlock()
	if blocked && w.gate != nil {
		<-w.gate
	}
	if blocked && w.err != nil {
		return 0, w.err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(b)
}

var fast = tuning{queueBytes: 16 << 20, statsEvery: time.Millisecond, isbEvery: time.Hour, hold: time.Millisecond}

func runStream(t *testing.T, ctx context.Context, src source, w *testWriter, o StreamOptions, tn tuning) []ngBlock {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- testCapture().stream(ctx, src, w, nil, port80, o, tn) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stream did not stop")
	}
	if o.Format == FormatPcap {
		return nil
	}
	return readNg(t, w.buf.Bytes())
}

func TestStreamCount(t *testing.T) {
	src := &fakeSource{pkts: [][]byte{frame(80, 100), frame(22, 100)}, loop: true, drops: []uint32{2}}
	tn := fast
	tn.statsEvery = 0 // after every packet
	blocks := runStream(t, context.Background(), src, &testWriter{}, StreamOptions{Count: 3}, tn)
	epbs, isbs := byType(blocks, 6), byType(blocks, 5)
	if len(epbs) != 3 || len(isbs) != 1 || blocks[len(blocks)-1].typ != 5 {
		t.Fatalf("%d packets, %d statistics, want 3 and a final 1", len(epbs), len(isbs))
	}
	isb := isbs[0]
	if isb.u64(pcapng.IsbUsrDeliv) != 3 || isb.u64(pcapng.IsbFilterAccept) != 3 || isb.u64(pcapng.IsbOSDrop) != 2 {
		t.Errorf("ISB %v", isb.opts)
	}
	if c := isb.comments(); len(c) == 0 || c[0] != "capture stopped: count" {
		t.Errorf("comments %q", c)
	}
	var drops uint64
	for _, e := range epbs {
		if v := e.opts[pcapng.EpbDropCount]; len(v) > 0 {
			drops += binary.LittleEndian.Uint64(v[0])
		}
	}
	if drops != 2 {
		t.Errorf("epb_dropcount total %d, want the 2 kernel drops", drops)
	}
}

// TestStreamUserDrops stalls the client so the queue fills: the final
// statistics account for every matched packet.
func TestStreamUserDrops(t *testing.T) {
	var pkts [][]byte
	for range 20 {
		pkts = append(pkts, frame(80, 1000))
	}
	src := &fakeSource{pkts: pkts, done: make(chan struct{})}
	w := &testWriter{free: 2, gate: make(chan struct{})} // SHB and IDB pass
	ctx, cancel := context.WithCancelCause(context.Background())
	go func() {
		<-src.done
		cancel(errors.New("server shutdown"))
		close(w.gate)
	}()
	tn := fast
	tn.queueBytes = 3000
	blocks := runStream(t, ctx, src, w, StreamOptions{}, tn)
	epbs, isbs := byType(blocks, 6), byType(blocks, 5)
	isb := isbs[len(isbs)-1]
	accept, deliv := isb.u64(pcapng.IsbFilterAccept), isb.u64(pcapng.IsbUsrDeliv)
	if accept != 20 || deliv != uint64(len(epbs)) || deliv > 4 {
		t.Errorf("filteraccept %d, usrdeliv %d, %d packets written; want 20, at most 4 (3 queued + 1 in write)",
			accept, deliv, len(epbs))
	}
	if c := isb.comments(); len(c) == 0 || c[0] != "capture stopped: server shutdown" {
		t.Errorf("comments %q", c)
	}
	var drops uint64
	for _, e := range epbs {
		if v := e.opts[pcapng.EpbDropCount]; len(v) > 0 {
			drops += binary.LittleEndian.Uint64(v[0])
		}
	}
	// Drops after the last queued packet have no packet to go with.
	if drops > accept-deliv {
		t.Errorf("epb_dropcount total %d > user drops %d", drops, accept-deliv)
	}
}

func TestStreamDuration(t *testing.T) {
	src := &fakeSource{pkts: [][]byte{frame(80, 100)}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	tn := fast
	tn.isbEvery = 20 * time.Millisecond
	blocks := runStream(t, ctx, src, &testWriter{}, StreamOptions{}, tn)
	isbs := byType(blocks, 5)
	if len(isbs) < 3 || blocks[len(blocks)-1].typ != 5 {
		t.Fatalf("%d statistics blocks, want periodic ones and a final one last", len(isbs))
	}
	if c := isbs[0].comments(); len(c) != 0 {
		t.Errorf("periodic statistics with comments %q", c)
	}
	final := isbs[len(isbs)-1]
	if c := final.comments(); len(c) == 0 || c[0] != "capture stopped: duration" {
		t.Errorf("comments %q", c)
	}
	if final.u64(pcapng.IsbUsrDeliv) != 1 || final.u64(pcapng.IsbIfRecv) != 1 {
		t.Errorf("final ISB %v", final.opts)
	}
}

// TestStreamClientGone: a plain cancel (client disconnected) writes no final
// statistics; a write error stops the reader, and both goroutines end.
func TestStreamClientGone(t *testing.T) {
	src := &fakeSource{pkts: [][]byte{frame(80, 100)}, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-src.done; cancel() }()
	blocks := runStream(t, ctx, src, &testWriter{}, StreamOptions{}, fast)
	if len(byType(blocks, 5)) != 0 || len(byType(blocks, 6)) != 1 {
		t.Errorf("blocks %v", blocks)
	}

	before := runtime.NumGoroutine()
	src = &fakeSource{pkts: [][]byte{frame(80, 100)}, loop: true}
	w := &testWriter{free: 2, err: errors.New("broken pipe")}
	blocks = runStream(t, context.Background(), src, w, StreamOptions{}, fast)
	if len(blocks) != 2 {
		t.Errorf("%d blocks, want SHB and IDB only", len(blocks))
	}
	for deadline := time.Now().Add(time.Second); runtime.NumGoroutine() > before; {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStreamPcap(t *testing.T) {
	src := &fakeSource{pkts: [][]byte{frame(80, 100)}, loop: true}
	w := &testWriter{}
	runStream(t, context.Background(), src, w, StreamOptions{Format: FormatPcap, Count: 2}, fast)
	if w.buf.Len() != 24+2*(16+100) {
		t.Errorf("pcap: %d bytes", w.buf.Len())
	}
}

// TestStreamNames: the pod's own IPs are named after the IDB; a peer IP is
// looked up once, at its first packet, and named before it if found.
func TestStreamNames(t *testing.T) {
	pkt := func(src, dst string) []byte { return v4(ipv4(tcp, src, dst, 0, ports(1234, 80))) }
	src := &fakeSource{pkts: [][]byte{
		pkt("10.0.0.1", "10.0.0.2"),
		pkt("10.0.0.2", "10.0.0.1"),
		pkt("10.0.0.1", "1.1.1.1"), // a miss
		pkt("1.1.1.1", "10.0.0.1"),
		v6(ipv6(tcp, "fd00::1", "fd00::3", ports(1234, 80))),
	}}
	var lookups []string
	names := map[string]string{"10.0.0.2": "b.demo.pod", "fd00::3": "echo.demo.svc"}
	o := StreamOptions{Count: 5, Annotators: []Annotator{{Name: func(a netip.Addr) (string, bool) {
		lookups = append(lookups, a.String()) // the writer only: no lock needed
		name, ok := names[a.String()]
		return name, ok
	}}}}
	c := testCapture()
	c.pod.IPs = []string{"10.0.0.1", "fd00::1"}
	w := &testWriter{}
	if err := c.stream(context.Background(), src, w, nil, port80, o, fast); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, b := range readNg(t, w.buf.Bytes()) {
		switch b.typ {
		case 4: // records read as options: type, then address and names
			for _, typ := range []uint16{1, 2} {
				for _, v := range b.opts[typ] {
					n := map[uint16]int{1: 4, 2: 16}[typ]
					a, _ := netip.AddrFromSlice(v[:n])
					got = append(got, fmt.Sprintf("NRB %s=%q", a, v[n:]))
				}
			}
		default:
			got = append(got, map[uint32]string{0x0A0D0D0A: "SHB", 1: "IDB", 5: "ISB", 6: "EPB"}[b.typ])
		}
	}
	want := []string{
		"SHB", "IDB", `NRB 10.0.0.1="a.demo.pod\x00"`, `NRB fd00::1="a.demo.pod\x00"`,
		`NRB 10.0.0.2="b.demo.pod\x00"`, "EPB", "EPB", "EPB", "EPB",
		`NRB fd00::3="echo.demo.svc\x00"`, "EPB", "ISB",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("blocks\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if strings.Join(lookups, " ") != "10.0.0.2 1.1.1.1 fd00::3" {
		t.Errorf("lookups %v", lookups)
	}
}

func TestCounterDeltas(t *testing.T) {
	g := func(name string, tracked bool, kv ...any) CounterGroup {
		c := CounterGroup{Name: name, Tracked: tracked}
		for i := 0; i < len(kv); i += 2 {
			c.Counters = append(c.Counters, Counter{kv[i].(string), uint64(kv[i+1].(int))})
		}
		return c
	}
	start := []CounterGroup{
		g("fault kept", true, "egress eth0 netem dropped", 1, "egress eth0 netem sent", 5),
		g("fault gone", true, "x", 9),
		g("fault idle", true, "x", 3),
		g("tcp events", false, "connects", 1, "retransmits", 0),
		g("pod network", false, "RetransSegs", 10, "OutRsts", 2, "eth0 rx_dropped", 0, "TCPTimeouts", 7),
	}
	end := []CounterGroup{
		g("fault kept", true, "egress eth0 netem dropped", 4, "egress eth0 netem sent", 5),
		g("fault idle", true, "x", 3),
		g("fault new", true, "x", 2, "y", 0),
		g("tcp events", false, "connects", 1, "retransmits", 0),
		g("kernel drops", false, "TCP_INVALID_SEQUENCE", 4),
		g("pod network", false, "RetransSegs", 13, "OutRsts", 2, "eth0 rx_dropped", 0, "TCPTimeouts", 1),
	}
	want := []string{
		"fault kept: egress eth0 netem dropped 3",
		"fault idle: no change",
		"fault new (added during capture): x 2",
		"kernel drops: TCP_INVALID_SEQUENCE 4",
		"pod network: RetransSegs 3, TCPTimeouts 1", // went down: reset, counts from zero
		"fault gone: removed during capture",
	}
	if got := CounterDeltas(start, end); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestParseProcNet(t *testing.T) {
	snmp := `Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 12345
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 10 20 0 1 2 1000 900 37 0 5 0
Udp: InDatagrams NoPorts
Udp: 7 0
`
	netstat := `TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPTimeouts
TcpExt: 0 3 4 11
IpExt: InNoRoutes InOctets
IpExt: 0 99999999999
`
	got := parseProcNet(strings.NewReader(snmp + netstat))
	for k, v := range map[string]uint64{
		"Tcp:RetransSegs": 37, "Tcp:OutRsts": 5, "Ip:InReceives": 12345, "Udp:NoPorts": 0,
		"TcpExt:ListenOverflows": 3, "TcpExt:ListenDrops": 4, "TcpExt:TCPTimeouts": 11,
		"IpExt:InOctets": 99999999999,
	} {
		if got[k] != v {
			t.Errorf("%s = %d, want %d", k, got[k], v)
		}
	}
	if _, ok := got["Tcp:MaxConn"]; ok {
		t.Error("negative MaxConn kept")
	}
}

func TestClockText(t *testing.T) {
	for _, tc := range []struct {
		state  int
		status int32
		est    int64
		want   string
	}{
		{unix.TIME_OK, 0, 1200, "clock synchronized, est. error ±1.2 ms"},
		{unix.TIME_OK, 0, 850, "clock synchronized, est. error ±850 µs"},
		{unix.TIME_OK, unix.STA_UNSYNC, 0, "clock not synchronized"},
		{unix.TIME_ERROR, 0, 0, "clock not synchronized"},
	} {
		if got := clockText(tc.state, tc.status, tc.est); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%+v: %q", tc, got)
		}
	}
}

func TestOffloadComment(t *testing.T) {
	for _, tc := range []struct {
		ifc  Interface
		want string
	}{
		{Interface{}, ""},
		{Interface{MTU: 1500}, "mtu 1500"},
		{Interface{MTU: 1500, Offloads: []string{}}, "mtu 1500; offloads: none"},
		{Interface{MTU: 9000, Offloads: []string{"gro"}}, "mtu 9000; offloads: gro. Frames larger"},
		{Interface{MTU: 1500, Offloads: []string{"tso", "gso", "gro", "tx-csum"}},
			"mtu 1500; offloads: tso gso gro tx-csum. Frames larger"},
	} {
		got := offloadComment(tc.ifc)
		if !strings.HasPrefix(got, tc.want) || (tc.want == "") != (got == "") {
			t.Errorf("%+v: %q", tc.ifc, got)
		}
		if csum := strings.Contains(got, "bad"); csum != strings.Contains(tc.want, "tx-csum") {
			t.Errorf("%+v: checksum note %v", tc.ifc, csum)
		}
	}
}

// forwardTo is an annotator whose Events forwards notes.
func forwardTo(notes <-chan Note) Annotator {
	return Annotator{Events: func(ctx context.Context, out chan<- Note) {
		for {
			select {
			case n := <-notes:
				select {
				case out <- n:
				case <-ctx.Done():
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}}
}

// TestStreamNotes: notes are written between the packets as they arrive, if
// they pass the filter; legacy pcap uses no annotators but closes them.
func TestStreamNotes(t *testing.T) {
	ap := netip.MustParseAddrPort
	ts := time.UnixMicro(1_000_002)
	in := []Note{
		{Time: ts, Message: "fault slow installed: netem delay 50ms; egress",
			Fields: []pcapng.Field{{Name: "TELETAP_TYPE", Value: "fault"}}},
		{Time: ts, Message: "TCP retransmit 10.0.0.1:1234 -> 10.0.0.2:80", Proto: "tcp",
			Src: ap("10.0.0.1:1234"), Dst: ap("10.0.0.2:80")},
		{Time: ts, Message: "port 22: filtered out", Proto: "tcp", Src: ap("10.0.0.1:1234"), Dst: ap("10.0.0.2:22")},
	}
	notes := make(chan Note) // unbuffered: a send returns when the writer has it
	w := &testWriter{}
	written := func() int { w.mu.Lock(); defer w.mu.Unlock(); return w.n }
	waitWritten := func(n int) {
		for deadline := time.Now().Add(5 * time.Second); written() < n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d writes, want %d", written(), n)
			}
		}
	}
	// Before packet i (i = 1..3), packet i-1 is written, then note i-1 is.
	// Writes so far: SHB, IDB, i packets and the notes kept.
	kept := 0
	src := &fakeSource{pkts: [][]byte{frame(80, 100)}, loop: true}
	src.before = func(i int) {
		if i == 0 || i > len(in) {
			return
		}
		waitWritten(2 + i + kept)
		notes <- in[i-1]
		if in[i-1].Proto == "" || in[i-1].Dst.Port() == 80 {
			kept++
		}
		waitWritten(2 + i + kept)
	}
	o := StreamOptions{Count: 4, Annotators: []Annotator{forwardTo(notes)}}
	var got []string
	for _, b := range runStream(t, context.Background(), src, w, o, fast) {
		switch b.typ {
		case 9:
			body := strings.TrimRight(string(b.body), "\x00") // padding
			got = append(got, strings.ReplaceAll(body, "\n", "|"))
		default:
			got = append(got, map[uint32]string{0x0A0D0D0A: "SHB", 1: "IDB", 5: "ISB", 6: "EPB"}[b.typ])
		}
	}
	want := []string{
		"SHB", "IDB", "EPB",
		"__REALTIME_TIMESTAMP=1000002|MESSAGE=fault slow installed: netem delay 50ms; egress|TELETAP_TYPE=fault|",
		"EPB",
		"__REALTIME_TIMESTAMP=1000002|MESSAGE=TCP retransmit 10.0.0.1:1234 -> 10.0.0.2:80|",
		"EPB", "EPB", "ISB",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("blocks\n%q\nwant\n%q", got, want)
	}

	// Legacy pcap: packets only.
	used, closed := false, false
	w = &testWriter{}
	o = StreamOptions{Format: FormatPcap, Count: 2, Annotators: []Annotator{{
		Start:  func() []string { used = true; return nil },
		Events: func(context.Context, chan<- Note) { used = true },
		Close:  func() { closed = true },
	}}}
	runStream(t, context.Background(), &fakeSource{pkts: [][]byte{frame(80, 100)}, loop: true}, w, o, fast)
	if w.buf.Len() != 24+2*(16+100) || used || !closed {
		t.Errorf("pcap: %d bytes, annotators used %v, closed %v", w.buf.Len(), used, closed)
	}
}

// TestStreamAnnotators: Start comments go in the section header between the
// pod's and the reader's, Flow comments into the packet's EPB, End comments
// into the final statistics; Close is called at the end.
func TestStreamAnnotators(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{
		"6 10.244.1.10:40000 10.96.0.20:80": "10.244.1.7:8080 10.244.1.10:40000",
	}}
	closed := 0
	a := testNAT(nat)
	a.End = func() []string { return []string{"nat: done"} }
	b := Annotator{Start: func() []string { return []string{"b1", "b2"} }, Close: func() { closed++ }}
	src := &fakeSource{pkts: [][]byte{tcp4(podIP, clusterIP, 40000, 80)}, loop: true}
	blocks := runStream(t, context.Background(), src, &testWriter{}, StreamOptions{Count: 2, Annotators: []Annotator{a, b}}, fast)
	epbs := byType(blocks, 6)
	if len(epbs) != 2 || strings.Join(epbs[0].comments(), "|") != "Service DNAT: echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080" ||
		len(epbs[1].comments()) != 0 {
		t.Errorf("EPB comments %q", [][]string{epbs[0].comments(), epbs[1].comments()})
	}
	shb := blocks[0].comments()
	if n := len(shb); n < 4 || shb[n-4] != natNote || shb[n-3] != "b1" || shb[n-2] != "b2" || shb[n-1] != readerNote {
		t.Errorf("SHB comments %q", shb)
	}
	if c := blocks[len(blocks)-1].comments(); !slices.Contains(c, "nat: done") {
		t.Errorf("ISB comments %q", c)
	}
	if !nat.closed || closed != 1 {
		t.Errorf("closed: NAT %v, other %d times", nat.closed, closed)
	}
}

// TestStreamEvents: when the capture stops (count), the Events goroutines are
// cancelled, even when blocked sending, and have returned before any Close;
// a failure to begin still closes the annotators.
func TestStreamEvents(t *testing.T) {
	var mu sync.Mutex
	var log []string
	record := func(s string) { mu.Lock(); log = append(log, s); mu.Unlock() }
	spam := func(name string) Annotator {
		return Annotator{
			Events: func(ctx context.Context, out chan<- Note) {
				defer record(name + " returned")
				for {
					select {
					case out <- Note{Time: time.Unix(1, 0), Message: name}:
					case <-ctx.Done():
						return
					}
				}
			},
			Close: func() { record(name + " closed") },
		}
	}
	src := &fakeSource{pkts: [][]byte{frame(80, 100)}, loop: true}
	blocks := runStream(t, context.Background(), src, &testWriter{}, StreamOptions{Count: 3,
		Annotators: []Annotator{spam("a"), spam("b")}}, fast)
	if len(byType(blocks, 6)) != 3 {
		t.Errorf("%d packets", len(byType(blocks, 6)))
	}
	if len(log) != 4 || !strings.HasSuffix(log[0], "returned") || !strings.HasSuffix(log[1], "returned") ||
		!strings.HasSuffix(log[2], "closed") || !strings.HasSuffix(log[3], "closed") {
		t.Errorf("log %q", log)
	}

	log = nil
	w := &testWriter{err: errors.New("broken pipe")}
	err := testCapture().stream(context.Background(), src, w, nil, port80,
		StreamOptions{Annotators: []Annotator{spam("a")}}, fast)
	if err == nil || strings.Join(log, "|") != "a closed" {
		t.Errorf("begin failed: err %v, log %q", err, log)
	}
}

// recEncoder records what is written; the first packet waits for gate.
type recEncoder struct {
	mu      sync.Mutex
	log     []string
	entered chan struct{} // closed when the first packet is being written
	gate    chan struct{}
}

func (e *recEncoder) add(s string) { e.mu.Lock(); e.log = append(e.log, s); e.mu.Unlock() }

func (e *recEncoder) got() string { e.mu.Lock(); defer e.mu.Unlock(); return strings.Join(e.log, " ") }

func (e *recEncoder) begin() error { return nil }

func (e *recEncoder) packet(p *packet) error {
	if e.entered != nil {
		close(e.entered)
		e.entered = nil
		<-e.gate
	}
	e.add(fmt.Sprintf("p%d", p.ts.Nanosecond()))
	return nil
}

func (e *recEncoder) note(n *Note) error             { e.add(n.Message); return nil }
func (e *recEncoder) stats(*streamStats) error       { return nil }
func (e *recEncoder) end(*streamStats, string) error { return nil }

// TestWriteLoopNoteOrder: notes are written between the packets in time
// order, even when they arrive after later packets were queued or written
// late; with the queue empty they are held for the hold, and the ones left
// are written when the queue closes.
func TestWriteLoopNoteOrder(t *testing.T) {
	at := func(ns int) time.Time { return time.Unix(1, int64(ns)) }
	q := newQueue(1 << 20)
	notes := make(chan Note, 8)
	enc := &recEncoder{entered: make(chan struct{}), gate: make(chan struct{})}
	entered := enc.entered
	tn := fast
	tn.hold = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- writeLoop(q, notes, enc, func() {}, &streamStats{}, tn, func() {}) }()
	waitFor := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); enc.got() != want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("written %q, want %q", enc.got(), want)
			}
		}
	}

	// The writer lags: packets 20 and 30 are queued, then notes for 15 and
	// 40 arrive.
	q.push(&packet{ts: at(10), data: []byte{1}})
	<-entered
	q.push(&packet{ts: at(20), data: []byte{1}})
	q.push(&packet{ts: at(30), data: []byte{1}})
	notes <- Note{Time: at(40), Message: "n40"}
	notes <- Note{Time: at(15), Message: "n15"}
	close(enc.gate)
	waitFor("p10 n15 p20 p30 n40") // n40 is long past its hold

	// A current note waits for packets captured before it, then is written
	// with no more packets.
	start := time.Now()
	notes <- Note{Time: start, Message: "now"}
	waitFor("p10 n15 p20 p30 n40 now")
	if d := time.Since(start); d < tn.hold {
		t.Errorf("written after %v, want a hold of %v", d, tn.hold)
	}

	// A current packet waits for a note before it that comes by a slower
	// path.
	start = time.Now()
	q.push(&packet{ts: start, data: []byte{1}})
	time.Sleep(5 * time.Millisecond)
	notes <- Note{Time: start.Add(-time.Millisecond), Message: "slow"}
	want := fmt.Sprintf("p10 n15 p20 p30 n40 now slow p%d", start.Nanosecond())
	waitFor(want)
	if d := time.Since(start); d < tn.hold {
		t.Errorf("packet written after %v, want a hold of %v", d, tn.hold)
	}

	// At the end, held notes are written in time order.
	notes <- Note{Time: time.Now().Add(time.Hour), Message: "late"}
	notes <- Note{Time: time.Now().Add(time.Minute), Message: "soon"}
	for len(notes) > 0 {
		time.Sleep(time.Millisecond)
	}
	close(q.ch)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitFor(want + " soon late")
}
