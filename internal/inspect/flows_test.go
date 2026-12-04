package inspect

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"teletap/internal/pcapng"
	"teletap/internal/pods"
)

// fakeNAT answers from entries: original "src dst" -> reply "src dst". Each
// query is logged. Entries can be added between packets.
type fakeNAT struct {
	entries map[string]string
	queries []string
	closed  bool
}

func (n *fakeNAT) get(proto uint8, src, dst netip.AddrPort) (netip.AddrPort, netip.AddrPort, bool) {
	q := fmt.Sprintf("%d %s %s", proto, src, dst)
	n.queries = append(n.queries, q)
	r, ok := n.entries[q]
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	s, d, _ := strings.Cut(r, " ")
	return netip.MustParseAddrPort(s), netip.MustParseAddrPort(d), true
}

func (n *fakeNAT) close() { n.closed = true }

// fakeClock is a settable clock.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time              { return c.t }
func (c *fakeClock) add(d time.Duration)         { c.t = c.t.Add(d) }
func newFakeClock() *fakeClock                   { return &fakeClock{t: time.Unix(1000, 0)} }
func flowPkt(f []byte, out bool) *packet         { return &packet{data: f, pkttype: pkttype(out)} }
func tcp4(src, dst string, sp, dp uint16) []byte { return v4(ipv4(tcp, src, dst, 0, ports(sp, dp))) }

func pkttype(out bool) uint8 {
	if out {
		return unix.PACKET_OUTGOING
	}
	return unix.PACKET_HOST
}

const (
	podIP     = "10.244.1.10"
	clusterIP = "10.96.0.20"
	backendIP = "10.244.1.7"
)

func testFlowComments(nat *fakeNAT, clock *fakeClock) *flowComments {
	names := map[string]string{backendIP: "echo-x.demo.pod", clusterIP: "echo.demo.svc"}
	return &flowComments{
		flows:     map[flowKey]flowState{},
		clusterIP: func(a netip.Addr) bool { return a.String() == clusterIP || a.String() == "fd00:96::20" },
		names: func(a netip.Addr) (string, bool) {
			n, ok := names[a.String()]
			return n, ok
		},
		nat: nat,
		now: clock.now,
	}
}

// TestFlowNAT: a NAT lookup only for flows with a ClusterIP end, on the
// first packet; a miss is retried once on the next packet of the flow
// (either direction), which then carries the comment; then no more lookups.
func TestFlowNAT(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{}}
	fc := testFlowComments(nat, newFakeClock())
	syn := flowPkt(tcp4(podIP, clusterIP, 40000, 80), true)
	synAck := flowPkt(tcp4(clusterIP, podIP, 80, 40000), false)

	if c := fc.comments(syn); c != nil {
		t.Errorf("SYN before the NAT entry: %q", c)
	}
	// kube-proxy creates the entry when the SYN reaches the host netns.
	nat.entries["6 10.244.1.10:40000 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:40000"
	if c := fc.comments(synAck); strings.Join(c, "|") != "DNAT -> echo-x.demo.pod 10.244.1.7:8080" {
		t.Errorf("retry: %q", c)
	}
	for range 3 {
		if c := fc.comments(syn); c != nil {
			t.Errorf("later packet: %q", c)
		}
	}
	// Missed twice: given up.
	other := flowPkt(tcp4(podIP, clusterIP, 40001, 80), true)
	for range 3 {
		fc.comments(other)
	}
	nat.entries["6 10.244.1.10:40001 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:40001"
	if c := fc.comments(other); c != nil {
		t.Errorf("after giving up: %q", c)
	}
	// Not a ClusterIP: no lookup.
	fc.comments(flowPkt(tcp4(podIP, backendIP, 40002, 8080), true))
	fc.comments(flowPkt(v4(ipv4(udp, podIP, "8.8.8.8", 0, ports(5353, 53))), true))
	// Not TCP or UDP: not tracked.
	fc.comments(flowPkt(v4(ipv4(icmp4, podIP, clusterIP, 0, icmp(8, 0, nil))), true))

	want := []string{
		"6 10.244.1.10:40000 10.96.0.20:80", "6 10.244.1.10:40000 10.96.0.20:80",
		"6 10.244.1.10:40001 10.96.0.20:80", "6 10.244.1.10:40001 10.96.0.20:80",
	}
	if strings.Join(nat.queries, "\n") != strings.Join(want, "\n") {
		t.Errorf("queries\n%s\nwant\n%s", strings.Join(nat.queries, "\n"), strings.Join(want, "\n"))
	}
}

// TestFlowNATReply: a flow first seen from the ClusterIP (capture started
// mid-connection) is looked up in its original direction; SNAT is reported
// too; IPv6.
func TestFlowNATReply(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{
		"6 10.244.1.10:40000 10.96.0.20:80":   "10.244.1.7:8080 10.244.0.1:50000",
		"17 [fd00::10]:5353 [fd00:96::20]:53": "[fd00::7]:53 [fd00::10]:5353",
	}}
	fc := testFlowComments(nat, newFakeClock())
	c := fc.comments(flowPkt(tcp4(clusterIP, podIP, 80, 40000), false))
	if got := strings.Join(c, "|"); got != "DNAT -> echo-x.demo.pod 10.244.1.7:8080|SNAT -> 10.244.0.1:50000" {
		t.Errorf("got %q", got)
	}
	c = fc.comments(flowPkt(v6(ipv6(udp, "fd00::10", "fd00:96::20", ports(5353, 53))), true))
	if got := strings.Join(c, "|"); got != "DNAT -> [fd00::7]:53" {
		t.Errorf("IPv6: %q", got)
	}
}

// TestFlowCap: beyond maxFlows, new flows get no lookups; known ones still
// finish theirs.
func TestFlowCap(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{}}
	fc := testFlowComments(nat, newFakeClock())
	fc.comments(flowPkt(tcp4(podIP, clusterIP, 1, 80), true)) // a miss, retry pending
	for i := len(fc.flows); i < maxFlows; i++ {
		fc.flows[flowKey{proto: tcp, a: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))}] = flowState{}
	}
	fc.comments(flowPkt(tcp4(podIP, clusterIP, 2, 80), true))
	nat.entries["6 10.244.1.10:1 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:1"
	if c := fc.comments(flowPkt(tcp4(clusterIP, podIP, 80, 1), false)); len(c) != 1 {
		t.Errorf("pending retry at the cap: %q", c)
	}
	if len(nat.queries) != 2 || len(fc.flows) != maxFlows {
		t.Errorf("queries %q, %d flows", nat.queries, len(fc.flows))
	}
}

// fakeProcs serves a socket table and owners, counting reads.
type fakeProcs struct {
	socks            sockTable
	owners           map[uint64]sockOwner
	sockReads, scans int
}

func (f *fakeProcs) finder(clock *fakeClock) *procFinder {
	return &procFinder{
		readSocks: func() sockTable {
			f.sockReads++
			t := sockTable{conns: map[sockKey]uint64{}, bound: map[sockKey]uint64{}}
			for k, v := range f.socks.conns {
				t.conns[k] = v
			}
			for k, v := range f.socks.bound {
				t.bound[k] = v
			}
			return t
		},
		scanOwners: func() map[uint64]sockOwner {
			f.scans++
			m := map[uint64]sockOwner{}
			for k, v := range f.owners {
				m[k] = v
			}
			return m
		},
		now: clock.now,
	}
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// TestProcFinder: snapshots are read again only on a miss, at most every
// sockRefresh / ownerRefresh; a miss that can't refresh yet is deferred.
func TestProcFinder(t *testing.T) {
	clock := newFakeClock()
	f := &fakeProcs{
		socks: sockTable{
			conns: map[sockKey]uint64{{tcp, ap("10.244.1.10:40000"), ap("10.96.0.20:80")}: 11},
			bound: map[sockKey]uint64{{tcp, ap("0.0.0.0:8080"), netip.AddrPort{}}: 12},
		},
		owners: map[uint64]sockOwner{11: {pid: 123, comm: "curl", container: "app"}, 12: {pid: 99, comm: "echo"}},
	}
	p := f.finder(clock)
	check := func(local, remote string, want string, wantDone bool, reads, scans int) {
		t.Helper()
		c, done := p.lookup(tcp, ap(local), ap(remote))
		if c != want || done != wantDone || f.sockReads != reads || f.scans != scans {
			t.Errorf("%s %s: %q done %v, %d socket reads, %d scans; want %q %v %d %d",
				local, remote, c, done, f.sockReads, f.scans, want, wantDone, reads, scans)
		}
	}
	check("10.244.1.10:40000", "10.96.0.20:80", "process app/curl pid 123", true, 1, 1)
	// Bound to all addresses: the listener, from the snapshots.
	check("10.244.1.10:8080", "10.244.2.3:5555", "process echo pid 99", true, 1, 1)
	// A new socket: too soon to read the table again, deferred.
	f.socks.conns[sockKey{tcp, ap("10.244.1.10:40001"), ap("10.96.0.20:80")}] = 13
	f.owners[13] = sockOwner{pid: 124, comm: "curl", container: "app"}
	check("10.244.1.10:40001", "10.96.0.20:80", "", false, 1, 1)
	clock.add(sockRefresh)
	// Table read; the owners are too recent to scan again.
	check("10.244.1.10:40001", "10.96.0.20:80", "", false, 2, 1)
	clock.add(ownerRefresh - sockRefresh)
	check("10.244.1.10:40001", "10.96.0.20:80", "process app/curl pid 124", true, 2, 2)
	// Not the pod's socket after a fresh read: done, no comment.
	clock.add(time.Hour)
	check("10.244.1.10:40002", "10.96.0.20:80", "", true, 3, 2)
	// Owner gone after a fresh scan: done, no comment.
	clock.add(time.Hour)
	f.socks.conns[sockKey{tcp, ap("10.244.1.10:40003"), ap("10.96.0.20:80")}] = 14
	check("10.244.1.10:40003", "10.96.0.20:80", "", true, 4, 3)
}

// TestFlowProc: the process lookup runs for the pod's end (by direction) on
// the first packet, a deferred one is retried on later packets until
// procRetryFor, and each flow is commented once.
func TestFlowProc(t *testing.T) {
	clock := newFakeClock()
	f := &fakeProcs{
		socks: sockTable{conns: map[sockKey]uint64{
			{udp, ap("10.244.1.10:5353"), ap("10.96.0.10:53")}: 21,
		}, bound: map[sockKey]uint64{}},
		owners: map[uint64]sockOwner{21: {pid: 7, comm: "client", container: "app"}},
	}
	fc := &flowComments{flows: map[flowKey]flowState{}, procs: f.finder(clock), now: clock.now}
	query := flowPkt(v4(ipv4(udp, podIP, "10.96.0.10", 0, ports(5353, 53))), true)
	reply := flowPkt(v4(ipv4(udp, "10.96.0.10", podIP, 0, ports(53, 5353))), false)
	if c := fc.comments(reply); strings.Join(c, "|") != "process app/client pid 7" {
		t.Errorf("inbound first: %q", c)
	}
	if c := fc.comments(query); c != nil {
		t.Errorf("second packet: %q", c)
	}

	// Deferred: the table was just read.
	f.socks.conns[sockKey{tcp, ap("10.244.1.10:40000"), ap("10.244.1.7:8080")}] = 22
	f.owners[22] = sockOwner{pid: 8, comm: "client", container: "app"}
	out := flowPkt(tcp4(podIP, backendIP, 40000, 8080), true)
	in := flowPkt(tcp4(backendIP, podIP, 8080, 40000), false)
	if c := fc.comments(out); c != nil {
		t.Errorf("deferred: %q", c)
	}
	clock.add(ownerRefresh)
	if c := fc.comments(in); strings.Join(c, "|") != "process app/client pid 8" {
		t.Errorf("retried: %q", c)
	}

	// Still deferred at procRetryFor: given up.
	out = flowPkt(tcp4(podIP, backendIP, 40001, 8080), true)
	if c := fc.comments(out); c != nil {
		t.Errorf("deferred: %q", c)
	}
	clock.add(procRetryFor)
	fc.comments(flowPkt(tcp4(podIP, backendIP, 40002, 8080), true)) // reads the table, not found
	reads := f.sockReads
	fc.comments(out) // still too soon to read: the last try
	f.socks.conns[sockKey{tcp, ap("10.244.1.10:40001"), ap("10.244.1.7:8080")}] = 23
	f.owners[23] = sockOwner{pid: 9, comm: "client"}
	clock.add(time.Hour)
	if c := fc.comments(out); c != nil || f.sockReads != reads {
		t.Errorf("after giving up: %q, %d more reads", c, f.sockReads-reads)
	}
}

func TestParseSockTable(t *testing.T) {
	tcp4Table := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0A01F40A:9C40 1400600A:0050 01 00000000:00000000 00:00000000 00000000     0        0 1002 1 0000000000000000 20 4 30 10 -1
   2: 0A01F40A:9C41 1400600A:0050 06 00000000:00000000 03:00001234 00000000     0        0 0 3 0000000000000000
   3: 0A01F40A:1F91 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1003 1 0000000000000000
`
	tcp6Table := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000A01F40A:0050 0000000000000000FFFF0000F4010207:D431 01 00000000:00000000 00:00000000 00000000     0        0 2002 1 0000000000000000 20 4 30 10 -1
   2: 000000FD000000000000000010000000:9C40 000000FD000000000000000007000000:1F90 01 00000000:00000000 00:00000000 00000000     0        0 2003 1 0000000000000000 20 4 30 10 -1
`
	udpTable := `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  100: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3001 2 0000000000000000 0
  101: 0A01F40A:14EA 0A00600A:0035 01 00000000:00000000 00:00000000 00000000     0        0 3002 2 0000000000000000 0
`
	tb := sockTable{conns: map[sockKey]uint64{}, bound: map[sockKey]uint64{}}
	parseSockTable(strings.NewReader(tcp4Table), tcp, tb)
	parseSockTable(strings.NewReader(tcp6Table), tcp, tb)
	parseSockTable(strings.NewReader(udpTable), udp, tb)
	for _, c := range []struct {
		proto         uint8
		local, remote string
		want          uint64
	}{
		{tcp, "10.244.1.10:40000", "10.96.0.20:80", 1002},  // connected
		{tcp, "10.244.1.10:8080", "10.244.2.3:1234", 1001}, // listener on 0.0.0.0
		{tcp, "10.244.1.10:40001", "10.96.0.20:80", 0},     // TIME_WAIT: no inode
		{tcp, "10.244.1.10:8081", "10.244.2.3:1234", 0},    // bound, not listening
		{tcp, "10.244.1.10:80", "7.2.1.244:54321", 2002},   // IPv4-mapped in tcp6
		{tcp, "10.244.1.10:80", "7.2.1.245:54321", 2001},   // listener on ::
		{tcp, "[fd00::10]:40000", "[fd00::7]:8080", 2003},
		{udp, "10.244.1.10:5354", "10.96.0.10:53", 3002},
		{udp, "10.244.1.10:5353", "10.96.0.10:53", 3001}, // unconnected, bound to all
	} {
		got, _ := tb.find(c.proto, ap(c.local), ap(c.remote))
		if got != c.want {
			t.Errorf("%d %s %s: inode %d, want %d", c.proto, c.local, c.remote, got, c.want)
		}
	}
}

func TestPodCgroup(t *testing.T) {
	for _, c := range []struct{ file, rel, mount, err string }{
		{
			file: "0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/" +
				"kubelet-kubepods-besteffort-pod9dde4df6.slice/cri-containerd-4d5f47b4.scope\n",
			rel: "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/" +
				"kubelet-kubepods-besteffort-pod9dde4df6.slice",
		},
		{file: "0::/kubepods/besteffort/pod1234/abcd\n", rel: "/kubepods/besteffort/pod1234"},
		{
			file: "12:pids:/kubepods/pod1234/abcd\n11:memory:/kubepods/pod1234/abcd\n1:name=systemd:/x\n",
			rel:  "/kubepods/pod1234", mount: "pids",
		},
		{file: "0::/../../kubepods/pod1234/abcd\n", err: "outside"},
		{file: "0::/init.scope\n", err: "not a pod's"},
		{file: "0::/\n", err: "not a pod's"},
		{file: "3:memory:/x\n", err: "no cgroup"},
	} {
		rel, mount, err := podCgroup(c.file)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: error %v, want %q", c.file, err, c.err)
			}
			continue
		}
		if err != nil || rel != c.rel || mount != c.mount {
			t.Errorf("%q: %q %q %v", c.file, rel, mount, err)
		}
	}
}

// TestPacketComments: the comments go into the packet's EPB as opt_comments,
// and the section header tells about them when lookups are on.
func TestPacketComments(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{
		"6 10.244.1.10:40000 10.96.0.20:80": "10.244.1.7:8080 10.244.1.10:40000",
	}}
	var buf bytes.Buffer
	e := &pcapngEncoder{
		w: pcapng.NewWriter(&buf), c: testCapture(), f: port80,
		o:     StreamOptions{Snaplen: MaxSnaplen, Meta: Meta{ClusterIP: func(netip.Addr) bool { return false }}},
		flows: testFlowComments(nat, newFakeClock()),
	}
	if err := e.begin(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.packet(flowPkt(tcp4(podIP, clusterIP, 40000, 80), true)); err != nil {
			t.Fatal(err)
		}
	}
	e.close()
	blocks := readNg(t, buf.Bytes())
	epbs := byType(blocks, 6)
	if len(epbs) != 2 || strings.Join(epbs[0].comments(), "|") != "DNAT -> echo-x.demo.pod 10.244.1.7:8080" ||
		len(epbs[1].comments()) != 0 {
		t.Errorf("EPB comments %q", [][]string{epbs[0].comments(), epbs[1].comments()})
	}
	if !nat.closed {
		t.Error("NAT lookups not closed")
	}
	if c := strings.Join(blocks[0].comments(), "\n"); !strings.Contains(c, flowNote) {
		t.Errorf("SHB comments without the flow note:\n%s", c)
	}

	// Lookups off: no note, no flow tracking.
	if newFlowComments(testCapture(), Meta{}) != nil {
		t.Error("flow comments without lookups")
	}
	if c := sectionOptions(testCapture().pod, Meta{}); bytes.Contains(optionBytes(c), []byte(flowNote)) {
		t.Error("flow note without lookups")
	}
	c := testCapture()
	c.pod.PID = 42
	if fc := newFlowComments(c, Meta{Containers: func() pods.ContainerSet { return nil }}); fc == nil ||
		fc.procs == nil || fc.nat != nil {
		t.Errorf("process lookups only: %+v", fc)
	}
}

func optionBytes(opts []pcapng.Option) []byte {
	var b []byte
	for _, o := range opts {
		b = append(b, o.Value...)
	}
	return b
}
