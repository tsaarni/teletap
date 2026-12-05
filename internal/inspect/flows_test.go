package inspect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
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

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func testNAT(nat *fakeNAT) Annotator {
	names := map[string]string{backendIP: "echo-x.demo.pod", clusterIP: "echo.demo.svc"}
	return newNAT(nat,
		func(a netip.Addr) bool { return a.String() == clusterIP || a.String() == "fd00:96::20" },
		func(a netip.Addr) (string, bool) {
			n, ok := names[a.String()]
			return n, ok
		})
}

// testComments returns the comments the tracker makes for packet p.
func (t *tracker) testComments(p *packet) []string {
	return t.packet(p).comments
}

// TestFlowNAT: a NAT lookup only for flows with a ClusterIP end, on the
// first packet; a miss is retried once on the next packet of the flow
// (either direction), which then carries the comment; then no more lookups.
func TestFlowNAT(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{}}
	tr := newTracker([]Annotator{testNAT(nat)}, nil)
	syn := flowPkt(tcp4(podIP, clusterIP, 40000, 80), true)
	synAck := flowPkt(tcp4(clusterIP, podIP, 80, 40000), false)

	if c := tr.testComments(syn); c != nil {
		t.Errorf("SYN before the NAT entry: %q", c)
	}
	// kube-proxy creates the entry when the SYN reaches the host netns.
	nat.entries["6 10.244.1.10:40000 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:40000"
	if c := tr.testComments(synAck); strings.Join(c, "|") != "Service DNAT: echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080" {
		t.Errorf("retry: %q", c)
	}
	for range 3 {
		if c := tr.testComments(syn); c != nil {
			t.Errorf("later packet: %q", c)
		}
	}
	// Missed twice: given up.
	other := flowPkt(tcp4(podIP, clusterIP, 40001, 80), true)
	for range 3 {
		tr.testComments(other)
	}
	nat.entries["6 10.244.1.10:40001 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:40001"
	if c := tr.testComments(other); c != nil {
		t.Errorf("after giving up: %q", c)
	}
	// Not a ClusterIP: no lookup.
	tr.testComments(flowPkt(tcp4(podIP, backendIP, 40002, 8080), true))
	tr.testComments(flowPkt(v4(ipv4(udp, podIP, "8.8.8.8", 0, ports(5353, 53))), true))
	// Not TCP or UDP: not tracked.
	tr.testComments(flowPkt(v4(ipv4(icmp4, podIP, clusterIP, 0, icmp(8, 0, nil))), true))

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
	tr := newTracker([]Annotator{testNAT(nat)}, nil)
	c := tr.testComments(flowPkt(tcp4(clusterIP, podIP, 80, 40000), false))
	if got := strings.Join(c, "|"); got != "Service DNAT: echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080|SNAT: peer sees source 10.244.0.1:50000" {
		t.Errorf("got %q", got)
	}
	c = tr.testComments(flowPkt(v6(ipv6(udp, "fd00::10", "fd00:96::20", ports(5353, 53))), true))
	if got := strings.Join(c, "|"); got != "Service DNAT: [fd00:96::20]:53 -> [fd00::7]:53" {
		t.Errorf("IPv6: %q", got)
	}
}

// TestFlowCap: beyond maxFlows, new flows get no lookups; known ones still
// finish theirs.
func TestFlowCap(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{}}
	tr := newTracker([]Annotator{testNAT(nat)}, nil)
	tr.testComments(flowPkt(tcp4(podIP, clusterIP, 1, 80), true)) // a miss, retry pending
	for i := len(tr.flows); i < maxFlows; i++ {
		tr.flows[flowKey{proto: tcp, a: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))}] = 0
	}
	tr.testComments(flowPkt(tcp4(podIP, clusterIP, 2, 80), true))
	nat.entries["6 10.244.1.10:1 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:1"
	if c := tr.testComments(flowPkt(tcp4(clusterIP, podIP, 80, 1), false)); len(c) != 1 {
		t.Errorf("pending retry at the cap: %q", c)
	}
	if len(nat.queries) != 2 || len(tr.flows) != maxFlows {
		t.Errorf("queries %q, %d flows", nat.queries, len(tr.flows))
	}
}

// TestFlowRetry: each Flow annotator is called on a flow's first packet, and
// those asking for a retry once more on its next one; comments are in
// annotator order.
func TestFlowRetry(t *testing.T) {
	var calls []string
	ann := func(name string, results ...[]string) Annotator {
		n := 0
		return Annotator{Flow: func(f Flow) ([]string, bool) {
			calls = append(calls, fmt.Sprintf("%s %d %s %s %v", name, f.Proto, f.Src, f.Dst, f.Out))
			n++
			if n > len(results) {
				return nil, true // always wants another try
			}
			return results[n-1], n < len(results)
		}}
	}
	tr := newTracker([]Annotator{
		{Name: func(netip.Addr) (string, bool) { return "", false }}, // no Flow: no bit
		ann("a", []string{"a"}),                  // done on the first packet
		ann("b", []string{"b1"}, []string{"b2"}), // a comment, then a retry with another
		ann("c"),                                 // misses: retried once only
	}, nil)
	out := flowPkt(tcp4(podIP, backendIP, 40000, 8080), true)
	in := flowPkt(tcp4(backendIP, podIP, 8080, 40000), false)
	for i, want := range []string{"a|b1", "b2", "", ""} {
		p := out
		if i%2 == 1 {
			p = in
		}
		if c := strings.Join(tr.testComments(p), "|"); c != want {
			t.Errorf("packet %d: %q, want %q", i+1, c, want)
		}
	}
	want := []string{
		"a 6 10.244.1.10:40000 10.244.1.7:8080 true",
		"b 6 10.244.1.10:40000 10.244.1.7:8080 true",
		"c 6 10.244.1.10:40000 10.244.1.7:8080 true",
		"b 6 10.244.1.7:8080 10.244.1.10:40000 false",
		"c 6 10.244.1.7:8080 10.244.1.10:40000 false",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls\n%s\nwant\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

// TestTrackerNames: each address is looked up once, by the first Name
// annotator that knows it; the pod's own, ICMP peers and special addresses
// are not; beyond maxAddrs, new ones aren't.
func TestTrackerNames(t *testing.T) {
	var lookups []string
	lookup := func(names map[string]string) func(netip.Addr) (string, bool) {
		return func(a netip.Addr) (string, bool) {
			lookups = append(lookups, a.String())
			n, ok := names[a.String()]
			return n, ok
		}
	}
	tr := newTracker([]Annotator{
		{Name: lookup(map[string]string{backendIP: "first"})},
		{Name: lookup(map[string]string{backendIP: "second", clusterIP: "echo.demo.svc"})},
	}, []netip.Addr{netip.MustParseAddr(podIP)})
	var got []string
	for _, f := range [][]byte{
		tcp4(podIP, backendIP, 1, 2),
		tcp4(backendIP, podIP, 2, 1),
		v4(ipv4(icmp4, clusterIP, podIP, 0, icmp(0, 0, nil))),
		v4(ipv4(udp, podIP, "224.0.0.251", 0, ports(5353, 5353))),
	} {
		names := tr.packet(flowPkt(f, true)).names
		for _, r := range names {
			got = append(got, r.Addr.String()+"="+r.Name)
		}
	}
	if strings.Join(got, " ") != "10.244.1.7=first 10.96.0.20=echo.demo.svc" {
		t.Errorf("names %q", got)
	}
	if strings.Join(lookups, " ") != "10.244.1.7 10.96.0.20 10.96.0.20" {
		t.Errorf("lookups %q", lookups)
	}
	for i := len(tr.addrs); i < maxAddrs; i++ {
		tr.addrs[netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})] = true
	}
	lookups = nil
	if names := tr.packet(flowPkt(tcp4(podIP, "10.244.2.2", 1, 2), true)).names; names != nil || lookups != nil {
		t.Errorf("at the cap: %v, lookups %q", names, lookups)
	}
}
