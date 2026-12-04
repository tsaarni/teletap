package inspect

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"teletap/internal/pcapng"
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

func testFlowComments(nat *fakeNAT) *flowComments {
	names := map[string]string{backendIP: "echo-x.demo.pod", clusterIP: "echo.demo.svc"}
	return &flowComments{
		flows:     map[flowKey]flowState{},
		clusterIP: func(a netip.Addr) bool { return a.String() == clusterIP || a.String() == "fd00:96::20" },
		names: func(a netip.Addr) (string, bool) {
			n, ok := names[a.String()]
			return n, ok
		},
		nat: nat,
	}
}

// TestFlowNAT: a NAT lookup only for flows with a ClusterIP end, on the
// first packet; a miss is retried once on the next packet of the flow
// (either direction), which then carries the comment; then no more lookups.
func TestFlowNAT(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{}}
	fc := testFlowComments(nat)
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
	fc := testFlowComments(nat)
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
	fc := testFlowComments(nat)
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

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// fakeOwners answers process lookups from "proto local remote" keys, logging
// each query.
type fakeOwners struct {
	owners  map[string]Process
	queries []string
}

func (f *fakeOwners) owner(proto uint8, local, remote netip.AddrPort) (Process, bool) {
	q := fmt.Sprintf("%d %s %s", proto, local, remote)
	f.queries = append(f.queries, q)
	o, ok := f.owners[q]
	return o, ok
}

// TestFlowOwner: the process lookup runs once per flow, on its first packet,
// for the pod's end (by direction); a miss is not retried.
func TestFlowOwner(t *testing.T) {
	f := &fakeOwners{owners: map[string]Process{
		"17 10.244.1.10:5353 10.96.0.10:53":   {PID: 7, Comm: "nslookup", Container: "app"},
		"6 10.244.1.10:8080 10.244.2.3:40000": {PID: 99, Comm: "echo"},
	}}
	fc := &flowComments{flows: map[flowKey]flowState{}, owner: f.owner}
	query := flowPkt(v4(ipv4(udp, podIP, "10.96.0.10", 0, ports(5353, 53))), true)
	reply := flowPkt(v4(ipv4(udp, "10.96.0.10", podIP, 0, ports(53, 5353))), false)
	if c := fc.comments(reply); strings.Join(c, "|") != "process app/nslookup pid 7" {
		t.Errorf("inbound first: %q", c)
	}
	if c := fc.comments(query); c != nil {
		t.Errorf("second packet: %q", c)
	}
	syn := flowPkt(tcp4("10.244.2.3", podIP, 40000, 8080), false)
	if c := fc.comments(syn); strings.Join(c, "|") != "process echo pid 99" {
		t.Errorf("unknown container: %q", c)
	}
	// Not found: no comment, no retry.
	out := flowPkt(tcp4(podIP, backendIP, 40001, 8080), true)
	if c := fc.comments(out); c != nil {
		t.Errorf("miss: %q", c)
	}
	f.owners["6 10.244.1.10:40001 10.244.1.7:8080"] = Process{PID: 9, Comm: "curl"}
	if c := fc.comments(flowPkt(tcp4(backendIP, podIP, 8080, 40001), false)); c != nil {
		t.Errorf("after a miss: %q", c)
	}
	want := []string{
		"17 10.244.1.10:5353 10.96.0.10:53", "6 10.244.1.10:8080 10.244.2.3:40000",
		"6 10.244.1.10:40001 10.244.1.7:8080",
	}
	if strings.Join(f.queries, "\n") != strings.Join(want, "\n") {
		t.Errorf("queries\n%s\nwant\n%s", strings.Join(f.queries, "\n"), strings.Join(want, "\n"))
	}
}

// TestFlowOwnerNAT: both comments on a flow to a ClusterIP, the process on
// the first packet and the NAT on the retry.
func TestFlowOwnerNAT(t *testing.T) {
	nat := &fakeNAT{entries: map[string]string{}}
	fc := testFlowComments(nat)
	fc.owner = (&fakeOwners{owners: map[string]Process{
		"6 10.244.1.10:40000 10.96.0.20:80": {PID: 8, Comm: "curl", Container: "app"},
	}}).owner
	c := fc.comments(flowPkt(tcp4(podIP, clusterIP, 40000, 80), true))
	if strings.Join(c, "|") != "process app/curl pid 8" {
		t.Errorf("SYN: %q", c)
	}
	nat.entries["6 10.244.1.10:40000 10.96.0.20:80"] = "10.244.1.7:8080 10.244.1.10:40000"
	c = fc.comments(flowPkt(tcp4(clusterIP, podIP, 80, 40000), false))
	if strings.Join(c, "|") != "DNAT -> echo-x.demo.pod 10.244.1.7:8080" {
		t.Errorf("SYN-ACK: %q", c)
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
		flows: testFlowComments(nat),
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
	if c := strings.Join(blocks[0].comments(), "\n"); !strings.Contains(c, "the Service DNAT") ||
		strings.Contains(c, "process") {
		t.Errorf("SHB comments without the flow note:\n%s", c)
	}

	// Lookups off: no note, no flow tracking.
	if newFlowComments(Meta{}) != nil {
		t.Error("flow comments without lookups")
	}
	if flowNote(Meta{}) != "" {
		t.Error("flow note without lookups")
	}
	owner := func(uint8, netip.AddrPort, netip.AddrPort) (Process, bool) { return Process{}, false }
	if fc := newFlowComments(Meta{Owner: owner}); fc == nil || fc.owner == nil || fc.nat != nil {
		t.Errorf("process lookups only: %+v", fc)
	}
	if n := flowNote(Meta{Owner: owner}); !strings.Contains(n, "process") || strings.Contains(n, "DNAT") {
		t.Errorf("flow note with process lookups only: %q", n)
	}
}

func optionBytes(opts []pcapng.Option) []byte {
	var b []byte
	for _, o := range opts {
		b = append(b, o.Value...)
	}
	return b
}
