package inspect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"

	"teletap/internal/pcapng"
)

// Annotator adds context to a pcapng capture. Nil fields are unused. They are
// called from the writer goroutine, except Events, which runs in its own.
type Annotator struct {
	Start   func() []string                              // SHB comments
	Flow    func(f Flow) (comments []string, retry bool) // first packet of a new TCP/UDP flow; retry: call once more on the flow's next packet
	Name    func(netip.Addr) (string, bool)              // NRB, once per new address
	Secrets func(f Flow, payload []byte) []byte          // each TCP packet with payload: TLS key log lines to write (DSB) before it
	Events  func(ctx context.Context, out chan<- Note)   // journal entries, until ctx is done
	End     func() []string                              // final ISB comments
	Close   func()                                       // after Events returned; also on early failure
}

// Flow is a TCP or UDP packet's flow, in the packet's direction.
type Flow struct {
	Proto    uint8
	Src, Dst netip.AddrPort
	Out      bool // sent by the pod (PACKET_OUTGOING)
}

// Process is the owner of a socket.
type Process struct {
	PID       int // in teletap's PID namespace (the node's, with hostPID)
	Comm      string
	Container string // "" if unknown
}

func (p Process) String() string {
	s := fmt.Sprintf("socket owner: %s pid %d", p.Comm, p.PID)
	if p.Container != "" {
		s += " (container " + p.Container + ")"
	}
	return s
}

const (
	// maxAddrs and maxFlows bound the addresses and flows a capture
	// remembers. Further new ones get no names or comments.
	maxAddrs = 1 << 16
	maxFlows = 1 << 16
	// natTimeout bounds a conntrack query. After a timeout the capture makes
	// no more NAT lookups.
	natTimeout = 250 * time.Millisecond
)

// flowKey is a flow, the same for both directions: a <= b.
type flowKey struct {
	proto uint8
	a, b  netip.AddrPort
}

func newFlowKey(proto uint8, src, dst netip.AddrPort) flowKey {
	if src.Compare(dst) > 0 {
		src, dst = dst, src
	}
	return flowKey{proto, src, dst}
}

// tracker follows a capture's addresses and flows for the annotators: names
// for new addresses, comments for new flows, secrets for TCP payloads. Only
// the writer uses it.
type tracker struct {
	names   []func(netip.Addr) (string, bool)
	flow    []func(Flow) ([]string, bool) // at most 64: one bit each in flows
	secrets []func(Flow, []byte) []byte
	addrs   map[netip.Addr]bool // looked up (found or not), and the pod's own
	flows   map[flowKey]uint64  // per flow, bit i: flow[i] is due a retry
}

// annotations are what the tracker adds around a packet.
type annotations struct {
	names    []pcapng.NameRecord // NRB before it
	secrets  []byte              // TLS key log DSB before it
	comments []string            // its comments
}

func newTracker(as []Annotator, own []netip.Addr) *tracker {
	t := &tracker{addrs: map[netip.Addr]bool{}, flows: map[flowKey]uint64{}}
	for _, a := range as {
		if a.Name != nil {
			t.names = append(t.names, a.Name)
		}
		if a.Flow != nil && len(t.flow) < 64 {
			t.flow = append(t.flow, a.Flow)
		}
		if a.Secrets != nil {
			t.secrets = append(t.secrets, a.Secrets)
		}
	}
	for _, a := range own {
		t.addrs[a] = true
	}
	return t
}

// packet returns p's annotations: the names of its addresses new to the
// capture (outer source and destination); its comments: the Flow annotators'
// on the first packet of a TCP or UDP flow, and on the next one for those due
// a retry; and the Secrets annotators' secrets for a TCP payload. Non-first
// IPv4 fragments have no ports, comments or secrets.
func (t *tracker) packet(p *packet) annotations {
	var a annotations
	v6, ip, ok := ipPacket(p.data)
	if !ok {
		return a
	}
	s, d, proto, l4, ok := parseIP(v6, ip)
	if !ok {
		return a
	}
	src, _ := netip.AddrFromSlice(s)
	dst, _ := netip.AddrFromSlice(d)
	src, dst = src.Unmap(), dst.Unmap()
	a.names = t.name(src, nil)
	a.names = t.name(dst, a.names)
	if proto != unix.IPPROTO_TCP && proto != unix.IPPROTO_UDP || len(l4) < 4 ||
		!v6 && binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 {
		return a
	}
	f := Flow{
		Proto: proto,
		Src:   netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4[0:])),
		Dst:   netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:])),
		Out:   p.pkttype == unix.PACKET_OUTGOING,
	}
	a.comments = t.comments(f)
	if proto == unix.IPPROTO_TCP && len(t.secrets) > 0 {
		if payload := tcpPayload(v6, ip, l4); len(payload) > 0 {
			for _, fn := range t.secrets {
				a.secrets = append(a.secrets, fn(f, payload)...)
			}
		}
	}
	return a
}

// tcpPayload returns the payload of the TCP segment l4 in IP packet ip, as
// captured: without Ethernet padding, as far as the IP length tells (0 in
// GSO frames over 64 KB).
func tcpPayload(v6 bool, ip, l4 []byte) []byte {
	if len(l4) < 20 {
		return nil
	}
	end := int(binary.BigEndian.Uint16(ip[2:])) // IPv4 total length
	if v6 {
		end = 40 + int(binary.BigEndian.Uint16(ip[4:])) // IPv6 header + payload length
	}
	hdr := len(ip) - len(l4)
	if end > hdr && end < len(ip) {
		l4 = l4[:end-hdr]
	}
	off := int(l4[12]>>4) * 4
	if off < 20 || off > len(l4) {
		return nil
	}
	return l4[off:]
}

// name appends the name of a, if new and found, to recs. Each address is
// looked up once; the first Name annotator to know it names it.
func (t *tracker) name(a netip.Addr, recs []pcapng.NameRecord) []pcapng.NameRecord {
	if len(t.names) == 0 || t.addrs[a] || len(t.addrs) >= maxAddrs {
		return recs
	}
	t.addrs[a] = true
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLoopback() {
		return recs // never a pod or Service
	}
	for _, lookup := range t.names {
		if name, ok := lookup(a); ok {
			return append(recs, pcapng.NameRecord{Addr: a, Name: name})
		}
	}
	return recs
}

// comments calls the Flow annotators for a new flow, or those due a retry for
// a known one, and returns their comments in annotator order.
func (t *tracker) comments(f Flow) []string {
	if len(t.flow) == 0 {
		return nil
	}
	key := newFlowKey(f.Proto, f.Src, f.Dst)
	due, seen := t.flows[key]
	if seen && due == 0 || !seen && len(t.flows) >= maxFlows {
		return nil
	}
	var out []string
	var retry uint64
	for i, fn := range t.flow {
		if seen && due&(1<<i) == 0 {
			continue
		}
		cs, again := fn(f)
		out = append(out, cs...)
		if again && !seen {
			retry |= 1 << i
		}
	}
	t.flows[key] = retry
	return out
}

// natNote tells about the NAT comments.
const natNote = "The first packet of each TCP or UDP flow seen in the capture with a Service " +
	"ClusterIP end may have a comment with the Service DNAT from conntrack (on the flow's " +
	"second packet if the first was captured before kube-proxy's NAT entry existed; " +
	"Wireshark display filter: frame.comment)."

// NAT annotates flows with a Service ClusterIP end (isClusterIP) with the NAT
// kube-proxy applied, from the node's conntrack table, e.g. "Service DNAT:
// echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080"; nameOf names the
// addresses. The
// outbound SYN is captured on the pod's eth0 before it reaches the host
// netns, where the NAT entry is created, so a miss is retried once on the
// flow's next packet.
func NAT(isClusterIP func(netip.Addr) bool, nameOf func(netip.Addr) (string, bool)) Annotator {
	return newNAT(&conntrackNAT{}, isClusterIP, nameOf)
}

func newNAT(nat natTable, isClusterIP func(netip.Addr) bool, nameOf func(netip.Addr) (string, bool)) Annotator {
	// "name ip:port", or "ip:port" without a name.
	addrName := func(a netip.AddrPort) string {
		if name, ok := nameOf(a.Addr()); ok {
			return name + " " + a.String()
		}
		return a.String()
	}
	// A Service is "name:port": its ClusterIP is in the packet.
	svcName := func(a netip.AddrPort) string {
		if name, ok := nameOf(a.Addr()); ok {
			return fmt.Sprintf("%s:%d", name, a.Port())
		}
		return a.String()
	}
	return Annotator{
		Start: func() []string { return []string{natNote} },
		Flow: func(f Flow) ([]string, bool) {
			// The connection goes to the ClusterIP. A packet from it
			// (capture started mid-connection, or the retry on a reply)
			// is a reply.
			src, dst := f.Src, f.Dst
			switch {
			case isClusterIP(f.Dst.Addr()):
			case isClusterIP(f.Src.Addr()):
				src, dst = dst, src
			default:
				return nil, false
			}
			replySrc, replyDst, ok := nat.get(f.Proto, src, dst)
			if !ok {
				return nil, true
			}
			var out []string
			if replySrc != dst {
				out = append(out, "Service DNAT: "+svcName(dst)+" -> "+addrName(replySrc))
			}
			if replyDst != src {
				out = append(out, "SNAT: peer sees source "+addrName(replyDst))
			}
			return out, false
		},
		Close: nat.close,
	}
}

// natTable looks up connection tracking entries; a fake in tests.
type natTable interface {
	// get returns the reply tuple of the entry whose original direction is
	// src -> dst: where the packets really go (replySrc) and where they
	// really come from (replyDst). ok is false if there is no entry.
	get(proto uint8, src, dst netip.AddrPort) (replySrc, replyDst netip.AddrPort, ok bool)
	close()
}

// conntrackNAT queries the node's conntrack table (teletap runs with
// hostNetwork) over one netlink connection, opened at the first query. A
// failure to connect or a timeout turns NAT lookups off for the capture.
type conntrackNAT struct {
	c   *conntrack.Conn
	off bool
}

func (n *conntrackNAT) get(proto uint8, src, dst netip.AddrPort) (netip.AddrPort, netip.AddrPort, bool) {
	var none netip.AddrPort
	if n.off {
		return none, none, false
	}
	if n.c == nil {
		c, err := conntrack.Dial(nil)
		if err != nil {
			slog.Warn("capture: conntrack unavailable, no NAT comments", "err", err)
			n.off = true
			return none, none, false
		}
		n.c = c
	}
	var q conntrack.Flow // the original tuple only: the kernel looks it up directly
	q.TupleOrig.IP.SourceAddress, q.TupleOrig.IP.DestinationAddress = src.Addr(), dst.Addr()
	q.TupleOrig.Proto.Protocol = proto
	q.TupleOrig.Proto.SourcePort, q.TupleOrig.Proto.DestinationPort = src.Port(), dst.Port()
	type result struct {
		f   conntrack.Flow
		err error
	}
	res := make(chan result, 1)
	c := n.c
	go func() {
		f, err := c.Get(q)
		res <- result{f, err}
	}()
	timer := time.NewTimer(natTimeout)
	defer timer.Stop()
	select {
	case r := <-res:
		if r.err != nil {
			if !errors.Is(r.err, unix.ENOENT) {
				slog.Debug("capture: conntrack query failed", "err", r.err)
			}
			return none, none, false
		}
		rp := r.f.TupleReply
		return netip.AddrPortFrom(rp.IP.SourceAddress.Unmap(), rp.Proto.SourcePort),
			netip.AddrPortFrom(rp.IP.DestinationAddress.Unmap(), rp.Proto.DestinationPort), true
	case <-timer.C:
		slog.Warn("capture: conntrack query timed out, no more NAT comments")
		n.close() // unblocks the query
		n.off = true
		return none, none, false
	}
}

func (n *conntrackNAT) close() {
	if n.c != nil {
		n.c.Close()
		n.c = nil
	}
}
