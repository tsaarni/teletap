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

	"github.com/tsaarni/teletap/internal/pcapng"
)

// Annotator adds comments, names, TLS secrets and events to a capture. All fields are optional. To put
// a new event source on the capture timeline, add an Annotator with Events.
type Annotator struct {
	// Start and End return comments for the capture start and end.
	Start func() []string
	// Flow returns comments for a flow. With retry, it is called again on the next packet of the flow.
	Flow    func(f Flow) (comments []string, retry bool)
	Name    func(netip.Addr) (string, bool)
	Secrets func(f Flow, payload []byte) []byte
	// Events sends timestamped notes from any source. Today these are TCP tracing and fault changes; others
	// could be container logs, system calls or eBPF probes in applications.
	Events func(ctx context.Context, out chan<- Note)
	End    func() []string
	// StartNotes and EndNotes return events for the capture start, after Start, and for the capture end,
	// before End.
	StartNotes func() []Note
	EndNotes   func() []Note
	Close      func()
}

// Flow identifies a flow in a capture. Out is true for packets sent by the pod.
type Flow struct {
	Proto    uint8
	Src, Dst netip.AddrPort
	Out      bool
}

// Process is the process that owns a socket.
type Process struct {
	PID       int
	Comm      string
	Container string
}

func (p Process) String() string {
	s := fmt.Sprintf("socket owner: %s pid %d", p.Comm, p.PID)
	if p.Container != "" {
		s += " (container " + p.Container + ")"
	}
	return s
}

const (
	maxAddrs   = 1 << 16
	maxFlows   = 1 << 16
	natTimeout = 250 * time.Millisecond
)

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

type tracker struct {
	names   []func(netip.Addr) (string, bool)
	flow    []func(Flow) ([]string, bool)
	secrets []func(Flow, []byte) []byte
	addrs   map[netip.Addr]bool
	flows   map[flowKey]uint64
}

type annotations struct {
	names    []pcapng.NameRecord
	secrets  []byte
	comments []string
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

func tcpPayload(v6 bool, ip, l4 []byte) []byte {
	if len(l4) < 20 {
		return nil
	}
	end := int(binary.BigEndian.Uint16(ip[2:]))
	if v6 {
		end = 40 + int(binary.BigEndian.Uint16(ip[4:]))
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

func (t *tracker) name(a netip.Addr, recs []pcapng.NameRecord) []pcapng.NameRecord {
	if len(t.names) == 0 || t.addrs[a] || len(t.addrs) >= maxAddrs {
		return recs
	}
	t.addrs[a] = true
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLoopback() {
		return recs
	}
	for _, lookup := range t.names {
		if name, ok := lookup(a); ok {
			return append(recs, pcapng.NameRecord{Addr: a, Name: name})
		}
	}
	return recs
}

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

const natNote = "The first packet of each TCP or UDP flow seen in the capture with a Service " +
	"ClusterIP end may have a comment with the Service DNAT from conntrack (on the flow's " +
	"second packet if the first was captured before kube-proxy's NAT entry existed; " +
	"Wireshark display filter: frame.comment)."

func NAT(isClusterIP func(netip.Addr) bool, nameOf func(netip.Addr) (string, bool)) Annotator {
	return newNAT(&conntrackNAT{}, isClusterIP, nameOf)
}

func newNAT(nat natTable, isClusterIP func(netip.Addr) bool, nameOf func(netip.Addr) (string, bool)) Annotator {
	addrName := func(a netip.AddrPort) string {
		if name, ok := nameOf(a.Addr()); ok {
			return name + " " + a.String()
		}
		return a.String()
	}
	svcName := func(a netip.AddrPort) string {
		if name, ok := nameOf(a.Addr()); ok {
			return fmt.Sprintf("%s:%d", name, a.Port())
		}
		return a.String()
	}
	return Annotator{
		Start: func() []string { return []string{natNote} },
		Flow: func(f Flow) ([]string, bool) {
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

type natTable interface {
	get(proto uint8, src, dst netip.AddrPort) (replySrc, replyDst netip.AddrPort, ok bool)
	close()
}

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
	var q conntrack.Flow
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
		n.close()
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
