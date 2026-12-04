package inspect

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

// Per-flow comments in pcapng captures. The first packet of each TCP or UDP
// flow (5-tuple, either direction, first seen in this capture) gets
// opt_comments with:
//
//   - the Service DNAT kube-proxy applied, when one end is a Service
//     ClusterIP: a targeted conntrack query for the flow in the node's netns.
//     The outbound SYN is captured on the pod's eth0 before it reaches the
//     host netns, where the NAT entry is created, so a miss is retried once
//     on the flow's next packet, which then carries the comment.
//   - the pod's process owning the socket of the flow, or for a connection
//     not accepted yet the listening one (Meta.Owner). Ownership is recorded
//     by the tracer when the connection starts or the socket is bound, so
//     short-lived sockets are found after they are closed, and for sockets
//     still open when teletap started by a scan then. Not found, no comment:
//     a socket opened and closed while teletap wasn't running; of a socket
//     shared by processes only one is named.
//
// The lookups run in the writer goroutine, never in the read loop; the NAT
// lookup is bounded by a timeout.

const (
	// maxFlows bounds the flows a capture remembers. Further new flows get
	// no comments.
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

// flowState are a tracked flow's lookups still to do.
type flowState struct {
	natTries uint8 // NAT lookups left: 2 at the first packet, 1 after a miss
	natFromB bool  // the connection's original direction: b -> a, else a -> b
}

// natTable looks up connection tracking entries; a fake in tests.
type natTable interface {
	// get returns the reply tuple of the entry whose original direction is
	// src -> dst: where the packets really go (replySrc) and where they
	// really come from (replyDst). ok is false if there is no entry.
	get(proto uint8, src, dst netip.AddrPort) (replySrc, replyDst netip.AddrPort, ok bool)
	close()
}

// flowComments tracks a capture's flows and makes their comments. Only the
// writer uses it.
type flowComments struct {
	flows     map[flowKey]flowState
	clusterIP func(netip.Addr) bool           // nil: no NAT lookups
	names     func(netip.Addr) (string, bool) // nil: no names for NAT backends
	nat       natTable                        // nil: no NAT lookups
	// owner is Meta.Owner; nil: no process lookups.
	owner func(proto uint8, local, remote netip.AddrPort) (Process, bool)
}

// newFlowComments returns the flow lookups the capture's options enable, or
// nil if none.
func newFlowComments(m Meta) *flowComments {
	fc := &flowComments{flows: map[flowKey]flowState{}, names: m.Names, owner: m.Owner}
	if m.ClusterIP != nil {
		fc.clusterIP, fc.nat = m.ClusterIP, &conntrackNAT{}
	}
	if fc.nat == nil && fc.owner == nil {
		return nil
	}
	return fc
}

func (fc *flowComments) close() {
	if fc != nil && fc.nat != nil {
		fc.nat.close()
	}
}

// comments returns the comments for packet p: on the first packet of a flow,
// or on a later one that a NAT lookup was retried for.
func (fc *flowComments) comments(p *packet) []string {
	proto, src, dst, ok := flowOf(p.data)
	if !ok {
		return nil
	}
	key := newFlowKey(proto, src, dst)
	st, seen := fc.flows[key]
	owner := ""
	switch {
	case seen && st.natTries == 0:
		return nil
	case !seen && len(fc.flows) >= maxFlows:
		return nil
	case !seen:
		if fc.nat != nil {
			// The connection goes to the ClusterIP. A packet from it
			// (capture started mid-connection) is a reply.
			orig := src
			if fc.clusterIP(dst.Addr()) {
				st.natTries = 2
			} else if fc.clusterIP(src.Addr()) {
				st.natTries, orig = 2, dst
			}
			st.natFromB = orig == key.b && key.a != key.b
		}
		owner = fc.ownerComment(p, proto, src, dst)
	}
	var out []string
	if st.natTries > 0 {
		st.natTries--
		from, to := key.a, key.b
		if st.natFromB {
			from, to = to, from
		}
		if cs, found := fc.natComments(proto, from, to); found {
			out, st.natTries = append(out, cs...), 0
		}
	}
	if owner != "" {
		out = append(out, owner)
	}
	fc.flows[key] = st
	return out
}

// ownerComment describes the pod's process owning the socket of packet p's
// flow, or is "" if unknown.
func (fc *flowComments) ownerComment(p *packet, proto uint8, src, dst netip.AddrPort) string {
	if fc.owner == nil {
		return ""
	}
	// The pod's end: the source of what it sends, the destination of what
	// it receives.
	local, remote := dst, src
	if p.pkttype == unix.PACKET_OUTGOING {
		local, remote = src, dst
	}
	if o, ok := fc.owner(proto, local, remote); ok {
		return o.String()
	}
	return ""
}

// natComments describes the NAT of the connection whose original direction
// is src -> dst, e.g. "DNAT -> echo-xyz.demo.pod 10.244.2.7:8080". found is
// false if conntrack has no entry for it (yet).
func (fc *flowComments) natComments(proto uint8, src, dst netip.AddrPort) ([]string, bool) {
	replySrc, replyDst, ok := fc.nat.get(proto, src, dst)
	if !ok {
		return nil, false
	}
	var out []string
	if replySrc != dst {
		out = append(out, "DNAT -> "+fc.addrName(replySrc))
	}
	if replyDst != src {
		out = append(out, "SNAT -> "+fc.addrName(replyDst))
	}
	return out, true
}

// addrName is "name ip:port", or "ip:port" without a name.
func (fc *flowComments) addrName(a netip.AddrPort) string {
	if fc.names != nil {
		if name, ok := fc.names(a.Addr()); ok {
			return name + " " + a.String()
		}
	}
	return a.String()
}

// flowOf returns the protocol and endpoints of a TCP or UDP packet. Non-first
// IPv4 fragments have no ports and are left out.
func flowOf(frame []byte) (proto uint8, src, dst netip.AddrPort, ok bool) {
	v6, ip, ok := ipPacket(frame)
	if !ok {
		return 0, src, dst, false
	}
	s, d, proto, l4, ok := parseIP(v6, ip)
	if !ok || proto != unix.IPPROTO_TCP && proto != unix.IPPROTO_UDP || len(l4) < 4 {
		return 0, src, dst, false
	}
	if !v6 && binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 {
		return 0, src, dst, false
	}
	sa, _ := netip.AddrFromSlice(s)
	da, _ := netip.AddrFromSlice(d)
	src = netip.AddrPortFrom(sa.Unmap(), binary.BigEndian.Uint16(l4[0:]))
	dst = netip.AddrPortFrom(da.Unmap(), binary.BigEndian.Uint16(l4[2:]))
	return proto, src, dst, true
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
