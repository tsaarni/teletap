package inspect

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"teletap/internal/pcapng"
	"teletap/internal/pods"
)

// encoder writes a capture in one file format: begin once, then packets and
// statistics, then end, unless the client is gone.
type encoder interface {
	begin() error
	packet(p *packet) error
	note(n *Note) error                       // an event between the packets, if it passes the filter
	stats(st *streamStats) error              // periodic interface statistics
	end(st *streamStats, reason string) error // final statistics, with why the capture stopped
}

func newEncoder(w io.Writer, c *Capture, f *Filter, o StreamOptions) encoder {
	if o.Format == FormatPcap {
		return &pcapEncoder{w: w, snaplen: o.Snaplen}
	}
	return &pcapngEncoder{w: pcapng.NewWriter(w), c: c, f: f, o: o}
}

// pcapEncoder writes legacy pcap with microsecond timestamps.
type pcapEncoder struct {
	w       io.Writer
	snaplen int
	buf     []byte
}

func (e *pcapEncoder) begin() error {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4) // microsecond timestamps
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], uint32(e.snaplen))
	binary.LittleEndian.PutUint32(h[20:], pcapng.LinkTypeEthernet)
	_, err := e.w.Write(h)
	return err
}

// Legacy pcap has no place for events or statistics.
func (e *pcapEncoder) note(*Note) error               { return nil }
func (e *pcapEncoder) stats(*streamStats) error       { return nil }
func (e *pcapEncoder) end(*streamStats, string) error { return nil }

func (e *pcapEncoder) packet(p *packet) error {
	b := binary.LittleEndian.AppendUint32(e.buf[:0], uint32(p.ts.Unix()))
	b = binary.LittleEndian.AppendUint32(b, uint32(p.ts.Nanosecond()/1000))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(p.data)))
	b = binary.LittleEndian.AppendUint32(b, uint32(p.origLen))
	e.buf = append(b, p.data...)
	_, err := e.w.Write(e.buf)
	return err
}

// pcapngEncoder writes pcapng with the pod, node and request in the headers,
// the direction of each packet and the annotators' context.
type pcapngEncoder struct {
	w     *pcapng.Writer
	c     *Capture
	f     *Filter
	o     StreamOptions
	ifc   int
	track *tracker
}

func (e *pcapngEncoder) begin() error {
	kernel := KernelRelease()
	if err := e.w.SectionHeader(e.sectionOptions(kernel)...); err != nil {
		return err
	}
	opts := interfaceOptions(e.c.pod, e.c.ifc, e.f, e.o.Node, kernel)
	var err error
	if e.ifc, err = e.w.Interface(pcapng.LinkTypeEthernet, uint32(e.o.Snaplen), opts...); err != nil {
		return err
	}
	var own []netip.Addr
	for _, ip := range e.c.pod.IPs {
		if a, err := netip.ParseAddr(ip); err == nil {
			own = append(own, a.Unmap())
		}
	}
	e.track = newTracker(e.o.Annotators, own)
	return e.ownNames(own)
}

// ownNames writes the names of the pod's own IPs, known without a lookup.
// A hostNetwork pod's IPs are the node's: no names.
func (e *pcapngEncoder) ownNames(own []netip.Addr) error {
	if e.c.pod.HostNetwork || len(own) == 0 {
		return nil
	}
	var recs []pcapng.NameRecord
	for _, a := range own {
		recs = append(recs, pcapng.NameRecord{Addr: a, Name: pods.PodName(e.c.pod.Namespace, e.c.pod.Name)})
	}
	return e.w.Names(recs...)
}

func (e *pcapngEncoder) packet(p *packet) error {
	a := e.track.packet(p)
	if len(a.names) > 0 {
		if err := e.w.Names(a.names...); err != nil {
			return err
		}
	}
	if len(a.secrets) > 0 {
		if err := e.w.Secrets(pcapng.SecretsTLSKeyLog, a.secrets); err != nil {
			return err
		}
	}
	opts := []pcapng.Option{pcapng.Uint32(pcapng.EpbFlags, epbFlags(p.pkttype))}
	if p.drops > 0 {
		opts = append(opts, pcapng.Uint64(pcapng.EpbDropCount, p.drops))
	}
	return e.w.Packet(e.ifc, p.ts, p.data, p.origLen, appendComments(opts, a.comments)...)
}

// note writes n as a systemd journal entry: MESSAGE, then n's fields.
func (e *pcapngEncoder) note(n *Note) error {
	if !e.f.matchNote(n) {
		return nil
	}
	fields := append([]pcapng.Field{{Name: "MESSAGE", Value: n.Message}}, n.Fields...)
	return e.w.Journal(n.Time, fields...)
}

func (e *pcapngEncoder) stats(st *streamStats) error {
	now := time.Now()
	return e.w.Stats(e.ifc, now, statsOptions(st, now)...)
}

// end writes the final statistics with the stop reason and the annotators'
// comments.
func (e *pcapngEncoder) end(st *streamStats, reason string) error {
	now := time.Now()
	opts := append(statsOptions(st, now), pcapng.Comment("capture stopped: "+reason))
	for _, a := range e.o.Annotators {
		if a.End != nil {
			opts = appendComments(opts, a.End())
		}
	}
	return e.w.Stats(e.ifc, now, opts...)
}

func appendComments(opts []pcapng.Option, cs []string) []pcapng.Option {
	for _, c := range cs {
		opts = append(opts, pcapng.Comment(c))
	}
	return opts
}

// statsOptions are the ISB counters. isb_filteraccept - isb_usrdeliv is the
// user drops (queue full), plus packets still queued in periodic blocks.
// Socket drops go in isb_ifdrop too: Wireshark shows that one as dropped
// packets, and dumpcap puts socket drops there.
func statsOptions(st *streamStats, now time.Time) []pcapng.Option {
	return []pcapng.Option{
		pcapng.Timestamp(pcapng.IsbStartTime, st.start),
		pcapng.Timestamp(pcapng.IsbEndTime, now),
		pcapng.Uint64(pcapng.IsbIfRecv, st.received.Load()),
		pcapng.Uint64(pcapng.IsbIfDrop, st.kernelDrops.Load()),
		pcapng.Uint64(pcapng.IsbOSDrop, st.kernelDrops.Load()),
		pcapng.Uint64(pcapng.IsbFilterAccept, st.matched.Load()),
		pcapng.Uint64(pcapng.IsbUsrDeliv, st.written.Load()),
	}
}

// epbFlags maps sll_pkttype to epb_flags direction and, for inbound packets,
// reception type. PACKET_OUTGOING leaves the reception type unspecified.
func epbFlags(pkttype uint8) uint32 {
	switch pkttype {
	case unix.PACKET_OUTGOING:
		return pcapng.FlagOutbound
	case unix.PACKET_HOST:
		return pcapng.FlagInbound | pcapng.RecvUnicast
	case unix.PACKET_MULTICAST:
		return pcapng.FlagInbound | pcapng.RecvMulticast
	case unix.PACKET_BROADCAST:
		return pcapng.FlagInbound | pcapng.RecvBroadcast
	case unix.PACKET_OTHERHOST:
		return pcapng.FlagInbound | pcapng.RecvPromiscuous
	}
	return pcapng.FlagInbound
}

// readerNote tells where the capture point is relative to injected faults.
const readerNote = "Captured on the pod's eth0. Egress is captured after the netem " +
	"qdisc: egress packets dropped by an injected fault are not seen, delayed ones show " +
	"when they leave. Injected ingress faults sit on the host veth, before eth0: " +
	"packets show here after their faults."

// sectionOptions describe the node, the request and the pod, then the
// annotators' comments.
func (e *pcapngEncoder) sectionOptions(kernel string) []pcapng.Option {
	opts := []pcapng.Option{
		pcapng.String(pcapng.ShbHardware, "node "+e.o.Node),
		pcapng.String(pcapng.ShbOS, "Linux "+kernel),
		pcapng.String(pcapng.ShbUserAppl, "teletap "+e.o.Version),
	}
	if e.o.Request != "" {
		opts = append(opts, pcapng.Comment("request: "+e.o.Request))
	}
	opts = append(opts, pcapng.Comment(podComment(e.c.pod)))
	if c := clockComment(); c != "" {
		opts = append(opts, pcapng.Comment(c))
	}
	for _, a := range e.o.Annotators {
		if a.Start != nil {
			opts = appendComments(opts, a.Start())
		}
	}
	return append(opts, pcapng.Comment(readerNote))
}

// podComment describes the pod in one line.
func podComment(pod *pods.Pod) string {
	var b strings.Builder
	b.WriteString("pod " + pod.Ref())
	if len(pod.Labels) > 0 {
		var ls []string
		for _, k := range slices.Sorted(maps.Keys(pod.Labels)) {
			ls = append(ls, k+"="+pod.Labels[k])
		}
		b.WriteString("; labels " + strings.Join(ls, ","))
	}
	if len(pod.IPs) > 0 {
		b.WriteString("; IPs " + strings.Join(pod.IPs, ", "))
	}
	if pod.HostVeth != "" {
		b.WriteString("; host veth " + pod.HostVeth)
	}
	if pod.HostNetwork {
		b.WriteString("; hostNetwork")
	}
	return b.String()
}

func interfaceOptions(pod *pods.Pod, ifc Interface, f *Filter, node, kernel string) []pcapng.Option {
	opts := []pcapng.Option{
		pcapng.String(pcapng.IfName, ifc.Name),
		pcapng.String(pcapng.IfDescription, pod.Ref()+" on "+node),
	}
	for _, a := range ifc.Addrs {
		ones, _ := a.Mask.Size()
		if ip := a.IP.To4(); ip != nil {
			v := append(slices.Clone(ip), net.CIDRMask(ones, 32)...)
			opts = append(opts, pcapng.Option{Code: pcapng.IfIPv4Addr, Value: v})
		} else if ip := a.IP.To16(); ip != nil {
			v := append(slices.Clone(ip), byte(ones))
			opts = append(opts, pcapng.Option{Code: pcapng.IfIPv6Addr, Value: v})
		}
	}
	if len(ifc.MAC) == 6 {
		opts = append(opts, pcapng.Option{Code: pcapng.IfMACAddr, Value: ifc.MAC})
	}
	expr := f.expr()
	if expr != "" {
		// Type 0: libpcap filter syntax.
		opts = append(opts, pcapng.Option{Code: pcapng.IfFilter, Value: append([]byte{0}, expr...)})
	}
	opts = append(opts, pcapng.String(pcapng.IfOS, "Linux "+kernel))
	if pod.HostVeth != "" {
		opts = append(opts, pcapng.String(pcapng.IfHardware, "veth peer "+pod.HostVeth))
	}
	if pod.HostNetwork {
		opts = append(opts, pcapng.Comment("hostNetwork pod: capturing the node's eth0"))
	}
	if c := offloadComment(ifc); c != "" {
		opts = append(opts, pcapng.Comment(c))
	}
	if expr != "" && f.keepsICMPErrors() {
		opts = append(opts, pcapng.Comment("The filter also keeps ICMP errors that quote "+
			"a matching packet (unreachable, packet too big, time exceeded, parameter problem)."))
	}
	return opts
}

// expr is the filter as an equivalent tcpdump expression, e.g.
// "tcp and (net 10.244.1.0/24) and (port 80)", or empty if f keeps all
// packets. It is approximate: f also keeps ICMP errors about matching packets
// (see keepsICMPErrors), and "port" in tcpdump also matches SCTP.
func (f *Filter) expr() string {
	var parts []string
	switch f.proto {
	case unix.IPPROTO_TCP:
		parts = append(parts, "tcp")
	case unix.IPPROTO_UDP:
		parts = append(parts, "udp")
	case unix.IPPROTO_ICMP:
		parts = append(parts, "icmp")
	case unix.IPPROTO_ICMPV6:
		parts = append(parts, "icmp6")
	}
	if len(f.mt.Nets) > 0 {
		var nets []string
		for _, n := range f.mt.Nets {
			if ones, bits := n.Mask.Size(); ones == bits {
				nets = append(nets, "host "+n.IP.String())
			} else {
				nets = append(nets, "net "+n.String())
			}
		}
		parts = append(parts, "("+strings.Join(nets, " or ")+")")
	}
	if len(f.mt.Ports) > 0 {
		var ports []string
		for _, p := range f.mt.Ports {
			ports = append(ports, fmt.Sprintf("port %d", p))
		}
		parts = append(parts, "("+strings.Join(ports, " or ")+")")
	}
	return strings.Join(parts, " and ")
}
