package inspect

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/pcapng"
	"github.com/tsaarni/teletap/internal/pods"
)

type encoder interface {
	begin() error
	packet(p *packet) error
	note(n *Note) error
	stats(st *streamStats) error
	end(st *streamStats, reason string) error
}

func newEncoder(w io.Writer, c *Capture, f *Filter, o StreamOptions) encoder {
	if o.Format == FormatPcap {
		return &pcapEncoder{w: w, snaplen: o.Snaplen}
	}
	return &pcapngEncoder{w: pcapng.NewWriter(w), c: c, f: f, o: o}
}

type pcapEncoder struct {
	w       io.Writer
	snaplen int
	buf     []byte
}

func (e *pcapEncoder) begin() error {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], uint32(e.snaplen))
	binary.LittleEndian.PutUint32(h[20:], pcapng.LinkTypeEthernet)
	_, err := e.w.Write(h)
	return err
}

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
	if err := e.ownNames(own); err != nil {
		return err
	}
	return e.notes(func(a Annotator) func() []Note { return a.StartNotes })
}

func (e *pcapngEncoder) notes(get func(Annotator) func() []Note) error {
	for _, a := range e.o.Annotators {
		if fn := get(a); fn != nil {
			for _, n := range fn() {
				if err := e.note(&n); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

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

func (e *pcapngEncoder) end(st *streamStats, reason string) error {
	if err := e.notes(func(a Annotator) func() []Note { return a.EndNotes }); err != nil {
		return err
	}
	lines := []string{"capture stopped: " + reason}
	for _, a := range e.o.Annotators {
		if a.End != nil {
			lines = append(lines, a.End()...)
		}
	}
	now := time.Now()
	stop := Note{Time: now, Message: lines[0], Fields: []pcapng.Field{
		{Name: FieldEventName, Value: "capture.stop"},
		{Name: fieldStopReason, Value: reason},
		{Name: fieldPacketsReceived, Value: strconv.FormatUint(st.received.Load(), 10)},
		{Name: fieldPacketsMatched, Value: strconv.FormatUint(st.matched.Load(), 10)},
		{Name: fieldPacketsWritten, Value: strconv.FormatUint(st.written.Load(), 10)},
		{Name: fieldKernelDrops, Value: strconv.FormatUint(st.kernelDrops.Load(), 10)},
		{Name: fieldUserDrops, Value: strconv.FormatUint(st.userDrops.Load(), 10)},
	}}
	for _, l := range lines[1:] {
		stop.Fields = append(stop.Fields, pcapng.Field{Name: fieldStopSummary, Value: l})
	}
	if err := e.note(&stop); err != nil {
		return err
	}
	return e.w.Stats(e.ifc, now, appendComments(statsOptions(st, now), lines)...)
}

func appendComments(opts []pcapng.Option, cs []string) []pcapng.Option {
	for _, c := range cs {
		opts = append(opts, pcapng.Comment(c))
	}
	return opts
}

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

const readerNote = "Captured on the pod's eth0. Egress is captured after the netem " +
	"qdisc: egress packets dropped by an injected fault are not seen, delayed ones show " +
	"when they leave. Injected ingress faults sit on the host veth, before eth0: " +
	"packets show here after their faults."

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
