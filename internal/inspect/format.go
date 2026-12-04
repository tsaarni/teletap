package inspect

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"teletap/internal/pcapng"
	"teletap/internal/pods"
)

// encoder writes a capture in one file format: begin once, then each packet.
type encoder interface {
	begin() error
	packet(p *packet) error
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

func (e *pcapEncoder) packet(p *packet) error {
	b := binary.LittleEndian.AppendUint32(e.buf[:0], uint32(p.ts.Unix()))
	b = binary.LittleEndian.AppendUint32(b, uint32(p.ts.Nanosecond()/1000))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(p.data)))
	b = binary.LittleEndian.AppendUint32(b, uint32(p.origLen))
	e.buf = append(b, p.data...)
	_, err := e.w.Write(e.buf)
	return err
}

// pcapngEncoder writes pcapng with the pod, node and request in the headers
// and the direction of each packet.
type pcapngEncoder struct {
	w   *pcapng.Writer
	c   *Capture
	f   *Filter
	o   StreamOptions
	ifc int
}

func (e *pcapngEncoder) begin() error {
	if err := e.w.SectionHeader(sectionOptions(e.c.pod, e.o.Meta)...); err != nil {
		return err
	}
	opts := interfaceOptions(e.c.pod, e.c.ifc, e.f, e.o.Meta)
	var err error
	e.ifc, err = e.w.Interface(pcapng.LinkTypeEthernet, uint32(e.o.Snaplen), opts...)
	return err
}

func (e *pcapngEncoder) packet(p *packet) error {
	flags := pcapng.Uint32(pcapng.EpbFlags, epbFlags(p.pkttype))
	return e.w.Packet(e.ifc, p.ts, p.data, p.origLen, flags)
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

// readerNote tells where the capture point is relative to faults.
const readerNote = "Captured on the pod's eth0. Egress is captured after the netem " +
	"qdisc: egress packets dropped by a fault are not seen, delayed ones show " +
	"when they leave. Ingress faults sit on the host veth, before eth0: " +
	"packets show here after their faults."

func sectionOptions(pod *pods.Pod, m Meta) []pcapng.Option {
	opts := []pcapng.Option{
		pcapng.String(pcapng.ShbHardware, "node "+m.Node),
		pcapng.String(pcapng.ShbOS, "Linux "+m.Kernel),
		pcapng.String(pcapng.ShbUserAppl, "teletap "+m.Version),
	}
	if m.Request != "" {
		opts = append(opts, pcapng.Comment("request: "+m.Request))
	}
	return append(opts, pcapng.Comment(podComment(pod)), pcapng.Comment(readerNote))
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

func interfaceOptions(pod *pods.Pod, ifc Interface, f *Filter, m Meta) []pcapng.Option {
	opts := []pcapng.Option{
		pcapng.String(pcapng.IfName, ifc.Name),
		pcapng.String(pcapng.IfDescription, pod.Ref()+" on "+m.Node),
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
	opts = append(opts, pcapng.String(pcapng.IfOS, "Linux "+m.Kernel))
	if pod.HostVeth != "" {
		opts = append(opts, pcapng.String(pcapng.IfHardware, "veth peer "+pod.HostVeth))
	}
	if pod.HostNetwork {
		opts = append(opts, pcapng.Comment("hostNetwork pod: capturing the node's eth0"))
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
