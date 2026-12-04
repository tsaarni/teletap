package inspect

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"teletap/internal/netns"
	"teletap/internal/pcapng"
	"teletap/internal/pods"
)

// Capture is an AF_PACKET socket on one pod's eth0, opened in the pod's netns.
// Egress is seen after the netem qdiscs.
type Capture struct {
	fd     int
	pod    *pods.Pod
	pid    int // whose netns: the pod's, 0 for the node's (hostNetwork)
	ifc    Interface
	RcvBuf int // effective socket receive buffer, bytes
}

// Interface is the captured interface as seen in the pod's netns.
type Interface struct {
	Name     string
	MAC      net.HardwareAddr
	Addrs    []*net.IPNet
	MTU      int
	Offloads []string // enabled of tso, gso, gro, tx-csum; nil if unknown
}

// OpenCapture starts capturing on the pod's eth0.
func OpenCapture(pod *pods.Pod) (*Capture, error) {
	pid := pod.PID
	if pod.HostNetwork {
		pid = 0
	}
	c := &Capture{pod: pod, pid: pid}
	var err error
	if c.fd, c.ifc, err = openPacketSocket(pid, "eth0"); err != nil {
		return nil, err
	}
	c.RcvBuf, _ = unix.GetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	return c, nil
}

func (c *Capture) Close() { unix.Close(c.fd) }

// Format is a capture file format.
type Format string

const (
	FormatPcapng Format = "pcapng"
	FormatPcap   Format = "pcap" // legacy, microsecond timestamps, no metadata
)

// ParseFormat parses a format name; empty is pcapng.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case "", FormatPcapng:
		return FormatPcapng, nil
	case FormatPcap:
		return FormatPcap, nil
	}
	return "", fmt.Errorf("invalid format %q", s)
}

func (f Format) ContentType() string {
	if f == FormatPcap {
		return "application/vnd.tcpdump.pcap"
	}
	return "application/x-pcapng"
}

// MaxSnaplen is the default and largest snaplen.
const MaxSnaplen = 65535

// StreamOptions are how a capture is written.
type StreamOptions struct {
	Format  Format
	Snaplen int // bytes kept per packet, 1..MaxSnaplen; 0 = MaxSnaplen
	Count   int // stop after this many packets, 0 = unlimited
	Meta    Meta
}

// Meta is context recorded in pcapng headers and statistics. The caller
// gathers what inspect can't see (faults, tracer) as plain values and a
// function, so inspect doesn't depend on them.
type Meta struct {
	Node    string
	Kernel  string   // release, as in uname -r
	Version string   // teletap's
	Request string   // the request's query
	Faults  []string // one line per fault affecting the pod at start
	// Names, if not nil, returns the name of a peer IP for pcapng name
	// resolution blocks. It is called from the writer, once per new IP, and
	// may block briefly.
	Names func(netip.Addr) (string, bool)
	// Counters, if not nil, returns the caller's counters for the pod (faults,
	// tracer). It is called at the start and at the end of the capture; the
	// changes go into the final statistics block.
	Counters func() []CounterGroup
	// Notes, if not nil, are TCP events and fault changes of the pod, written
	// between the packets as they arrive (pcapng only) if they pass the
	// filter. Read by the writer until the capture ends.
	Notes <-chan Note
	// EventsError, if set, is why TCP events are not in the capture.
	EventsError string
	// ClusterIP, if not nil, tells whether an IP is a Service ClusterIP. The
	// first packet of a flow to or from one gets the Service DNAT from
	// conntrack as a comment. Called from the writer, once per new flow (both
	// ends), and may block briefly.
	ClusterIP func(netip.Addr) bool
	// Owner, if not nil, returns the process that owned the pod's socket of a
	// flow (local is the pod's end): the one connected to remote, or else the
	// one listening or bound on local's port. It turns on comments with the
	// process on the first packet of a flow. Called from the writer, once per
	// new flow.
	Owner func(proto uint8, local, remote netip.AddrPort) (Process, bool)
}

// Process is the owner of a socket.
type Process struct {
	PID       int // in the node's PID namespace
	Comm      string
	Container string // "" if unknown
}

func (p Process) String() string {
	name := p.Comm
	if p.Container != "" {
		name = p.Container + "/" + p.Comm
	}
	return fmt.Sprintf("process %s pid %d", name, p.PID)
}

// Note is an event written into a pcapng capture between the packets, as a
// systemd journal entry.
type Note struct {
	Time    time.Time
	Message string         // one line, the journal entry's MESSAGE
	Fields  []pcapng.Field // more journal fields, e.g. TELETAP_TYPE
	// Proto, Src and Dst are the connection the note is about, for the
	// capture's filter; Proto "" if none (always written). Unknown addresses
	// are the zero AddrPort, unknown ports 0.
	Proto    string
	Src, Dst netip.AddrPort
}

// packet is one packet read from the socket.
type packet struct {
	ts      time.Time
	data    []byte // captured, at most snaplen bytes
	origLen int
	pkttype uint8  // sll_pkttype: PACKET_HOST, PACKET_OUTGOING, ...
	drops   uint64 // packets lost (kernel and queue) since the previous queued packet
}

// vlanRoom is space kept before the frame in the read buffer to reinsert a
// VLAN tag without moving the payload.
const vlanRoom = 4

// socketStats returns PACKET_STATISTICS since the last call (the kernel
// resets them on read). Packets includes the dropped ones.
func (c *Capture) socketStats() (packets, drops uint32, err error) {
	st, err := unix.GetsockoptTpacketStats(c.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0, 0, err
	}
	return st.Packets, st.Drops, nil
}

// read reads one packet into buf, which has vlanRoom bytes before snaplen.
// p.data points into buf.
func (c *Capture) read(buf, oob []byte, snaplen int) (packet, error) {
	// The kernel copies at most snaplen bytes; MSG_TRUNC still returns the
	// original length.
	n, oobn, _, from, err := unix.Recvmsg(c.fd, buf[vlanRoom:vlanRoom+snaplen], oob, unix.MSG_TRUNC)
	if err != nil {
		return packet{}, err
	}
	var p packet
	if ll, ok := from.(*unix.SockaddrLinklayer); ok {
		p.pkttype = ll.Pkttype
	}
	var aux *unix.TpacketAuxdata
	if p.ts, aux = parseControl(oob[:oobn]); p.ts.IsZero() {
		p.ts = time.Now()
	}
	p.data, p.origLen = withVLAN(buf, min(n, snaplen), n, aux)
	p.data = p.data[:min(len(p.data), snaplen)] // a reinserted tag may push it over
	return p, nil
}

// parseControl returns the kernel timestamp (zero if missing) and the
// PACKET_AUXDATA (nil if missing) from control messages.
func parseControl(oob []byte) (time.Time, *unix.TpacketAuxdata) {
	msgs, _ := unix.ParseSocketControlMessage(oob)
	var ts time.Time
	var aux *unix.TpacketAuxdata
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_TIMESTAMPNS:
			if t, ok := decodeStruct[unix.Timespec](m.Data); ok {
				ts = time.Unix(t.Unix())
			}
		case m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA:
			if a, ok := decodeStruct[unix.TpacketAuxdata](m.Data); ok {
				aux = &a
			}
		}
	}
	return ts, aux
}

// decodeStruct copies a kernel struct out of b (which may be unaligned).
func decodeStruct[T any](b []byte) (T, bool) {
	var v T
	size := int(unsafe.Sizeof(v))
	if len(b) < size {
		return v, false
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&v)), size), b)
	return v, true
}

// withVLAN reinserts the VLAN tag the kernel stripped from the frame, as
// libpcap does. buf holds the frame at buf[vlanRoom:vlanRoom+caplen]. With a
// valid tag the frame grows by 4 bytes and starts at buf[0], and both lengths
// grow by 4; otherwise the frame is returned as is.
func withVLAN(buf []byte, caplen, origLen int, aux *unix.TpacketAuxdata) ([]byte, int) {
	frame := buf[vlanRoom : vlanRoom+caplen]
	if aux == nil || aux.Status&unix.TP_STATUS_VLAN_VALID == 0 || caplen < 12 {
		return frame, origLen
	}
	tpid := uint16(0x8100)
	if aux.Status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
		tpid = aux.Vlan_tpid
	}
	copy(buf[0:12], frame[0:12]) // MAC addresses move 4 bytes left
	binary.BigEndian.PutUint16(buf[12:], tpid)
	binary.BigEndian.PutUint16(buf[14:], aux.Vlan_tci)
	return buf[:vlanRoom+caplen], origLen + 4
}

// openPacketSocket opens a raw AF_PACKET socket bound to iface in the netns
// of pid, and describes iface. The socket keeps capturing in that netns
// after we switch back.
func openPacketSocket(pid int, iface string) (int, Interface, error) {
	proto := int(htons(unix.ETH_P_ALL))
	fd := -1
	info := Interface{Name: iface}
	err := netns.Do(pid, func() error {
		ifc, err := net.InterfaceByName(iface)
		if err != nil {
			return err
		}
		info.MAC, info.MTU = ifc.HardwareAddr, ifc.MTU
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok {
					info.Addrs = append(info.Addrs, n)
				}
			}
		}
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			return fmt.Errorf("socket: %w", err)
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
			return err
		}
		info.Offloads = offloads(fd, iface)
		return nil
	})
	if err != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return -1, Interface{}, err
	}
	// SO_RCVBUFFORCE (CAP_NET_ADMIN) is not capped by net.core.rmem_max.
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20) != nil {
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
	unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1)
	tv := unix.NsecToTimeval(int64(250 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return fd, info, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// offloads returns which of TSO, GSO, GRO and TX checksumming are enabled on
// iface, with the legacy ethtool get commands (one ioctl each; any socket in
// the interface's netns works). nil if the driver doesn't answer.
func offloads(fd int, iface string) []string {
	var out []string
	for _, o := range []struct {
		cmd  uint32
		name string
	}{
		{unix.ETHTOOL_GTSO, "tso"}, {unix.ETHTOOL_GGSO, "gso"},
		{unix.ETHTOOL_GGRO, "gro"}, {unix.ETHTOOL_GTXCSUM, "tx-csum"},
	} {
		val := struct{ cmd, data uint32 }{cmd: o.cmd} // struct ethtool_value
		var ifr struct {                              // struct ifreq with ifr_data
			name [unix.IFNAMSIZ]byte
			data unsafe.Pointer
			_    [16]byte
		}
		copy(ifr.name[:], iface)
		ifr.data = unsafe.Pointer(&val)
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
		if errno != 0 {
			return nil
		}
		if val.data != 0 {
			out = append(out, o.name)
		}
	}
	if out == nil {
		out = []string{} // known: none enabled
	}
	return out
}

// Filter keeps packets by peer address, port and protocol.
type Filter struct {
	mt    pods.Match // peers (either address) and ports (either port)
	proto uint8      // 0 = any
}

// NewFilter keeps packets with an address in mt.Nets (either end), a port in
// mt.Ports (either end) and the protocol (tcp, udp, icmp, icmp6 or empty).
func NewFilter(mt pods.Match, proto string) (*Filter, error) {
	f := &Filter{mt: mt}
	if proto != "" {
		var ok bool
		if f.proto, ok = protoNumbers[proto]; !ok {
			return nil, fmt.Errorf("invalid proto %q", proto)
		}
	}
	return f, nil
}

// protoNumbers are the protocols a filter selects by name.
var protoNumbers = map[string]uint8{
	"tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP, "icmp": unix.IPPROTO_ICMP, "icmp6": unix.IPPROTO_ICMPV6,
}

func (f *Filter) match(pkt []byte) bool {
	if len(f.mt.Nets) == 0 && len(f.mt.Ports) == 0 && f.proto == 0 {
		return true
	}
	v6, ip, ok := ipPacket(pkt)
	if !ok {
		return false
	}
	src, dst, proto, l4, ok := parseIP(v6, ip)
	if !ok {
		return false
	}
	// With ports or proto tcp/udp, an ICMP error is matched by the packet it
	// quotes. Its outer source is the reporter (maybe a router or the node),
	// not the peer, so the peer check uses the quoted addresses too.
	if len(f.mt.Ports) > 0 || f.proto == unix.IPPROTO_TCP || f.proto == unix.IPPROTO_UDP {
		if q := icmpErrorQuote(v6, proto, l4); q != nil {
			if src, dst, proto, l4, ok = parseIP(v6, q); !ok || len(l4) < 4 {
				return false // truncated quote
			}
		}
	}
	var sport, dport uint16
	hasPorts := (proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP) && len(l4) >= 4
	if hasPorts {
		sport, dport = binary.BigEndian.Uint16(l4[0:]), binary.BigEndian.Uint16(l4[2:])
	}
	return f.matchFlow(proto, src, dst, hasPorts, sport, dport)
}

// matchFlow applies the filter to a packet's or event's protocol, addresses
// and, if hasPorts (TCP and UDP), ports.
func (f *Filter) matchFlow(proto uint8, src, dst net.IP, hasPorts bool, sport, dport uint16) bool {
	if f.proto != 0 && proto != f.proto {
		return false
	}
	if !f.mt.MatchesAddr(src) && !f.mt.MatchesAddr(dst) {
		return false
	}
	return len(f.mt.Ports) == 0 || hasPorts && f.mt.MatchesPorts(sport, dport)
}

// matchNote applies the filter to a note's connection. Notes without one
// (fault changes) always pass.
func (f *Filter) matchNote(n *Note) bool {
	if n.Proto == "" {
		return true
	}
	proto := protoNumbers[n.Proto] // others: 0, which no proto filter selects
	hasPorts := proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP
	return f.matchFlow(proto, n.Src.Addr().AsSlice(), n.Dst.Addr().AsSlice(), hasPorts, n.Src.Port(), n.Dst.Port())
}

// keepsICMPErrors tells whether ICMP errors are matched by the packet they
// quote, not by their own headers.
func (f *Filter) keepsICMPErrors() bool {
	return len(f.mt.Ports) > 0 || f.proto == unix.IPPROTO_TCP || f.proto == unix.IPPROTO_UDP
}

// ipPacket returns the IPv4 or IPv6 packet in an Ethernet frame, after VLAN
// tags.
func ipPacket(frame []byte) (v6 bool, ip []byte, ok bool) {
	if len(frame) < 14 {
		return false, nil, false
	}
	etype, off := binary.BigEndian.Uint16(frame[12:]), 14
	for etype == 0x8100 && len(frame) >= off+4 { // VLAN
		etype, off = binary.BigEndian.Uint16(frame[off+2:]), off+4
	}
	if etype != 0x0800 && etype != 0x86dd {
		return false, nil, false
	}
	return etype == 0x86dd, frame[off:], true
}

// parseIP returns the addresses, protocol and payload of an IPv4 or IPv6
// packet. IPv6 extension headers are not followed: proto is then the first
// next header. l4 is nil if the IPv4 header is cut short.
func parseIP(v6 bool, ip []byte) (src, dst net.IP, proto uint8, l4 []byte, ok bool) {
	if v6 {
		if len(ip) < 40 {
			return nil, nil, 0, nil, false
		}
		return net.IP(ip[8:24]), net.IP(ip[24:40]), ip[6], ip[40:], true
	}
	if len(ip) < 20 {
		return nil, nil, 0, nil, false
	}
	if ihl := int(ip[0]&0x0f) * 4; ihl >= 20 && len(ip) >= ihl {
		l4 = ip[ihl:]
	}
	return net.IP(ip[12:16]), net.IP(ip[16:20]), ip[9], l4, true
}

// icmpErrorQuote returns the original packet quoted by an ICMP error
// (destination unreachable, time exceeded, parameter problem and, for
// ICMPv6, packet too big), or nil for other packets.
func icmpErrorQuote(v6 bool, proto uint8, l4 []byte) []byte {
	if len(l4) < 8 {
		return nil
	}
	switch t := l4[0]; {
	case !v6 && proto == unix.IPPROTO_ICMP && (t == 3 || t == 11 || t == 12),
		v6 && proto == unix.IPPROTO_ICMPV6 && t >= 1 && t <= 4:
		return l4[8:]
	}
	return nil
}
