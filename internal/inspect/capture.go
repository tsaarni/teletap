// Package inspect reads live state of pod networks: packet captures, sockets, conntrack entries and kernel counters.
package inspect

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/netns"
	"github.com/tsaarni/teletap/internal/pcapng"
	"github.com/tsaarni/teletap/internal/pods"
)

// Capture is an open packet socket on a pod's eth0. Close it when done.
type Capture struct {
	fd     int
	pod    *pods.Pod
	pid    int
	ifc    Interface
	RcvBuf int
}

// Interface describes the captured interface.
type Interface struct {
	Name     string
	MAC      net.HardwareAddr
	Addrs    []*net.IPNet
	MTU      int
	Offloads []string
}

// OpenCapture opens a packet socket in the pod's network namespace.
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

// Format is the capture file format.
type Format string

const (
	FormatPcapng Format = "pcapng"
	FormatPcap   Format = "pcap"
)

// ParseFormat parses a format name. The empty string means pcapng.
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

const MaxSnaplen = 65535

// StreamOptions sets the format and limits of a capture stream, and the annotators that add comments and secrets.
type StreamOptions struct {
	Format                 Format
	Snaplen                int
	Count                  int
	Node, Version, Request string
	Annotators             []Annotator
}

// Note is an event written into a capture at Time. Proto, Src and Dst tie it to a flow.
type Note struct {
	Time     time.Time
	Message  string
	Fields   []pcapng.Field
	Proto    string
	Src, Dst netip.AddrPort
}

type packet struct {
	ts      time.Time
	data    []byte
	origLen int
	pkttype uint8
	drops   uint64
}

const vlanRoom = 4

func (c *Capture) socketStats() (packets, drops uint32, err error) {
	st, err := unix.GetsockoptTpacketStats(c.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0, 0, err
	}
	return st.Packets, st.Drops, nil
}

func (c *Capture) read(buf, oob []byte, snaplen int) (packet, error) {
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
	p.data = p.data[:min(len(p.data), snaplen)]
	return p, nil
}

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

func decodeStruct[T any](b []byte) (T, bool) {
	var v T
	size := int(unsafe.Sizeof(v))
	if len(b) < size {
		return v, false
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&v)), size), b)
	return v, true
}

func withVLAN(buf []byte, caplen, origLen int, aux *unix.TpacketAuxdata) ([]byte, int) {
	frame := buf[vlanRoom : vlanRoom+caplen]
	if aux == nil || aux.Status&unix.TP_STATUS_VLAN_VALID == 0 || caplen < 12 {
		return frame, origLen
	}
	tpid := uint16(0x8100)
	if aux.Status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
		tpid = aux.Vlan_tpid
	}
	copy(buf[0:12], frame[0:12])
	binary.BigEndian.PutUint16(buf[12:], tpid)
	binary.BigEndian.PutUint16(buf[14:], aux.Vlan_tci)
	return buf[:vlanRoom+caplen], origLen + 4
}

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
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBuffer) != nil {
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBuffer)
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
	unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1)
	tv := unix.NsecToTimeval(int64(readTimeout))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return fd, info, nil
}

const (
	socketBuffer = 8 << 20
	readTimeout  = 250 * time.Millisecond
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func offloads(fd int, iface string) []string {
	var out []string
	for _, o := range []struct {
		cmd  uint32
		name string
	}{
		{unix.ETHTOOL_GTSO, "tso"}, {unix.ETHTOOL_GGSO, "gso"},
		{unix.ETHTOOL_GGRO, "gro"}, {unix.ETHTOOL_GTXCSUM, "tx-csum"},
	} {
		val := struct{ cmd, data uint32 }{cmd: o.cmd}
		var ifr struct {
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
		out = []string{}
	}
	return out
}

// Filter selects packets by remote address, port and protocol.
type Filter struct {
	mt    pods.Match
	proto uint8
}

// NewFilter returns a Filter for mt and proto (tcp, udp, icmp, icmp6, or "" for any). ICMP errors match by the packet they quote.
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
	if len(f.mt.Ports) > 0 || f.proto == unix.IPPROTO_TCP || f.proto == unix.IPPROTO_UDP {
		if q := icmpErrorQuote(v6, proto, l4); q != nil {
			if src, dst, proto, l4, ok = parseIP(v6, q); !ok || len(l4) < 4 {
				return false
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

func (f *Filter) matchFlow(proto uint8, src, dst net.IP, hasPorts bool, sport, dport uint16) bool {
	if f.proto != 0 && proto != f.proto {
		return false
	}
	if !f.mt.MatchesAddr(src) && !f.mt.MatchesAddr(dst) {
		return false
	}
	return len(f.mt.Ports) == 0 || hasPorts && f.mt.MatchesPorts(sport, dport)
}

func (f *Filter) matchNote(n *Note) bool {
	if n.Proto == "" {
		return true
	}
	proto := protoNumbers[n.Proto]
	hasPorts := proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP
	return f.matchFlow(proto, n.Src.Addr().AsSlice(), n.Dst.Addr().AsSlice(), hasPorts, n.Src.Port(), n.Dst.Port())
}

func (f *Filter) keepsICMPErrors() bool {
	return len(f.mt.Ports) > 0 || f.proto == unix.IPPROTO_TCP || f.proto == unix.IPPROTO_UDP
}

func ipPacket(frame []byte) (v6 bool, ip []byte, ok bool) {
	if len(frame) < 14 {
		return false, nil, false
	}
	etype, off := binary.BigEndian.Uint16(frame[12:]), 14
	for etype == 0x8100 && len(frame) >= off+4 {
		etype, off = binary.BigEndian.Uint16(frame[off+2:]), off+4
	}
	if etype != 0x0800 && etype != 0x86dd {
		return false, nil, false
	}
	return etype == 0x86dd, frame[off:], true
}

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
