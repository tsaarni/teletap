package inspect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"teletap/internal/netns"
	"teletap/internal/pods"
)

const snaplen = 65535

// Capture is an AF_PACKET socket on one pod's eth0, opened in the pod's netns.
// Egress is seen after the netem qdiscs.
type Capture struct {
	fd  int
	pod string
}

// OpenCapture starts capturing on the pod's eth0.
func OpenCapture(pod *pods.Pod) (*Capture, error) {
	pid := pod.PID
	if pod.HostNetwork {
		pid = 0
	}
	fd, err := openPacketSocket(pid, "eth0")
	if err != nil {
		return nil, err
	}
	return &Capture{fd: fd, pod: pod.Ref()}, nil
}

func (c *Capture) Close() { unix.Close(c.fd) }

// Stream writes a pcap of the packets matching f to w until ctx is done or
// count packets (0 = unlimited) were written. flush, if not nil, is called
// after each packet.
func (c *Capture) Stream(
	ctx context.Context, w io.Writer, flush func(), f *Filter, count int,
) error {
	if _, err := w.Write(pcapHeader(snaplen)); err != nil {
		return err
	}
	if flush != nil {
		flush()
	}
	buf := make([]byte, 256*1024)
	rec := make([]byte, 16)
	n, matched := 0, 0
	defer func() { slog.Info("capture ended", "pod", c.pod, "seen", n, "written", matched) }()
	for ctx.Err() == nil && (count == 0 || matched < count) {
		// MSG_TRUNC returns the original length even if larger than buf.
		size, _, err := unix.Recvfrom(c.fd, buf, unix.MSG_TRUNC)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue // read timeout: re-check ctx
			}
			return fmt.Errorf("recvfrom: %w", err)
		}
		n++
		caplen := min(size, len(buf), snaplen)
		if !f.match(buf[:min(size, len(buf))]) {
			continue
		}
		matched++
		now := time.Now()
		binary.LittleEndian.PutUint32(rec[0:], uint32(now.Unix()))
		binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:], uint32(caplen))
		binary.LittleEndian.PutUint32(rec[12:], uint32(size))
		if _, err := w.Write(rec); err != nil {
			return nil // client went away
		}
		if _, err := w.Write(buf[:caplen]); err != nil {
			return nil
		}
		if flush != nil {
			flush()
		}
	}
	return nil
}

// openPacketSocket opens a raw AF_PACKET socket bound to iface in the netns
// of pid. The socket keeps capturing in that netns after we switch back.
func openPacketSocket(pid int, iface string) (int, error) {
	proto := int(htons(unix.ETH_P_ALL))
	fd := -1
	err := netns.Do(pid, func() error {
		ifc, err := net.InterfaceByName(iface)
		if err != nil {
			return err
		}
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			return fmt.Errorf("socket: %w", err)
		}
		return unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index})
	})
	if err != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return -1, err
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	tv := unix.NsecToTimeval(int64(250 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return fd, nil
}

func pcapHeader(snaplen int) []byte {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4) // microsecond timestamps
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], uint32(snaplen))
	binary.LittleEndian.PutUint32(h[20:], 1) // LINKTYPE_ETHERNET
	return h
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Filter keeps packets by peer address, port and protocol.
type Filter struct {
	mt    pods.Match // peers (either address) and ports (either port)
	proto uint8      // 0 = any
}

// NewFilter keeps packets with an address in mt.Nets (either end), a port in
// mt.Ports (either end) and the protocol (tcp, udp, icmp, icmp6 or empty).
func NewFilter(mt pods.Match, proto string) (*Filter, error) {
	f := &Filter{mt: mt}
	switch proto {
	case "tcp":
		f.proto = unix.IPPROTO_TCP
	case "udp":
		f.proto = unix.IPPROTO_UDP
	case "icmp":
		f.proto = unix.IPPROTO_ICMP
	case "icmp6":
		f.proto = unix.IPPROTO_ICMPV6
	case "":
	default:
		return nil, fmt.Errorf("invalid proto %q", proto)
	}
	return f, nil
}

func (f *Filter) match(pkt []byte) bool {
	if len(f.mt.Nets) == 0 && len(f.mt.Ports) == 0 && f.proto == 0 {
		return true
	}
	if len(pkt) < 14 {
		return false
	}
	etype, off := binary.BigEndian.Uint16(pkt[12:]), 14
	for etype == 0x8100 && len(pkt) >= off+4 { // VLAN
		etype, off = binary.BigEndian.Uint16(pkt[off+2:]), off+4
	}
	if etype != 0x0800 && etype != 0x86dd {
		return false
	}
	v6 := etype == 0x86dd
	src, dst, proto, l4, ok := parseIP(v6, pkt[off:])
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
	if f.proto != 0 && proto != f.proto {
		return false
	}
	if !f.mt.MatchesAddr(src) && !f.mt.MatchesAddr(dst) {
		return false
	}
	if len(f.mt.Ports) > 0 {
		if (proto != unix.IPPROTO_TCP && proto != unix.IPPROTO_UDP) || len(l4) < 4 {
			return false
		}
		sport, dport := binary.BigEndian.Uint16(l4[0:]), binary.BigEndian.Uint16(l4[2:])
		if !f.mt.MatchesPorts(sport, dport) {
			return false
		}
	}
	return true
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
