// Package netinfo has the address and protocol types shared by the inspection and trace packages.
package netinfo

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
)

// Addr is an IP address with an optional port, in JSON form.
type Addr struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port,omitempty"`
}

// NewAddr returns an Addr for ip, or nil if ip is nil. IPv4-mapped IPv6 addresses are shown as IPv4.
func NewAddr(ip net.IP, port uint16) *Addr {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return &Addr{IP: ip.String(), Port: port}
}

// AddrPort parses a. It returns the zero AddrPort if a is nil or its IP does not parse.
func (a *Addr) AddrPort() netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	ip, err := netip.ParseAddr(a.IP)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), a.Port)
}

func AddrFrom(a netip.Addr, port uint16) Addr {
	return Addr{IP: a.Unmap().String(), Port: port}
}

// Flow is a source and destination address pair.
type Flow struct {
	Src Addr `json:"src"`
	Dst Addr `json:"dst"`
}

var TCPStates = map[uint8]string{
	1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2", 6: "TIME_WAIT",
	7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}

// ProtoName returns the name of an IP protocol number, or the number itself if unknown.
func ProtoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmp6"
	case 132:
		return "sctp"
	}
	return strconv.Itoa(int(p))
}

// CommunityID returns the Community ID flow hash (v1, seed 0) of a TCP or UDP flow, equal in both
// directions, or "" for other protocols, unspecified addresses or port 0.
func CommunityID(proto string, src, dst netip.AddrPort) string {
	var num byte
	switch proto {
	case "tcp":
		num = 6
	case "udp":
		num = 17
	default:
		return ""
	}
	src, dst = netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	for _, a := range []netip.AddrPort{src, dst} {
		if !a.IsValid() || a.Addr().IsUnspecified() || a.Port() == 0 {
			return ""
		}
	}
	if src.Addr().Is4() != dst.Addr().Is4() {
		return ""
	}
	if src.Compare(dst) > 0 {
		src, dst = dst, src
	}
	b := []byte{0, 0}
	b = append(b, src.Addr().AsSlice()...)
	b = append(b, dst.Addr().AsSlice()...)
	b = append(b, num, 0)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	sum := sha1.Sum(b)
	return "1:" + base64.StdEncoding.EncodeToString(sum[:])
}
