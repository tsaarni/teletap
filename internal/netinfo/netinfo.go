// Package netinfo has the types and names shared by teletap's JSON output:
// addresses, TCP states and IP protocols.
package netinfo

import (
	"net"
	"net/netip"
	"strconv"
)

// Addr is an IP address with an optional port (0 = none).
type Addr struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port,omitempty"`
}

// NewAddr returns the address of ip and port, or nil if ip is nil.
func NewAddr(ip net.IP, port uint16) *Addr {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return &Addr{IP: ip.String(), Port: port}
}

// AddrFrom converts a netip address and port.
func AddrFrom(a netip.Addr, port uint16) Addr {
	return Addr{IP: a.Unmap().String(), Port: port}
}

// Flow is the source and destination of a connection or packet.
type Flow struct {
	Src Addr `json:"src"`
	Dst Addr `json:"dst"`
}

// TCPStates are the kernel's TCP state names (include/net/tcp_states.h).
var TCPStates = map[uint8]string{
	1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2", 6: "TIME_WAIT",
	7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}

// ProtoName names an IP protocol number.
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
