package netinfo

import (
	"net"
	"net/netip"
	"strconv"
)

type Addr struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port,omitempty"`
}

func NewAddr(ip net.IP, port uint16) *Addr {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return &Addr{IP: ip.String(), Port: port}
}

func AddrFrom(a netip.Addr, port uint16) Addr {
	return Addr{IP: a.Unmap().String(), Port: port}
}

type Flow struct {
	Src Addr `json:"src"`
	Dst Addr `json:"dst"`
}

var TCPStates = map[uint8]string{
	1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2", 6: "TIME_WAIT",
	7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}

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
