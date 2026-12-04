package inspect

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"teletap/internal/pods"
)

// Hand-built frames: Ethernet + IP + L4, no checksums (match ignores them).

func eth(etype uint16, payload []byte) []byte {
	b := make([]byte, 14, 14+len(payload))
	binary.BigEndian.PutUint16(b[12:], etype)
	return append(b, payload...)
}

func ipv4(proto uint8, src, dst string, opts int, l4 []byte) []byte {
	ihl := 20 + opts
	b := make([]byte, ihl, ihl+len(l4))
	b[0] = 0x40 | byte(ihl/4)
	b[9] = proto
	copy(b[12:], net.ParseIP(src).To4())
	copy(b[16:], net.ParseIP(dst).To4())
	return append(b, l4...)
}

func ipv6(next uint8, src, dst string, l4 []byte) []byte {
	b := make([]byte, 40, 40+len(l4))
	b[0] = 0x60
	b[6] = next
	copy(b[8:], net.ParseIP(src).To16())
	copy(b[24:], net.ParseIP(dst).To16())
	return append(b, l4...)
}

// ports returns an 8-byte TCP/UDP header prefix with these ports.
func ports(sport, dport uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	return b
}

func icmp(typ, code byte, quote []byte) []byte {
	return append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, quote...)
}

const (
	tcp   = 6
	udp   = 17
	icmp4 = 1
	icmp6 = 58
)

func v4(p []byte) []byte { return eth(0x0800, p) }
func v6(p []byte) []byte { return eth(0x86dd, p) }

func newFilter(t *testing.T, peers []string, ps []uint16, proto string) *Filter {
	t.Helper()
	mt := pods.Match{Ports: ps}
	for _, p := range peers {
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			t.Fatal(err)
		}
		mt.Nets = append(mt.Nets, n)
	}
	f, err := NewFilter(mt, proto)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFilterMatch(t *testing.T) {
	// Pod 10.0.0.1 sent UDP/53 (or /123) to 10.0.0.2; node 10.0.0.254 reports.
	udp53 := ipv4(udp, "10.0.0.1", "10.0.0.2", 0, ports(40000, 53))
	udp123 := ipv4(udp, "10.0.0.1", "10.0.0.2", 0, ports(40000, 123))
	tcp80v6 := ipv6(tcp, "fd00::1", "fd00::2", ports(40000, 80))
	unreach := func(q []byte) []byte {
		return v4(ipv4(icmp4, "10.0.0.254", "10.0.0.1", 0, icmp(3, 3, q)))
	}
	tooBig := func(q []byte) []byte {
		return v6(ipv6(icmp6, "fd00::fe", "fd00::1", icmp(2, 0, q)))
	}

	tests := []struct {
		name  string
		peers []string
		ports []uint16
		proto string
		pkt   []byte
		want  bool
	}{
		{"no filter keeps anything", nil, nil, "", v4(ipv4(icmp4, "1.1.1.1", "2.2.2.2", 0, icmp(8, 0, nil))), true},
		{"udp port match", nil, []uint16{53}, "", v4(udp53), true},
		{"udp port mismatch", nil, []uint16{80}, "", v4(udp53), false},
		{"tcp v6 port match", nil, []uint16{80}, "tcp", v6(tcp80v6), true},
		{"proto mismatch", nil, []uint16{53}, "tcp", v4(udp53), false},
		{"peer match", []string{"10.0.0.2/32"}, nil, "", v4(udp53), true},
		{"peer mismatch", []string{"10.9.9.9/32"}, nil, "", v4(udp53), false},

		{"icmp4 unreach quoting udp/53 kept", nil, []uint16{53}, "", unreach(udp53), true},
		{"icmp4 unreach quoting udp/123 dropped", nil, []uint16{53}, "", unreach(udp123), false},
		{"icmp4 time exceeded kept", nil, []uint16{53}, "",
			v4(ipv4(icmp4, "10.0.0.254", "10.0.0.1", 0, icmp(11, 0, udp53))), true},
		{"icmp4 parameter problem kept", nil, []uint16{53}, "",
			v4(ipv4(icmp4, "10.0.0.254", "10.0.0.1", 0, icmp(12, 0, udp53))), true},
		{"icmp4 quote with ip options", nil, []uint16{53}, "",
			unreach(ipv4(udp, "10.0.0.1", "10.0.0.2", 8, ports(40000, 53))), true},
		{"icmp4 quote proto udp, filter tcp", nil, nil, "tcp", unreach(udp53), false},
		{"icmp4 quote proto udp, filter udp", nil, nil, "udp", unreach(udp53), true},
		{"icmp6 too big quoting tcp/80 kept", nil, []uint16{80}, "", tooBig(tcp80v6), true},
		{"icmp6 too big quoting tcp/80, wrong port", nil, []uint16{443}, "", tooBig(tcp80v6), false},
		{"icmp6 unreach kept", nil, []uint16{80}, "tcp",
			v6(ipv6(icmp6, "fd00::fe", "fd00::1", icmp(1, 4, tcp80v6))), true},
		{"icmp6 quote with extension header dropped", nil, []uint16{80}, "",
			tooBig(ipv6(0, "fd00::1", "fd00::2", ports(40000, 80))), false},

		{"peers on embedded dst", []string{"10.0.0.2/32"}, []uint16{53}, "", unreach(udp53), true},
		{"peers not on outer reporter", []string{"10.0.0.254/32"}, []uint16{53}, "", unreach(udp53), false},
		{"peers on embedded v6", []string{"fd00::2/128"}, []uint16{80}, "", tooBig(tcp80v6), true},
		{"peers mismatch embedded v6", []string{"fd00::fe/128"}, []uint16{80}, "", tooBig(tcp80v6), false},

		{"truncated quote (no L4) dropped", nil, []uint16{53}, "", unreach(udp53[:20]), false},
		{"truncated quote (2 bytes L4) dropped", nil, []uint16{53}, "", unreach(udp53[:22]), false},
		{"truncated quote (short IP header) dropped", nil, []uint16{53}, "", unreach(udp53[:12]), false},
		{"truncated v6 quote dropped", nil, []uint16{80}, "", tooBig(tcp80v6[:30]), false},
		{"truncated quote, proto udp dropped", nil, nil, "udp", unreach(udp53[:20]), false},

		{"echo request dropped with ports", nil, []uint16{53}, "",
			v4(ipv4(icmp4, "10.0.0.1", "10.0.0.2", 0, icmp(8, 0, udp53))), false},
		{"echo reply dropped with ports", nil, []uint16{53}, "",
			v4(ipv4(icmp4, "10.0.0.2", "10.0.0.1", 0, icmp(0, 0, udp53))), false},
		{"icmp6 echo request dropped with ports", nil, []uint16{80}, "",
			v6(ipv6(icmp6, "fd00::1", "fd00::2", icmp(128, 0, tcp80v6))), false},

		{"proto icmp keeps echo", nil, nil, "icmp",
			v4(ipv4(icmp4, "10.0.0.1", "10.0.0.2", 0, icmp(8, 0, nil))), true},
		{"proto icmp keeps unreach by outer", []string{"10.0.0.254/32"}, nil, "icmp", unreach(udp123), true},
		{"proto icmp6 keeps too big", nil, nil, "icmp6", tooBig(tcp80v6), true},
		{"peers only: unreach by outer addr", []string{"10.0.0.254/32"}, nil, "", unreach(udp53), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFilter(t, tt.peers, tt.ports, tt.proto)
			if got := f.match(tt.pkt); got != tt.want {
				t.Errorf("match = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFilterNote(t *testing.T) {
	ap := netip.MustParseAddrPort
	conn := Note{Proto: "tcp", Src: ap("10.0.0.1:40000"), Dst: ap("10.0.0.2:80")}
	v6conn := Note{Proto: "tcp", Src: ap("[fd00::1]:80"), Dst: ap("[fd00::2]:5000")}
	noDst := Note{Proto: "tcp", Src: ap("10.0.0.1:40000")} // e.g. not connected yet
	udpConn := Note{Proto: "udp", Src: ap("10.0.0.1:53"), Dst: ap("10.0.0.2:40000")}
	sctp := Note{Proto: "sctp", Src: ap("10.0.0.1:80"), Dst: ap("10.0.0.2:80")}
	faultChange := Note{Message: "fault slow installed"}

	tests := []struct {
		name  string
		peers []string
		ports []uint16
		proto string
		n     Note
		want  bool
	}{
		{"no filter", nil, nil, "", conn, true},
		{"no filter, no flow", nil, nil, "", faultChange, true},
		{"no flow always kept", []string{"10.9.9.9/32"}, []uint16{1}, "udp", faultChange, true},
		{"port match (dst)", nil, []uint16{80}, "", conn, true},
		{"port match (src)", nil, []uint16{40000}, "", conn, true},
		{"port mismatch", nil, []uint16{443}, "", conn, false},
		{"proto match", nil, nil, "tcp", conn, true},
		{"proto mismatch", nil, nil, "udp", conn, false},
		{"udp port match", nil, []uint16{53}, "udp", udpConn, true},
		{"peer match", []string{"10.0.0.2/32"}, nil, "", conn, true},
		{"peer match own end", []string{"10.0.0.0/24"}, nil, "", conn, true},
		{"peer mismatch", []string{"10.9.9.9/32"}, nil, "", conn, false},
		{"peer v6 match", []string{"fd00::2/128"}, []uint16{80}, "tcp", v6conn, true},
		{"peer v6 mismatch", []string{"fd00::9/128"}, nil, "", v6conn, false},
		{"unknown dst, peer on src", []string{"10.0.0.1/32"}, nil, "", noDst, true},
		{"unknown dst, other peer", []string{"10.0.0.2/32"}, nil, "", noDst, false},
		{"other proto, no filter", nil, nil, "", sctp, true},
		{"other proto, ports: no ports known", nil, []uint16{80}, "", sctp, false},
		{"other proto, proto filter", nil, nil, "tcp", sctp, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFilter(t, tt.peers, tt.ports, tt.proto)
			if got := f.matchNote(&tt.n); got != tt.want {
				t.Errorf("matchNote = %v, want %v", got, tt.want)
			}
		})
	}
}
