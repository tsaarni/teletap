package netinfo

import (
	"net/netip"
	"testing"
)

func TestCommunityID(t *testing.T) {
	ap := netip.MustParseAddrPort
	// Wanted values are from tshark 5.0.0 with the communityid protocol enabled.
	for _, tc := range []struct {
		proto, src, dst, want string
	}{
		{"tcp", "10.244.1.5:40000", "10.96.0.20:80", "1:Kp5pzE17H0P5Gyz8IPUchZf1KAU="},
		{"tcp", "10.96.0.20:80", "10.244.1.5:40000", "1:Kp5pzE17H0P5Gyz8IPUchZf1KAU="},
		{"tcp", "128.232.110.120:34855", "66.35.250.204:80", "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
		{"tcp", "[fd00::1]:80", "[fd00::2]:5000", "1:P8rC/OhoM9wI549ouPldUnZ5UzM="},
		{"tcp", "[::ffff:10.244.1.5]:40000", "10.96.0.20:80", "1:Kp5pzE17H0P5Gyz8IPUchZf1KAU="},
		{"udp", "10.244.1.10:5353", "10.96.0.10:53", "1:YLJCzUGubmHHvceupXuwgr2cDgI="},
		{"icmp", "10.0.0.1:1", "10.0.0.2:1", ""},
		{"tcp", "10.0.0.1:0", "10.0.0.2:80", ""},
		{"tcp", "0.0.0.0:80", "10.0.0.2:80", ""},
		{"tcp", "10.0.0.1:80", "[fd00::2]:80", ""},
	} {
		if got := CommunityID(tc.proto, ap(tc.src), ap(tc.dst)); got != tc.want {
			t.Errorf("%s %s %s: %q, want %q", tc.proto, tc.src, tc.dst, got, tc.want)
		}
	}
	if got := CommunityID("tcp", netip.AddrPort{}, ap("10.0.0.2:80")); got != "" {
		t.Errorf("missing source: %q", got)
	}
}
