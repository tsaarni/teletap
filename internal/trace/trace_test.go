package trace

import (
	"net/netip"
	"testing"
)

// TestOwnerKey: addresses as the BPF programs store them, IPv4 mapped, a
// zero remote all zeros.
func TestOwnerKey(t *testing.T) {
	k := ownerKey(7, 17, netip.MustParseAddrPort("10.244.1.10:5353"), netip.MustParseAddrPort("[fd00::a]:53"))
	want := traceOwnerKey{Netns: 7, Proto: 17, Lport: 5353, Rport: 53,
		Laddr: [16]uint8{10: 0xff, 11: 0xff, 12: 10, 13: 244, 14: 1, 15: 10},
		Raddr: [16]uint8{0: 0xfd, 15: 0xa}}
	if k != want {
		t.Errorf("got %+v\nwant %+v", k, want)
	}
	k = ownerKey(7, 6, netip.MustParseAddrPort("0.0.0.0:80"), netip.AddrPort{})
	if k.Raddr != [16]uint8{} || k.Rport != 0 || k.Laddr != [16]uint8{10: 0xff, 11: 0xff} {
		t.Errorf("bound: %+v", k)
	}
	if got := comm([16]int8{'c', 'u', 'r', 'l'}); got != "curl" {
		t.Errorf("comm %q", got)
	}
}
