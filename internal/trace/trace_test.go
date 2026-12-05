package trace

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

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

func TestDecode(t *testing.T) {
	tr := &Tracer{pods: map[uint32]string{7: "demo/a"}, reasons: map[uint32]string{2: "NO_SOCKET"},
		bootTime: time.Unix(100, 0).UTC()}
	v4 := func(a string) (b [16]uint8) {
		copy(b[:], netip.MustParseAddr(a).AsSlice())
		return b
	}
	for _, tc := range []struct {
		raw  traceEvent
		want string
	}{
		{traceEvent{Netns: 7, Type: 1, OldState: 2, NewState: 1, DurationNs: 1_500_000, Family: 2, Proto: 6,
			Saddr: v4("10.0.0.1"), Daddr: v4("10.0.0.2"), Sport: 40000, Dport: 80},
			`{"time":"1970-01-01T00:01:40Z","pod":"demo/a","event_name":"tcp.connect","network_transport":"tcp",` +
				`"source_address":"10.0.0.1","source_port":40000,"destination_address":"10.0.0.2","destination_port":80,` +
				`"community_id":"1:3k1SoWXs/FltHw2aBCgUTgbDQF4=","tcp_state":"ESTABLISHED","duration_ms":1.5}`},
		{traceEvent{Netns: 7, Type: 5, Reason: 2, NewState: -1, Family: 2, Proto: 6,
			Saddr: v4("10.0.0.2"), Daddr: v4("10.0.0.1"), Sport: 80},
			`{"time":"1970-01-01T00:01:40Z","pod":"demo/a","event_name":"skb.drop","network_transport":"tcp",` +
				`"source_address":"10.0.0.2","source_port":80,"destination_address":"10.0.0.1","drop_reason":"NO_SOCKET"}`},
		{traceEvent{Netns: 7, Type: 5, Reason: 9, NewState: -1},
			`{"time":"1970-01-01T00:01:40Z","pod":"demo/a","event_name":"skb.drop","drop_reason":"9"}`},
	} {
		b, _ := json.Marshal(tr.decode(&tc.raw))
		if string(b) != tc.want {
			t.Errorf("got  %s\nwant %s", b, tc.want)
		}
	}
}
