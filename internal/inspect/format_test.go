package inspect

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/pcapng"
	"github.com/tsaarni/teletap/internal/pods"
)

func TestEpbFlags(t *testing.T) {
	for _, tc := range []struct {
		pkttype uint8
		want    uint32
	}{
		{unix.PACKET_HOST, 1 | 1<<2},
		{unix.PACKET_BROADCAST, 1 | 3<<2},
		{unix.PACKET_MULTICAST, 1 | 2<<2},
		{unix.PACKET_OTHERHOST, 1 | 4<<2},
		{unix.PACKET_OUTGOING, 2},
		{99, 1},
	} {
		if got := epbFlags(tc.pkttype); got != tc.want {
			t.Errorf("pkttype %d: %#x, want %#x", tc.pkttype, got, tc.want)
		}
	}
}

func TestWithVLAN(t *testing.T) {
	frame := func() []byte {
		buf := make([]byte, vlanRoom+16)
		f := buf[vlanRoom:]
		copy(f, bytes.Repeat([]byte{1}, 6))
		copy(f[6:], bytes.Repeat([]byte{2}, 6))
		binary.BigEndian.PutUint16(f[12:], 0x0800)
		f[14], f[15] = 0xaa, 0xbb
		return buf
	}
	tagged := func(tpid uint16) []byte {
		b := append(bytes.Repeat([]byte{1}, 6), bytes.Repeat([]byte{2}, 6)...)
		b = binary.BigEndian.AppendUint16(b, tpid)
		b = binary.BigEndian.AppendUint16(b, 0x0064)
		return append(b, 0x08, 0x00, 0xaa, 0xbb)
	}
	untagged := frame()[vlanRoom:]

	for _, tc := range []struct {
		name string
		aux  *unix.TpacketAuxdata
		want []byte
		orig int
	}{
		{"no auxdata", nil, untagged, 100},
		{"tci without VLAN_VALID", &unix.TpacketAuxdata{Vlan_tci: 100}, untagged, 100},
		{"valid, default TPID", &unix.TpacketAuxdata{
			Status: unix.TP_STATUS_VLAN_VALID, Vlan_tci: 100, Vlan_tpid: 0x88a8,
		}, tagged(0x8100), 104},
		{"valid, TPID valid", &unix.TpacketAuxdata{
			Status:   unix.TP_STATUS_VLAN_VALID | unix.TP_STATUS_VLAN_TPID_VALID,
			Vlan_tci: 100, Vlan_tpid: 0x88a8,
		}, tagged(0x88a8), 104},
		{"VLAN 0 is still a tag", &unix.TpacketAuxdata{Status: unix.TP_STATUS_VLAN_VALID},
			append(append(append([]byte{}, tagged(0x8100)[:14]...), 0, 0), untagged[12:]...), 104},
	} {
		got, orig := withVLAN(frame(), 16, 100, tc.aux)
		if !bytes.Equal(got, tc.want) || orig != tc.orig {
			t.Errorf("%s: % x (orig %d), want % x (orig %d)", tc.name, got, orig, tc.want, tc.orig)
		}
	}
	buf := frame()
	got, orig := withVLAN(buf, 10, 10, &unix.TpacketAuxdata{Status: unix.TP_STATUS_VLAN_VALID})
	if len(got) != 10 || orig != 10 {
		t.Errorf("short frame: %d bytes, orig %d", len(got), orig)
	}
}

func cmsg(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, typ
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

func TestParseControl(t *testing.T) {
	want := time.Unix(1<<32, 123456789)
	tsp := unix.NsecToTimespec(want.UnixNano())
	aux := unix.TpacketAuxdata{Status: unix.TP_STATUS_VLAN_VALID, Vlan_tci: 7}
	oob := append(
		cmsg(unix.SOL_SOCKET, unix.SCM_TIMESTAMPNS, unsafe.Slice((*byte)(unsafe.Pointer(&tsp)), unsafe.Sizeof(tsp))),
		cmsg(unix.SOL_PACKET, unix.PACKET_AUXDATA, unsafe.Slice((*byte)(unsafe.Pointer(&aux)), unsafe.Sizeof(aux)))...)
	ts, got := parseControl(oob)
	if !ts.Equal(want) {
		t.Errorf("time %v, want %v", ts, want)
	}
	if got == nil || *got != aux {
		t.Errorf("auxdata %+v, want %+v", got, aux)
	}
	if ts, got := parseControl(nil); !ts.IsZero() || got != nil {
		t.Errorf("no control messages: %v %+v", ts, got)
	}
}

func TestFilterExpr(t *testing.T) {
	_, n24, _ := net.ParseCIDR("10.244.1.0/24")
	_, h4, _ := net.ParseCIDR("10.244.2.7/32")
	_, h6, _ := net.ParseCIDR("fd00::7/128")
	for _, tc := range []struct {
		mt    pods.Match
		proto string
		want  string
	}{
		{pods.Match{}, "", ""},
		{pods.Match{}, "icmp6", "icmp6"},
		{pods.Match{Ports: []uint16{80}}, "", "(port 80)"},
		{pods.Match{Nets: []*net.IPNet{n24}, Ports: []uint16{80}}, "tcp", "tcp and (net 10.244.1.0/24) and (port 80)"},
		{pods.Match{Nets: []*net.IPNet{h4, h6}, Ports: []uint16{53, 5353}}, "udp",
			"udp and (host 10.244.2.7 or host fd00::7) and (port 53 or port 5353)"},
	} {
		f, err := NewFilter(tc.mt, tc.proto)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.expr(); got != tc.want {
			t.Errorf("%v %q: %q, want %q", tc.mt, tc.proto, got, tc.want)
		}
	}
}

func TestEncoders(t *testing.T) {
	pod := &pods.Pod{Namespace: "demo", Name: "server", IPs: []string{"10.244.1.5"}, HostVeth: "veth1"}
	_, a4, _ := net.ParseCIDR("10.244.1.5/24")
	a4.IP = net.ParseIP("10.244.1.5")
	c := &Capture{pod: pod, ifc: Interface{Name: "eth0", MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, Addrs: []*net.IPNet{a4}}}
	f, _ := NewFilter(pods.Match{Ports: []uint16{80}}, "tcp")
	c.ifc.MTU, c.ifc.Offloads = 1500, []string{"tso", "tx-csum"}
	p := packet{ts: time.Unix(1, 2500), data: make([]byte, 60), origLen: 1514, pkttype: unix.PACKET_OUTGOING, drops: 3}
	o := StreamOptions{Snaplen: 128, Node: "worker", Version: "v1", Request: "pod=demo/server",
		Annotators: []Annotator{{
			Start: func() []string { return []string{"fault slow: netem delay 100ms; egress"} },
			End:   func() []string { return []string{"fault slow: no change"} },
			StartNotes: func() []Note {
				return []Note{{Time: time.Unix(1, 0), Message: "fault slow active", Proto: "udp"}, {Message: "fault slow at start"}}
			},
			EndNotes: func() []Note { return []Note{{Time: time.Unix(2, 0), Message: "fault slow counters"}} },
		}}}

	var b bytes.Buffer
	o.Format = FormatPcap
	enc := newEncoder(&b, c, f, o)
	enc.begin()
	enc.packet(&p)
	if b.Len() != 24+16+60 || binary.LittleEndian.Uint32(b.Bytes()[16:]) != 128 {
		t.Errorf("pcap: %d bytes, header % x", b.Len(), b.Bytes()[:24])
	}
	if usec := binary.LittleEndian.Uint32(b.Bytes()[28:]); usec != 2 {
		t.Errorf("pcap: %d µs, want 2", usec)
	}

	b.Reset()
	o.Format = FormatPcapng
	enc = newEncoder(&b, c, f, o)
	enc.begin()
	enc.packet(&p)
	enc.end(&streamStats{start: time.Unix(1, 0)}, "count")
	out := b.Bytes()
	shbLen := binary.LittleEndian.Uint32(out[4:])
	idb := out[shbLen:]
	if binary.LittleEndian.Uint32(idb) != 1 || binary.LittleEndian.Uint32(idb[12:]) != 128 {
		t.Errorf("pcapng: IDB % x", idb[:16])
	}
	if !bytes.Contains(out, []byte("TELETAP_EVENT_NAME=capture.stop\nTELETAP_STOP_REASON=count\n")) ||
		!bytes.Contains(out, []byte("MESSAGE=capture stopped: count\n")) ||
		!bytes.Contains(out, []byte("TELETAP_STOP_SUMMARY=fault slow: no change\n")) {
		t.Error("pcapng: no capture.stop entry")
	}
	for _, s := range []string{"node worker", "Linux " + KernelRelease(), "teletap v1", "request: pod=demo/server",
		"pod demo/server; IPs 10.244.1.5; host veth veth1", "demo/server on worker",
		"\x00tcp and (port 80)", "veth peer veth1", "ICMP errors", "fault slow: netem delay 100ms; egress",
		"mtu 1500; offloads: tso tx-csum", "clock ", "capture stopped: count", "fault slow: no change"} {
		if !bytes.Contains(out, []byte(s)) {
			t.Errorf("pcapng: no %q", s)
		}
	}
	if !bytes.Contains(out, []byte{10, 244, 1, 5, 255, 255, 255, 0}) {
		t.Error("pcapng: no if_IPv4addr 10.244.1.5/255.255.255.0")
	}
	nrb := idb[binary.LittleEndian.Uint32(idb[4:]):]
	if binary.LittleEndian.Uint32(nrb) != 4 || !bytes.Contains(nrb, []byte("\x0a\xf4\x01\x05server.demo.pod\x00")) {
		t.Errorf("pcapng: NRB after the IDB % x", nrb[:40])
	}
	sje := nrb[binary.LittleEndian.Uint32(nrb[4:]):]
	if binary.LittleEndian.Uint32(sje) != 9 || !bytes.Contains(sje, []byte("MESSAGE=fault slow at start\n")) {
		t.Errorf("pcapng: start note after the NRB % x", sje[:40])
	}
	if bytes.Contains(out, []byte("fault slow active")) {
		t.Error("pcapng: start note not matching the filter written")
	}
	epb := sje[binary.LittleEndian.Uint32(sje[4:]):]
	if end, stop := bytes.Index(epb, []byte("MESSAGE=fault slow counters\n")), bytes.Index(epb, []byte("capture stopped")); end < 0 || end > stop {
		t.Errorf("pcapng: end note at %d, final statistics at %d", end, stop)
	}
	flags := pcapng.Uint32(pcapng.EpbFlags, pcapng.FlagOutbound)
	opt := append(binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, flags.Code), 4), flags.Value...)
	if binary.LittleEndian.Uint32(epb) != 6 || !bytes.Contains(epb, opt) {
		t.Errorf("pcapng: EPB % x", epb)
	}
	dropOpt := []byte{4, 0, 8, 0, 3, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.Contains(epb[:binary.LittleEndian.Uint32(epb[4:])], dropOpt) {
		t.Errorf("pcapng: no epb_dropcount in EPB % x", epb)
	}
}
