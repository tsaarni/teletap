package pcapng

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// unhex decodes hex with spaces, newlines and // comments, for readable
// golden bytes.
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	var h strings.Builder
	for line := range strings.Lines(s) {
		line, _, _ = strings.Cut(line, "//")
		h.WriteString(strings.Join(strings.Fields(line), ""))
	}
	b, err := hex.DecodeString(h.String())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func check(t *testing.T, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", hex.Dump(got), hex.Dump(want))
	}
}

func TestSectionHeader(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).SectionHeader(String(ShbHardware, "node a")); err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), unhex(t, `
		0a0d0d0a 2c000000  // type, length 44
		4d3c2b1a 0100 0000  // byte order, version 1.0
		ffffffff ffffffff  // section length -1
		0200 0600 6e6f64652061 0000  // shb_hardware "node a", padded
		0000 0000  // opt_endofopt
		2c000000`))
}

func TestSectionHeaderNoOptions(t *testing.T) {
	var buf bytes.Buffer
	NewWriter(&buf).SectionHeader()
	check(t, buf.Bytes(), unhex(t, `
		0a0d0d0a 1c000000 4d3c2b1a 01000000 ffffffff ffffffff 1c000000`))
}

func TestInterface(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	id, err := w.Interface(LinkTypeEthernet, 65535, String(IfName, "eth0"))
	if err != nil || id != 0 {
		t.Fatalf("id %d, err %v", id, err)
	}
	check(t, buf.Bytes(), unhex(t, `
		01000000 28000000  // type, length 40
		0100 0000 ffff0000  // LINKTYPE_ETHERNET, reserved, snaplen
		0200 0400 65746830  // if_name "eth0", no padding needed
		0900 0100 09 000000  // if_tsresol 9
		0000 0000
		28000000`))
	if id, _ := w.Interface(LinkTypeEthernet, 128); id != 1 {
		t.Errorf("second interface id %d", id)
	}
}

func TestPacket(t *testing.T) {
	var buf bytes.Buffer
	// 0x1_0000_0002 ns: above 2^32, so the high word is 1.
	ts := time.Unix(0, 1<<32+2)
	err := NewWriter(&buf).Packet(0, ts, []byte{1, 2, 3, 4, 5}, 60,
		Uint32(EpbFlags, FlagInbound|RecvBroadcast))
	if err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), unhex(t, `
		06000000 34000000  // type, length 52
		00000000  // interface 0
		01000000 02000000  // timestamp high, low
		05000000 3c000000  // captured 5, original 60
		0102030405 000000  // data, padded
		0200 0400 0d000000  // epb_flags inbound|broadcast
		0000 0000
		34000000`))
}

func TestStats(t *testing.T) {
	var buf bytes.Buffer
	start, end := time.Unix(0, 1<<32+2), time.Unix(0, 2<<32+3)
	err := NewWriter(&buf).Stats(0, end,
		Timestamp(IsbStartTime, start), Timestamp(IsbEndTime, end),
		Uint64(IsbIfRecv, 1<<32+5), Uint64(IsbOSDrop, 7), Comment("count"))
	if err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), unhex(t, `
		05000000 58000000  // type, length 88
		00000000  // interface 0
		02000000 03000000  // timestamp high, low
		0200 0800 01000000 02000000  // isb_starttime high, low
		0300 0800 02000000 03000000  // isb_endtime
		0400 0800 0500000001000000  // isb_ifrecv, little-endian uint64
		0700 0800 0700000000000000  // isb_osdrop
		0100 0500 636f756e74 000000  // opt_comment "count", padded
		0000 0000
		58000000`))
}

func TestNames(t *testing.T) {
	var buf bytes.Buffer
	err := NewWriter(&buf).Names(
		NameRecord{netip.MustParseAddr("10.244.1.5"), "a.demo.pod"},
		NameRecord{netip.MustParseAddr("fd00::1"), "echo.demo.svc"},
		NameRecord{netip.MustParseAddr("::ffff:10.0.0.1"), "x.y.pod"}, // as IPv4
		NameRecord{Name: "skipped"},
	)
	if err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), unhex(t, `
		04000000 58000000  // type, length 88
		0100 0f00 0af40105 612e64656d6f2e706f6400 00  // ipv4 "a.demo.pod\0", padded
		0200 1e00 fd000000000000000000000000000001
		          6563686f2e64656d6f2e73766300 0000  // ipv6 "echo.demo.svc\0", padded
		0100 0c00 0a000001 782e792e706f6400  // ipv4 "x.y.pod\0"
		0000 0000  // nrb_record_end
		58000000`))
}

func TestNamesEmpty(t *testing.T) {
	var buf bytes.Buffer
	NewWriter(&buf).Names()
	check(t, buf.Bytes(), unhex(t, `04000000 10000000 00000000 10000000`))
}

func TestJournal(t *testing.T) {
	var buf bytes.Buffer
	err := NewWriter(&buf).Journal(time.UnixMicro(12).Add(999), // below 1 µs: cut
		Field{"MESSAGE", "hi"}, Field{"X", "a\nb"})
	if err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), unhex(t, `
		09000000 40000000  // type 9, length 64
		5f5f5245414c54494d455f54494d455354414d503d31320a  // __REALTIME_TIMESTAMP=12\n
		4d4553534147453d68690a  // MESSAGE=hi\n
		580a 0300000000000000 610a620a  // X\n, length 3, a\nb\n: binary form
		000000  // padding
		40000000`))
}

func TestSecrets(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).Secrets(SecretsTLSKeyLog, []byte("CLIENT_RANDOM a b\n")); err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), unhex(t, `
		0a000000 28000000  // type 10, length 40
		4b534c54 12000000  // TLSK, 18 bytes
		434c49454e545f52414e444f4d206120620a  // CLIENT_RANDOM a b\n
		0000  // padding
		28000000`))
}

func TestOptionPadding(t *testing.T) {
	for n := range 9 {
		b := appendOptions(nil, []Option{{1, bytes.Repeat([]byte{'x'}, n)}})
		want := 4 + (n+3)/4*4 + 4
		if len(b) != want {
			t.Errorf("value of %d bytes: %d bytes, want %d", n, len(b), want)
		}
		if got := binary.LittleEndian.Uint16(b[2:]); int(got) != n {
			t.Errorf("value of %d bytes: length field %d", n, got)
		}
	}
	if b := appendOptions(nil, nil); len(b) != 0 {
		t.Errorf("no options: %x, want nothing", b)
	}
}

// block is a block read back by readBlocks.
type block struct {
	typ  uint32
	body []byte // after the type and length, up to the options
	opts []Option
}

// readBlocks is a minimal little-endian pcapng reader for the block types
// the writer knows: it splits each into its fixed part and its options.
func readBlocks(t *testing.T, b []byte) []block {
	t.Helper()
	var blocks []block
	for len(b) > 0 {
		if len(b) < 12 {
			t.Fatalf("%d trailing bytes", len(b))
		}
		typ, n := binary.LittleEndian.Uint32(b), int(binary.LittleEndian.Uint32(b[4:]))
		if n%4 != 0 || n < 12 || n > len(b) || binary.LittleEndian.Uint32(b[n-4:]) != uint32(n) {
			t.Fatalf("block %#x: bad length %d", typ, n)
		}
		body := b[8 : n-4]
		var fixed int
		switch typ {
		case blockSHB:
			fixed = 16
		case blockIDB:
			fixed = 8
		case blockEPB:
			fixed = 20 + (int(binary.LittleEndian.Uint32(body[12:]))+3)/4*4
		case blockISB:
			fixed = 12
		default:
			t.Fatalf("unexpected block %#x", typ)
		}
		blk := block{typ: typ, body: body[:fixed]}
		for o := body[fixed:]; len(o) > 0; {
			code, l := binary.LittleEndian.Uint16(o), int(binary.LittleEndian.Uint16(o[2:]))
			if code == OptEndOfOpt {
				if len(o) != 4 {
					t.Fatalf("block %#x: %d bytes after opt_endofopt", typ, len(o)-4)
				}
				break
			}
			blk.opts = append(blk.opts, Option{code, o[4 : 4+l]})
			o = o[4+(l+3)/4*4:]
		}
		blocks = append(blocks, blk)
		b = b[n:]
	}
	return blocks
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	w.SectionHeader(Comment("request: pod=demo/a"), String(ShbOS, "Linux 6.8"))
	w.Interface(LinkTypeEthernet, 128, String(IfName, "eth0"),
		Option{IfFilter, append([]byte{0}, "tcp port 80"...)})
	ts := time.Date(2026, 12, 4, 10, 0, 0, 123456789, time.UTC)
	pkts := [][]byte{make([]byte, 60), make([]byte, 128), {}}
	for i, p := range pkts {
		w.Packet(0, ts.Add(time.Duration(i)), p, 1500, Uint32(EpbFlags, FlagOutbound))
	}

	w.Stats(0, ts.Add(time.Second), Timestamp(IsbStartTime, ts), Uint64(IsbUsrDeliv, 3))

	blocks := readBlocks(t, buf.Bytes())
	isb := blocks[len(blocks)-1]
	if isb.typ != blockISB || len(isb.opts) != 2 ||
		binary.LittleEndian.Uint64(isb.opts[1].Value) != 3 {
		t.Errorf("ISB %+v", isb)
	}
	blocks = blocks[:len(blocks)-1]
	if len(blocks) != 2+len(pkts) {
		t.Fatalf("%d blocks", len(blocks))
	}
	shb, idb := blocks[0], blocks[1]
	if shb.typ != blockSHB || len(shb.opts) != 2 || string(shb.opts[0].Value) != "request: pod=demo/a" {
		t.Errorf("SHB %+v", shb)
	}
	if idb.typ != blockIDB || binary.LittleEndian.Uint32(idb.body[4:]) != 128 {
		t.Errorf("IDB %+v", idb)
	}
	last := idb.opts[len(idb.opts)-1]
	if last.Code != IfTsresol || !bytes.Equal(last.Value, []byte{9}) {
		t.Errorf("IDB last option %+v, want if_tsresol 9", last)
	}
	for i, blk := range blocks[2:] {
		hi, lo := binary.LittleEndian.Uint32(blk.body[4:]), binary.LittleEndian.Uint32(blk.body[8:])
		got := time.Unix(0, int64(uint64(hi)<<32|uint64(lo)))
		if want := ts.Add(time.Duration(i)); !got.Equal(want) {
			t.Errorf("packet %d: time %v, want %v", i, got, want)
		}
		caplen := int(binary.LittleEndian.Uint32(blk.body[12:]))
		if caplen != len(pkts[i]) || binary.LittleEndian.Uint32(blk.body[16:]) != 1500 {
			t.Errorf("packet %d: lengths %x", i, blk.body[12:20])
		}
		if len(blk.opts) != 1 || binary.LittleEndian.Uint32(blk.opts[0].Value) != FlagOutbound {
			t.Errorf("packet %d: options %+v", i, blk.opts)
		}
	}
}

// writes counts Write calls.
type writes struct{ n int }

func (w *writes) Write(b []byte) (int, error) { w.n++; return len(b), nil }

func TestOneWritePerBlock(t *testing.T) {
	var c writes
	w := NewWriter(&c)
	w.SectionHeader(Comment("x"))
	w.Interface(LinkTypeEthernet, 65535)
	w.Packet(0, time.Now(), make([]byte, 100), 100)
	w.Stats(0, time.Now(), Uint64(IsbIfRecv, 1))
	w.Names(NameRecord{netip.MustParseAddr("10.0.0.1"), "a.b.pod"})
	w.Journal(time.Now(), Field{"MESSAGE", "x"})
	if c.n != 6 {
		t.Errorf("%d writes for 6 blocks", c.n)
	}
}
