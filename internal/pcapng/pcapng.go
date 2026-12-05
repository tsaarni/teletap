// Package pcapng writes pcapng files (draft-ietf-opsawg-pcapng) as a stream:
// one section, little-endian, nanosecond timestamps.
package pcapng

import (
	"encoding/binary"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Block types.
const (
	blockSHB = 0x0A0D0D0A
	blockIDB = 0x00000001
	blockNRB = 0x00000004
	blockEPB = 0x00000006
	blockISB = 0x00000005
	blockSJE = 0x00000009 // systemd Journal Export Block
	blockDSB = 0x0000000A // Decryption Secrets Block
)

// SecretsTLSKeyLog is the Decryption Secrets Block type of TLS key log
// (SSLKEYLOGFILE) lines.
const SecretsTLSKeyLog = 0x544c534b

// Option codes. Codes are per block type, so they overlap.
const (
	OptEndOfOpt = 0
	OptComment  = 1

	ShbHardware = 2
	ShbOS       = 3
	ShbUserAppl = 4

	IfName        = 2
	IfDescription = 3
	IfIPv4Addr    = 4 // address + netmask, 8 bytes
	IfIPv6Addr    = 5 // address + prefix length, 17 bytes
	IfMACAddr     = 6
	IfTsresol     = 9
	IfFilter      = 11 // filter type byte, then the filter
	IfOS          = 12
	IfHardware    = 15

	EpbFlags     = 2 // uint32, see Flag* and Recv*
	EpbDropCount = 4 // uint64

	IsbStartTime    = 2 // timestamp, see Timestamp
	IsbEndTime      = 3 // timestamp
	IsbIfRecv       = 4 // uint64
	IsbIfDrop       = 5 // uint64
	IsbFilterAccept = 6 // uint64
	IsbOSDrop       = 7 // uint64
	IsbUsrDeliv     = 8 // uint64
)

// epb_flags bits 0-1: direction; bits 2-4: reception type.
const (
	FlagInbound  = 1
	FlagOutbound = 2

	RecvUnicast     = 1 << 2
	RecvMulticast   = 2 << 2
	RecvBroadcast   = 3 << 2
	RecvPromiscuous = 4 << 2
)

// LinkTypeEthernet is LINKTYPE_ETHERNET.
const LinkTypeEthernet = 1

// Option is one block option. Value is written as is and padded to 32 bits.
type Option struct {
	Code  uint16
	Value []byte
}

func String(code uint16, s string) Option { return Option{code, []byte(s)} }

func Comment(s string) Option { return String(OptComment, s) }

func Uint32(code uint16, v uint32) Option {
	return Option{code, binary.LittleEndian.AppendUint32(nil, v)}
}

func Uint64(code uint16, v uint64) Option {
	return Option{code, binary.LittleEndian.AppendUint64(nil, v)}
}

// Timestamp is a time option (isb_starttime, isb_endtime) in nanoseconds,
// as two 32-bit words like the EPB timestamp. Nanoseconds assume the
// interface's if_tsresol 9, which Interface adds.
func Timestamp(code uint16, ts time.Time) Option {
	return Option{code, appendTimestamp(nil, ts)}
}

// Writer writes blocks to w, each with a single Write.
type Writer struct {
	w      io.Writer
	buf    []byte
	ifaces int
}

func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// SectionHeader starts the section. Its length is unknown (-1), as it's a
// stream.
func (w *Writer) SectionHeader(opts ...Option) error {
	b := w.start(blockSHB)
	b = binary.LittleEndian.AppendUint32(b, 0x1A2B3C4D) // byte-order magic
	b = binary.LittleEndian.AppendUint16(b, 1)          // major
	b = binary.LittleEndian.AppendUint16(b, 0)          // minor
	b = binary.LittleEndian.AppendUint64(b, ^uint64(0)) // section length
	return w.finish(b, opts)
}

// Interface describes an interface and returns its ID for Packet. if_tsresol
// 9 (nanoseconds) is added to opts, as Packet writes nanoseconds.
func (w *Writer) Interface(linkType uint16, snaplen uint32, opts ...Option) (int, error) {
	b := w.start(blockIDB)
	b = binary.LittleEndian.AppendUint16(b, linkType)
	b = binary.LittleEndian.AppendUint16(b, 0) // reserved
	b = binary.LittleEndian.AppendUint32(b, snaplen)
	opts = append(opts, Option{IfTsresol, []byte{9}})
	if err := w.finish(b, opts); err != nil {
		return 0, err
	}
	w.ifaces++
	return w.ifaces - 1, nil
}

// Packet writes an Enhanced Packet Block: data as captured, origLen as on
// the wire.
func (w *Writer) Packet(ifc int, ts time.Time, data []byte, origLen int, opts ...Option) error {
	b := w.start(blockEPB)
	b = binary.LittleEndian.AppendUint32(b, uint32(ifc))
	b = appendTimestamp(b, ts)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	b = binary.LittleEndian.AppendUint32(b, uint32(origLen))
	b = pad(append(b, data...))
	return w.finish(b, opts)
}

// NameRecord maps an address to a name.
type NameRecord struct {
	Addr netip.Addr
	Name string
}

// Name resolution record types.
const (
	nrbRecordEnd  = 0
	nrbRecordIPv4 = 1
	nrbRecordIPv6 = 2
)

// Names writes a Name Resolution Block: one record per address (IPv4 or
// IPv6; IPv4-mapped IPv6 as IPv4), each with its null-terminated name, then
// nrb_record_end. Invalid addresses are skipped.
func (w *Writer) Names(records ...NameRecord) error {
	b := w.start(blockNRB)
	for _, r := range records {
		a := r.Addr.Unmap()
		typ := uint16(nrbRecordIPv4)
		switch {
		case a.Is6():
			typ = nrbRecordIPv6
		case !a.Is4():
			continue
		}
		v := append(a.AsSlice(), r.Name...)
		v = append(v[:min(len(v), 0xfffe)], 0) // the length is 16 bits
		b = binary.LittleEndian.AppendUint16(b, typ)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
		b = pad(append(b, v...))
	}
	b = binary.LittleEndian.AppendUint32(b, nrbRecordEnd) // type 0, length 0
	return w.finish(b, nil)
}

// Stats writes an Interface Statistics Block for interface ifc, taken at ts.
func (w *Writer) Stats(ifc int, ts time.Time, opts ...Option) error {
	b := w.start(blockISB)
	b = binary.LittleEndian.AppendUint32(b, uint32(ifc))
	b = appendTimestamp(b, ts)
	return w.finish(b, opts)
}

// Field is one systemd journal field. Names are upper case letters, digits
// and underscores, e.g. MESSAGE.
type Field struct {
	Name, Value string
}

// Journal writes a systemd Journal Export Block: one journal entry in the
// journal export format, __REALTIME_TIMESTAMP (ts in microseconds) first,
// then fields. A value with a newline is written in the binary form (name,
// newline, 64-bit length, value). The block has no interface: Wireshark
// shows it as a frame in the packet list, tools that read packets only skip
// it.
func (w *Writer) Journal(ts time.Time, fields ...Field) error {
	b := w.start(blockSJE)
	b = append(b, "__REALTIME_TIMESTAMP="...)
	b = strconv.AppendInt(b, ts.UnixMicro(), 10)
	b = append(b, '\n')
	for _, f := range fields {
		if strings.Contains(f.Value, "\n") {
			b = append(b, f.Name+"\n"...)
			b = binary.LittleEndian.AppendUint64(b, uint64(len(f.Value)))
		} else {
			b = append(b, f.Name+"="...)
		}
		b = append(b, f.Value+"\n"...)
	}
	return w.finish(pad(b), nil)
}

// Secrets writes a Decryption Secrets Block: secrets of type typ, e.g. TLS
// key log lines (SecretsTLSKeyLog). Readers use them for the packets after
// the block.
func (w *Writer) Secrets(typ uint32, data []byte) error {
	b := w.start(blockDSB)
	b = binary.LittleEndian.AppendUint32(b, typ)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	return w.finish(pad(append(b, data...)), nil)
}

// appendTimestamp appends ts in nanoseconds as two 32-bit words, high then
// low, each in section byte order (not one little-endian uint64).
func appendTimestamp(b []byte, ts time.Time) []byte {
	ns := uint64(ts.UnixNano())
	b = binary.LittleEndian.AppendUint32(b, uint32(ns>>32))
	return binary.LittleEndian.AppendUint32(b, uint32(ns))
}

// start begins a block in the reused buffer, with a placeholder length.
func (w *Writer) start(typ uint32) []byte {
	b := binary.LittleEndian.AppendUint32(w.buf[:0], typ)
	return binary.LittleEndian.AppendUint32(b, 0)
}

// finish appends the options and the trailing length, patches the leading
// length and writes the block.
func (w *Writer) finish(b []byte, opts []Option) error {
	b = appendOptions(b, opts)
	n := uint32(len(b) + 4)
	b = binary.LittleEndian.AppendUint32(b, n)
	binary.LittleEndian.PutUint32(b[4:], n)
	w.buf = b
	_, err := w.w.Write(b)
	return err
}

// appendOptions appends opts, each padded to 32 bits, then opt_endofopt.
// No options: nothing at all.
func appendOptions(b []byte, opts []Option) []byte {
	if len(opts) == 0 {
		return b
	}
	for _, o := range opts {
		v := o.Value[:min(len(o.Value), 0xffff)] // the length is 16 bits
		b = binary.LittleEndian.AppendUint16(b, o.Code)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
		b = pad(append(b, v...))
	}
	return binary.LittleEndian.AppendUint32(b, OptEndOfOpt) // code 0, length 0
}

func pad(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
