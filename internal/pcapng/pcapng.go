// Package pcapng writes pcapng files: packets, interfaces, name resolution, TLS secrets and systemd journal entries.
package pcapng

import (
	"encoding/binary"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	blockSHB = 0x0A0D0D0A
	blockIDB = 0x00000001
	blockNRB = 0x00000004
	blockEPB = 0x00000006
	blockISB = 0x00000005
	blockSJE = 0x00000009
	blockDSB = 0x0000000A
)

const SecretsTLSKeyLog = 0x544c534b

const (
	OptEndOfOpt = 0
	OptComment  = 1

	ShbHardware = 2
	ShbOS       = 3
	ShbUserAppl = 4

	IfName        = 2
	IfDescription = 3
	IfIPv4Addr    = 4
	IfIPv6Addr    = 5
	IfMACAddr     = 6
	IfTsresol     = 9
	IfFilter      = 11
	IfOS          = 12
	IfHardware    = 15

	EpbFlags     = 2
	EpbDropCount = 4

	IsbStartTime    = 2
	IsbEndTime      = 3
	IsbIfRecv       = 4
	IsbIfDrop       = 5
	IsbFilterAccept = 6
	IsbOSDrop       = 7
	IsbUsrDeliv     = 8
)

const (
	FlagInbound  = 1
	FlagOutbound = 2

	RecvUnicast     = 1 << 2
	RecvMulticast   = 2 << 2
	RecvBroadcast   = 3 << 2
	RecvPromiscuous = 4 << 2
)

const LinkTypeEthernet = 1

// Option is a pcapng block option.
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

func Timestamp(code uint16, ts time.Time) Option {
	return Option{code, appendTimestamp(nil, ts)}
}

// Writer writes pcapng blocks to an io.Writer. It is not safe for concurrent use.
type Writer struct {
	w      io.Writer
	buf    []byte
	ifaces int
}

func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// SectionHeader starts the file. Write it before any other block.
func (w *Writer) SectionHeader(opts ...Option) error {
	b := w.start(blockSHB)
	b = binary.LittleEndian.AppendUint32(b, 0x1A2B3C4D)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint64(b, ^uint64(0))
	return w.finish(b, opts)
}

// Interface writes an interface description block with nanosecond timestamps and returns the interface index for Packet.
func (w *Writer) Interface(linkType uint16, snaplen uint32, opts ...Option) (int, error) {
	b := w.start(blockIDB)
	b = binary.LittleEndian.AppendUint16(b, linkType)
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint32(b, snaplen)
	opts = append(opts, Option{IfTsresol, []byte{9}})
	if err := w.finish(b, opts); err != nil {
		return 0, err
	}
	w.ifaces++
	return w.ifaces - 1, nil
}

// Packet writes an enhanced packet block for interface ifc. origLen is the length on the wire before truncation.
func (w *Writer) Packet(ifc int, ts time.Time, data []byte, origLen int, opts ...Option) error {
	b := w.start(blockEPB)
	b = binary.LittleEndian.AppendUint32(b, uint32(ifc))
	b = appendTimestamp(b, ts)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	b = binary.LittleEndian.AppendUint32(b, uint32(origLen))
	b = pad(append(b, data...))
	return w.finish(b, opts)
}

// NameRecord maps an IP address to a host name.
type NameRecord struct {
	Addr netip.Addr
	Name string
}

const (
	nrbRecordEnd  = 0
	nrbRecordIPv4 = 1
	nrbRecordIPv6 = 2
)

// Names writes a name resolution block. Addresses that are not IPv4 or IPv6 are skipped.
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
		v = append(v[:min(len(v), 0xfffe)], 0)
		b = binary.LittleEndian.AppendUint16(b, typ)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
		b = pad(append(b, v...))
	}
	b = binary.LittleEndian.AppendUint32(b, nrbRecordEnd)
	return w.finish(b, nil)
}

func (w *Writer) Stats(ifc int, ts time.Time, opts ...Option) error {
	b := w.start(blockISB)
	b = binary.LittleEndian.AppendUint32(b, uint32(ifc))
	b = appendTimestamp(b, ts)
	return w.finish(b, opts)
}

// Field is a name and value in a journal entry.
type Field struct {
	Name, Value string
}

// Journal writes a systemd journal export entry block.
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

// Secrets writes a decryption secrets block of the given type, for example SecretsTLSKeyLog.
func (w *Writer) Secrets(typ uint32, data []byte) error {
	b := w.start(blockDSB)
	b = binary.LittleEndian.AppendUint32(b, typ)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	return w.finish(pad(append(b, data...)), nil)
}

func appendTimestamp(b []byte, ts time.Time) []byte {
	ns := uint64(ts.UnixNano())
	b = binary.LittleEndian.AppendUint32(b, uint32(ns>>32))
	return binary.LittleEndian.AppendUint32(b, uint32(ns))
}

func (w *Writer) start(typ uint32) []byte {
	b := binary.LittleEndian.AppendUint32(w.buf[:0], typ)
	return binary.LittleEndian.AppendUint32(b, 0)
}

func (w *Writer) finish(b []byte, opts []Option) error {
	b = appendOptions(b, opts)
	n := uint32(len(b) + 4)
	b = binary.LittleEndian.AppendUint32(b, n)
	binary.LittleEndian.PutUint32(b[4:], n)
	w.buf = b
	_, err := w.w.Write(b)
	return err
}

func appendOptions(b []byte, opts []Option) []byte {
	if len(opts) == 0 {
		return b
	}
	for _, o := range opts {
		v := o.Value[:min(len(o.Value), 0xffff)]
		b = binary.LittleEndian.AppendUint16(b, o.Code)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v)))
		b = pad(append(b, v...))
	}
	return binary.LittleEndian.AppendUint32(b, OptEndOfOpt)
}

func pad(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
