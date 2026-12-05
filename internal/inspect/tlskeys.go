package inspect

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxHandshakes = 1 << 16 // client randoms remembered per capture
	maxUnmatched  = 1 << 12 // client randoms of key log lines kept until their ClientHello
	maxKeyLogs    = 64      // key log files open per capture
	maxKeyPIDs    = 1 << 12 // processes whose key log file is remembered
	maxKeyLogLine = 1024    // longer lines are skipped
	keyLogTail    = 4 << 20 // bytes read of a key log file when opened: its end
	keyLogRead    = 1 << 20 // bytes read of a key log file per packet, at most

	keyFollow     = 5 * time.Second       // how long a handshake's flow is followed for its keys
	keyFlowWait   = 50 * time.Millisecond // waiting for a flow's handshake keys, at most
	keyWaitBudget = time.Second           // waiting per capture, at most at once ...
	keyWaitShare  = 10                    // ... refilled by 1/keyWaitShare of the time passing
	keyPoll       = time.Millisecond
)

// tlsKeysNote tells what the TLS keys in the capture are.
const tlsKeysNote = "TLS keys: this capture contains TLS session keys (Decryption Secrets Blocks, " +
	"TLS key log) for the TLS handshakes in it, taken from the SSLKEYLOGFILE of the pod's processes " +
	"owning the sockets: treat the file as secret. Wireshark decrypts with them without setup. Not " +
	"decrypted: connections whose handshake is not in the capture, processes without SSLKEYLOGFILE " +
	"(or with a relative path), sockets whose owner is unknown."

// clientRandom identifies a TLS handshake, and its lines in key logs.
type clientRandom [32]byte

// Key log labels as bits: those telling whether a handshake's keys are all
// there.
const (
	labelClientRandom = 1 << iota // TLS 1.2: the master secret
	labelClientHS                 // TLS 1.3 handshake and application traffic secrets
	labelServerHS
	labelClient0
	labelServer0

	tls13All = labelClientHS | labelServerHS | labelClient0 | labelServer0
)

var keyLabels = map[string]uint8{
	"CLIENT_RANDOM":                   labelClientRandom,
	"CLIENT_HANDSHAKE_TRAFFIC_SECRET": labelClientHS,
	"SERVER_HANDSHAKE_TRAFFIC_SECRET": labelServerHS,
	"CLIENT_TRAFFIC_SECRET_0":         labelClient0,
	"SERVER_TRAFFIC_SECRET_0":         labelServer0,
}

// handshake is a TLS handshake seen in the capture.
type handshake struct {
	labels uint8 // of the key log lines written
	late   bool  // an encrypted packet was written before all its keys
}

// complete tells whether all the handshake's keys are there: TLS 1.2's
// master secret or TLS 1.3's handshake and application traffic secrets.
func (h *handshake) complete() bool {
	return h.labels&labelClientRandom != 0 || h.labels&tls13All == tls13All
}

// tlsFlow is a TCP flow followed for its handshake's keys.
type tlsFlow struct {
	hs     *handshake
	log    *keyLog
	start  time.Time
	waited time.Duration
}

type devIno struct{ dev, ino uint64 }

// tlsKeys adds the TLS key log lines of the handshakes in the capture. Only
// the writer uses it.
type tlsKeys struct {
	owner      func(proto uint8, local, remote netip.AddrPort) (Process, bool)
	proc       string // /proc
	handshakes map[clientRandom]*handshake
	flows      map[flowKey]*tlsFlow
	unmatched  map[clientRandom][]byte // key log lines read before their ClientHello was
	unmatchedQ []clientRandom          // unmatched in the order added, to drop the oldest
	pids       map[int]*keyLog         // nil: no key log
	logs       map[devIno]*keyLog
	buf        []byte
	pending    []byte // lines for the next DSB
	budget     time.Duration
	budgetAt   time.Time
	noOwner    int // handshakes whose socket owner is unknown
	noKeyLog   int // ... whose process has no key log file
}

// TLSKeys adds the TLS keys of the handshakes in the capture as Decryption
// Secrets Blocks: for each ClientHello, it opens the SSLKEYLOGFILE of the
// pod's process owning the flow's socket (owner) and writes the key log
// lines with its client random before the packets that need them. Lines of
// other handshakes are not written.
//
// A TLS 1.3 client writes its handshake secrets after it reads the
// ServerHello, a TLS 1.2 server its master secret after the client's key
// exchange: after the packet carrying them, often encrypted records too, is
// captured. So before an encrypted record of a flow still without its
// handshake keys the writer polls the key log for them, for at most
// keyFlowWait per flow and keyWaitBudget per capture, refilled over time.
func TLSKeys(owner func(proto uint8, local, remote netip.AddrPort) (Process, bool)) Annotator {
	return newTLSKeys(owner, "/proc").annotator()
}

func newTLSKeys(owner func(proto uint8, local, remote netip.AddrPort) (Process, bool), proc string) *tlsKeys {
	return &tlsKeys{
		owner: owner, proc: proc,
		handshakes: map[clientRandom]*handshake{},
		flows:      map[flowKey]*tlsFlow{},
		unmatched:  map[clientRandom][]byte{},
		pids:       map[int]*keyLog{},
		logs:       map[devIno]*keyLog{},
		buf:        make([]byte, 64<<10),
		budget:     keyWaitBudget,
		budgetAt:   time.Now(),
	}
}

func (t *tlsKeys) annotator() Annotator {
	return Annotator{
		Start:   func() []string { return []string{tlsKeysNote} },
		Secrets: t.secrets,
		End:     func() []string { return []string{t.summary()} },
		Close:   t.close,
	}
}

// secrets returns the key log lines to write before a TCP packet of flow f
// with payload.
func (t *tlsKeys) secrets(f Flow, payload []byte) []byte {
	key := newFlowKey(f.Proto, f.Src, f.Dst)
	if r, ok := clientHelloRandom(payload); ok {
		t.hello(key, f, r)
	} else if fl := t.flows[key]; fl != nil {
		t.follow(key, fl, payload)
	}
	out := t.pending
	t.pending = nil
	return out
}

// hello starts following the handshake with client random r on flow f.
func (t *tlsKeys) hello(key flowKey, f Flow, r clientRandom) {
	if t.handshakes[r] != nil || len(t.handshakes) >= maxHandshakes {
		return // a retransmission, or too many
	}
	h := &handshake{}
	t.handshakes[r] = h
	if lines, ok := t.unmatched[r]; ok {
		delete(t.unmatched, r)
		for l := range bytes.Lines(lines) {
			t.line(bytes.TrimSuffix(l, []byte("\n")))
		}
	}
	local, remote := f.Dst, f.Src // the pod's end, as in its process comments
	if f.Out {
		local, remote = f.Src, f.Dst
	}
	p, ok := t.owner(f.Proto, local, remote)
	if !ok {
		t.noOwner++
		return
	}
	k := t.keyLogOf(p.PID)
	if k == nil {
		t.noKeyLog++
		return
	}
	t.read(k)
	if !h.complete() && len(t.flows) < maxFlows {
		t.flows[key] = &tlsFlow{hs: h, log: k, start: time.Now()}
	}
}

// follow reads the flow's key log before a packet after its ClientHello, and
// waits for all the handshake's keys before an encrypted one. Not only the
// TLS 1.3 handshake secrets: Wireshark derives the application keys when it
// reads the Finished message, which a TLS 1.3 client receives in the same
// flight as the ServerHello, before it has logged the traffic secrets.
func (t *tlsKeys) follow(key flowKey, fl *tlsFlow, payload []byte) {
	t.read(fl.log)
	if !fl.hs.complete() && encrypted(payload) {
		t.wait(fl)
		if !fl.hs.complete() {
			fl.hs.late = true
		}
	}
	if fl.hs.complete() || time.Since(fl.start) > keyFollow {
		delete(t.flows, key)
	}
}

// wait polls fl's key log until all its handshake's keys are there, within
// the flow's and the capture's waiting budgets.
func (t *tlsKeys) wait(fl *tlsFlow) {
	start := time.Now()
	t.budget = min(keyWaitBudget, t.budget+start.Sub(t.budgetAt)/keyWaitShare)
	t.budgetAt = start
	limit := min(keyFlowWait-fl.waited, t.budget)
	for !fl.hs.complete() && time.Since(start) < limit {
		time.Sleep(keyPoll)
		t.read(fl.log)
	}
	d := time.Since(start)
	fl.waited += d
	t.budget -= d
}

// read handles the lines appended to k since the last read.
func (t *tlsKeys) read(k *keyLog) {
	if err := k.read(t.buf, t.line); err != nil {
		slog.Debug("capture: key log read failed", "file", k.f.Name(), "err", err)
	}
}

// line adds a key log line to the next DSB if its handshake is in the
// capture, or else keeps it for a while: the writer may not have reached the
// ClientHello yet.
func (t *tlsKeys) line(l []byte) {
	label, r, line, ok := keyLogLine(l)
	if !ok {
		return
	}
	if h := t.handshakes[r]; h != nil {
		h.labels |= label
		t.pending = append(t.pending, line...)
		return
	}
	lines, ok := t.unmatched[r]
	if !ok {
		if len(t.unmatchedQ) >= maxUnmatched {
			delete(t.unmatched, t.unmatchedQ[0])
			t.unmatchedQ = t.unmatchedQ[1:]
		}
		t.unmatchedQ = append(t.unmatchedQ, r)
	}
	if len(lines) < 8*maxKeyLogLine {
		t.unmatched[r] = append(lines, line...)
	}
}

// keyLogOf returns the key log file of process pid, opened at its first use,
// or nil if it has none.
func (t *tlsKeys) keyLogOf(pid int) *keyLog {
	if k, ok := t.pids[pid]; ok {
		return k
	}
	k, err := t.openKeyLog(pid)
	if err != nil {
		slog.Debug("capture: no TLS key log", "pid", pid, "err", err)
	}
	if len(t.pids) < maxKeyPIDs {
		t.pids[pid] = k
	}
	return k
}

// openKeyLog opens the file named by SSLKEYLOGFILE in the environment of
// process pid, in the process's root. A file already open (another process
// or the same one) is shared.
func (t *tlsKeys) openKeyLog(pid int) (*keyLog, error) {
	env, err := os.ReadFile(fmt.Sprintf("%s/%d/environ", t.proc, pid))
	if err != nil {
		return nil, err
	}
	path := keyLogPath(env)
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("SSLKEYLOGFILE %q not an absolute path", path)
	}
	if len(t.logs) >= maxKeyLogs {
		return nil, fmt.Errorf("over %d key log files", maxKeyLogs)
	}
	f, err := openInRoot(fmt.Sprintf("%s/%d/root", t.proc, pid), path)
	if err != nil {
		return nil, err
	}
	var st *syscall.Stat_t
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		st, _ = fi.Sys().(*syscall.Stat_t)
	}
	if st == nil {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	id := devIno{uint64(st.Dev), st.Ino}
	if k := t.logs[id]; k != nil {
		f.Close()
		return k, nil
	}
	k := newKeyLog(f)
	t.logs[id] = k
	return k, nil
}

// summary tells how many handshakes got keys, and why the others didn't.
func (t *tlsKeys) summary() string {
	withKeys, late := 0, 0
	for _, h := range t.handshakes {
		if h.labels != 0 {
			withKeys++
			if h.late {
				late++
			}
		}
	}
	s := fmt.Sprintf("tls keys: %d handshakes seen, %d with keys", len(t.handshakes), withKeys)
	if late > 0 {
		s += fmt.Sprintf(" (%d written after encrypted packets, which may not decrypt)", late)
	}
	if t.noOwner > 0 {
		s += fmt.Sprintf("; %d with the socket owner unknown", t.noOwner)
	}
	if t.noKeyLog > 0 {
		s += fmt.Sprintf("; %d of processes without SSLKEYLOGFILE (or unreadable)", t.noKeyLog)
	}
	if n := len(t.handshakes) - withKeys - t.noOwner - t.noKeyLog; n > 0 {
		s += fmt.Sprintf("; %d not in the key log", n)
	}
	return s + fmt.Sprintf("; %d key log files read", len(t.logs))
}

func (t *tlsKeys) close() {
	for _, k := range t.logs {
		k.f.Close()
	}
}

// clientHelloRandom returns the client random of a TLS ClientHello starting
// a TCP payload: a handshake record (22, version 3.x) whose first message is
// a ClientHello (1).
func clientHelloRandom(p []byte) (clientRandom, bool) {
	var r clientRandom
	if len(p) < 11+32 || p[0] != 22 || p[1] != 3 || p[5] != 1 {
		return r, false
	}
	copy(r[:], p[11:])
	return r, true
}

// encrypted tells whether a TCP payload starting with TLS records holds an
// encrypted one: application data (23; TLS 1.3 encrypts handshake messages
// as such too) or a record after change cipher spec (20; TLS 1.2's
// Finished). A payload not starting with a record header continues an
// earlier record: not counted.
func encrypted(p []byte) bool {
	ccs := false
	for len(p) >= 5 && p[0] >= 20 && p[0] <= 23 && p[1] == 3 {
		if p[0] == 23 || ccs {
			return true
		}
		ccs = p[0] == 20
		p = p[min(len(p), 5+int(binary.BigEndian.Uint16(p[3:]))):]
	}
	return false
}

// keyLogLine parses a key log line, "LABEL <client random> <secret>" in hex,
// and returns it rewritten with single spaces and a newline.
func keyLogLine(l []byte) (label uint8, r clientRandom, line []byte, ok bool) {
	f := bytes.Fields(l)
	if len(f) != 3 || len(f[0]) == 0 || f[0][0] == '#' || len(f[1]) != 2*len(r) || len(f[2])%2 != 0 {
		return 0, r, nil, false
	}
	for _, c := range f[0] {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return 0, r, nil, false
		}
	}
	if _, err := hex.Decode(r[:], f[1]); err != nil {
		return 0, r, nil, false
	}
	if _, err := hex.DecodeString(string(f[2])); err != nil {
		return 0, r, nil, false
	}
	line = append(bytes.Join(f, []byte(" ")), '\n')
	return keyLabels[string(f[0])], r, line, true
}

// keyLogPath returns SSLKEYLOGFILE from a process's environment
// (/proc/<pid>/environ: NUL-terminated NAME=value), or "".
func keyLogPath(environ []byte) string {
	for v := range bytes.SplitSeq(environ, []byte{0}) {
		if path, ok := bytes.CutPrefix(v, []byte("SSLKEYLOGFILE=")); ok {
			return string(path)
		}
	}
	return ""
}

// openInRoot opens path for reading as a process with root directory root
// (/proc/<pid>/root) sees it: symlinks resolve inside root. A FIFO doesn't
// block the open.
func openInRoot(root, path string) (*os.File, error) {
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	defer unix.Close(dir)
	fd, err := unix.Openat2(dir, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, &os.PathError{Op: "openat2", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// keyLog is an open key log file, read as it grows.
type keyLog struct {
	f       *os.File
	partial []byte // the last line read, not complete yet
	skip    bool   // drop the current line: it started before the read or is too long
}

// newKeyLog reads f from its last keyLogTail bytes on, from a line start.
func newKeyLog(f *os.File) *keyLog {
	k := &keyLog{f: f}
	if fi, err := f.Stat(); err == nil && fi.Size() > keyLogTail {
		if _, err := f.Seek(fi.Size()-keyLogTail, io.SeekStart); err == nil {
			k.skip = true
		}
	}
	return k
}

// read calls line with each complete line, without its newline, appended
// since the last read, up to keyLogRead bytes: what is there, without
// waiting. buf is the read buffer.
func (k *keyLog) read(buf []byte, line func([]byte)) error {
	for total := 0; total < keyLogRead; {
		n, err := k.f.Read(buf)
		total += n
		k.lines(buf[:n], line)
		if err == io.EOF || n == 0 {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (k *keyLog) lines(b []byte, line func([]byte)) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if !k.skip {
				k.partial = append(k.partial, b...)
			}
			if len(k.partial) > maxKeyLogLine {
				k.partial, k.skip = k.partial[:0], true
			}
			return
		}
		if !k.skip {
			l := b[:i]
			if len(k.partial) > 0 {
				k.partial = append(k.partial, l...)
				l = k.partial
			}
			if len(l) <= maxKeyLogLine {
				line(l)
			}
		}
		k.partial, k.skip = k.partial[:0], false
		b = b[i+1:]
	}
}
