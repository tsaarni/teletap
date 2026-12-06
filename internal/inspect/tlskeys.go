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
	maxHandshakes = 1 << 16
	maxUnmatched  = 1 << 12
	// maxUnmatchedLines is the key log lines kept per client random until its ClientHello: 5 labels
	// from each source, and some to spare.
	maxUnmatchedLines = 16
	maxKeyLogs        = 64
	maxKeyPIDs        = 1 << 12
	maxKeyLogLine     = 1024
	keyLogTail        = 4 << 20
	keyLogRead        = 1 << 20

	keyFollow     = 5 * time.Second
	keyFlowWait   = 50 * time.Millisecond
	keyWaitBudget = time.Second
	keyWaitShare  = 10
	keyPoll       = time.Millisecond
)

const tlsKeysNote = "TLS keys: this capture contains TLS session keys (Decryption Secrets Blocks, " +
	"TLS key log) for the TLS handshakes in it: treat the file as secret. Wireshark decrypts with them " +
	"without setup. The keys come from the crypto/tls of the pod's Go programs (uprobe), and from the " +
	"SSLKEYLOGFILE of the pod's process owning the socket. Not decrypted: connections whose handshake " +
	"is not in the capture, programs that are not Go and have no SSLKEYLOGFILE (or a relative path), " +
	"sockets of such programs whose owner is unknown."

// GoKeys are the TLS keys of a pod's Go programs, taken from crypto/tls.
type GoKeys interface {
	// Lines gives key log lines as the programs make them.
	Lines() <-chan []byte
	// Probed reports whether the keys of process pid are taken.
	Probed(pid int) bool
	// Summary returns lines for the end of the capture.
	Summary() []string
}

type clientRandom [32]byte

const (
	labelClientRandom = 1 << iota
	labelClientHS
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

// Why a handshake has no keys, as known at its ClientHello.
const (
	missKeyLog = iota // the owner's key log does not have them
	missOwner         // the socket owner is unknown
	missGo            // the owner is a probed Go program
	missSource        // the owner is neither a probed Go program nor has a key log
)

type handshake struct {
	labels   uint8
	late     bool
	fromGo   bool
	fromFile bool
	miss     uint8
}

type keyLine struct {
	line   []byte
	fromGo bool
}

func (h *handshake) complete() bool {
	return h.labels&labelClientRandom != 0 || h.labels&tls13All == tls13All
}

type tlsFlow struct {
	hs     *handshake
	log    *keyLog
	start  time.Time
	waited time.Duration
}

type devIno struct{ dev, ino uint64 }

type tlsKeys struct {
	owner      func(proto uint8, local, remote netip.AddrPort) (Process, bool)
	ownerWhy   string
	goKeys     GoKeys
	goWhy      string
	proc       string
	handshakes map[clientRandom]*handshake
	flows      map[flowKey]*tlsFlow
	unmatched  map[clientRandom][]keyLine
	unmatchedQ []clientRandom
	pids       map[int]*keyLog
	logs       map[devIno]*keyLog
	buf        []byte
	pending    []byte
	budget     time.Duration
	budgetAt   time.Time
}

// TLSKeySources are where TLS keys come from. A nil source is unavailable, and its Why says why.
type TLSKeySources struct {
	// Owner finds a socket's process, for its SSLKEYLOGFILE.
	Owner    func(proto uint8, local, remote netip.AddrPort) (Process, bool)
	OwnerWhy string
	Go       GoKeys
	GoWhy    string
}

// TLSKeys adds the TLS keys of the capture's handshakes.
func TLSKeys(src TLSKeySources) Annotator {
	t := newTLSKeys(src.Owner, "/proc")
	t.goKeys, t.goWhy, t.ownerWhy = src.Go, src.GoWhy, src.OwnerWhy
	return t.annotator()
}

func newTLSKeys(owner func(proto uint8, local, remote netip.AddrPort) (Process, bool), proc string) *tlsKeys {
	return &tlsKeys{
		owner: owner, proc: proc,
		handshakes: map[clientRandom]*handshake{},
		flows:      map[flowKey]*tlsFlow{},
		unmatched:  map[clientRandom][]keyLine{},
		pids:       map[int]*keyLog{},
		logs:       map[devIno]*keyLog{},
		buf:        make([]byte, 64<<10),
		budget:     keyWaitBudget,
		budgetAt:   time.Now(),
	}
}

func (t *tlsKeys) annotator() Annotator {
	return Annotator{
		Start:   t.start,
		Secrets: t.secrets,
		End:     t.end,
		Close:   t.close,
	}
}

func (t *tlsKeys) start() []string {
	notes := []string{tlsKeysNote}
	if t.goKeys == nil {
		notes = append(notes, "TLS keys from Go programs: unavailable: "+t.goWhy)
	}
	if t.owner == nil {
		notes = append(notes, "TLS keys from SSLKEYLOGFILE: unavailable, the sockets' owning processes are unknown: "+t.ownerWhy)
	}
	return notes
}

func (t *tlsKeys) end() []string {
	out := []string{t.summary()}
	if t.goKeys != nil {
		out = append(out, t.goKeys.Summary()...)
	}
	return out
}

func (t *tlsKeys) secrets(f Flow, payload []byte) []byte {
	t.drainGo()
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

func (t *tlsKeys) hello(key flowKey, f Flow, r clientRandom) {
	if t.handshakes[r] != nil || len(t.handshakes) >= maxHandshakes {
		return
	}
	h := &handshake{}
	t.handshakes[r] = h
	if lines, ok := t.unmatched[r]; ok {
		delete(t.unmatched, r)
		for _, l := range lines {
			t.line(l.line, l.fromGo)
		}
	}
	local, remote := f.Dst, f.Src
	if f.Out {
		local, remote = f.Src, f.Dst
	}
	var p Process
	ok := false
	if t.owner != nil {
		p, ok = t.owner(f.Proto, local, remote)
	}
	var k *keyLog
	probed := false
	switch {
	case !ok:
		h.miss = missOwner
	default:
		k = t.keyLogOf(p.PID)
		probed = t.goKeys != nil && t.goKeys.Probed(p.PID)
		if probed {
			h.miss = missGo
		} else if k == nil {
			h.miss = missSource
		}
	}
	if k != nil {
		t.read(k)
	}
	// Go keys may still come for a socket whose owner is unknown.
	follow := k != nil || probed || (!ok && t.goKeys != nil)
	if follow && !h.complete() && len(t.flows) < maxFlows {
		t.flows[key] = &tlsFlow{hs: h, log: k, start: time.Now()}
	}
}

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

func (t *tlsKeys) wait(fl *tlsFlow) {
	start := time.Now()
	t.budget = min(keyWaitBudget, t.budget+start.Sub(t.budgetAt)/keyWaitShare)
	t.budgetAt = start
	limit := min(keyFlowWait-fl.waited, t.budget)
	for !fl.hs.complete() && time.Since(start) < limit {
		time.Sleep(keyPoll)
		t.drainGo()
		t.read(fl.log)
	}
	d := time.Since(start)
	fl.waited += d
	t.budget -= d
}

func (t *tlsKeys) read(k *keyLog) {
	if k == nil {
		return
	}
	if err := k.read(t.buf, func(l []byte) { t.line(l, false) }); err != nil {
		slog.Debug("capture: key log read failed", "file", k.f.Name(), "err", err)
	}
}

func (t *tlsKeys) drainGo() {
	if t.goKeys == nil {
		return
	}
	for {
		select {
		case l := <-t.goKeys.Lines():
			t.line(bytes.TrimSuffix(l, []byte("\n")), true)
		default:
			return
		}
	}
}

// line takes a key log line. A key the handshake already has from the other source is left out.
func (t *tlsKeys) line(l []byte, fromGo bool) {
	label, r, line, ok := keyLogLine(l)
	if !ok {
		return
	}
	if h := t.handshakes[r]; h != nil {
		if label != 0 && h.labels&label != 0 {
			return
		}
		h.labels |= label
		if fromGo {
			h.fromGo = true
		} else {
			h.fromFile = true
		}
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
	if len(lines) < maxUnmatchedLines {
		t.unmatched[r] = append(lines, keyLine{line: bytes.TrimSuffix(line, []byte("\n")), fromGo: fromGo})
	}
}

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

func (t *tlsKeys) summary() string {
	withKeys, late, fromGo, fromFile := 0, 0, 0, 0
	var miss [4]int
	for _, h := range t.handshakes {
		if h.labels == 0 {
			miss[h.miss]++
			continue
		}
		withKeys++
		if h.late {
			late++
		}
		if h.fromGo {
			fromGo++
		}
		if h.fromFile {
			fromFile++
		}
	}
	s := fmt.Sprintf("tls keys: %d handshakes seen, %d with keys (%d from Go, %d from SSLKEYLOGFILE)",
		len(t.handshakes), withKeys, fromGo, fromFile)
	if late > 0 {
		s += fmt.Sprintf(", %d written after encrypted packets, which may not decrypt", late)
	}
	for _, m := range []struct {
		n    int
		text string
	}{
		{miss[missOwner], "with the socket owner unknown"},
		{miss[missGo], "of probed Go programs without keys from crypto/tls"},
		{miss[missSource], "of processes neither probed as Go nor with SSLKEYLOGFILE (or unreadable)"},
		{miss[missKeyLog], "not in the key log"},
	} {
		if m.n > 0 {
			s += fmt.Sprintf("; %d %s", m.n, m.text)
		}
	}
	return s + fmt.Sprintf("; %d key log files read", len(t.logs))
}

func (t *tlsKeys) close() {
	for _, k := range t.logs {
		k.f.Close()
	}
}

func clientHelloRandom(p []byte) (clientRandom, bool) {
	var r clientRandom
	if len(p) < 11+32 || p[0] != 22 || p[1] != 3 || p[5] != 1 {
		return r, false
	}
	copy(r[:], p[11:])
	return r, true
}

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

func keyLogPath(environ []byte) string {
	for v := range bytes.SplitSeq(environ, []byte{0}) {
		if path, ok := bytes.CutPrefix(v, []byte("SSLKEYLOGFILE=")); ok {
			return string(path)
		}
	}
	return ""
}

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

type keyLog struct {
	f       *os.File
	partial []byte
	skip    bool
}

func newKeyLog(f *os.File) *keyLog {
	k := &keyLog{f: f}
	if fi, err := f.Stat(); err == nil && fi.Size() > keyLogTail {
		if _, err := f.Seek(fi.Size()-keyLogTail, io.SeekStart); err == nil {
			k.skip = true
		}
	}
	return k
}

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
