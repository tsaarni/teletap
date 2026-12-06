// Package gotls takes the TLS session keys of Go programs from crypto/tls with a BPF uprobe, for
// decrypting captures without SSLKEYLOGFILE.
package gotls

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type key_record gotls gotls.c -- -I/tmp/bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
	"github.com/tsaarni/teletap/internal/trace"
)

// linesBuffer is the key log lines queued per session. A TLS 1.3 handshake gives 4.
const linesBuffer = 4096

var cgroupRoot = "/sys/fs/cgroup"

type devIno struct{ dev, ino uint64 }

// goBinary is a Go executable on the node, probed while a session uses it.
type goBinary struct {
	link  link.Link
	err   error // why it is not probed; errSkip for programs without crypto/tls
	users int
}

// Prober attaches the uprobe to the Go binaries of captured pods and hands their keys to the sessions.
type Prober struct {
	objs gotlsObjects
	rd   *ringbuf.Reader

	// mu guards the sessions, which the key reader uses. binMu guards the binaries: probing one reads
	// its ELF file, which must not hold up the keys.
	labels map[labelKey]string // read by run only

	mu       sync.Mutex
	pods     map[uint64]int // pod cgroup ID: sessions
	sessions map[*Session]struct{}
	binMu    sync.Mutex
	binaries map[devIno]*goBinary
}

// New loads the BPF program and starts reading keys. It fails if the kernel cannot run it.
func New() (*Prober, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	spec, err := loadGotls()
	if err != nil {
		return nil, err
	}
	pidns, err := trace.PIDNamespace()
	if err != nil {
		return nil, fmt.Errorf("PID namespace: %w", err)
	}
	if err := spec.Variables["pidns_inum"].Set(pidns); err != nil {
		return nil, err
	}
	p := &Prober{
		labels: map[labelKey]string{}, binaries: map[devIno]*goBinary{},
		pods: map[uint64]int{}, sessions: map[*Session]struct{}{},
	}
	if err := spec.LoadAndAssign(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	if p.rd, err = ringbuf.NewReader(p.objs.Keys); err != nil {
		p.objs.Close()
		return nil, err
	}
	go p.run()
	return p, nil
}

func (p *Prober) Close() {
	p.rd.Close()
	p.binMu.Lock()
	for _, b := range p.binaries {
		if b.link != nil {
			b.link.Close()
		}
	}
	p.binaries = map[devIno]*goBinary{}
	p.binMu.Unlock()
	p.objs.Close()
}

func (p *Prober) run() {
	var r gotlsKeyRecord
	for {
		rec, err := p.rd.Read()
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil || binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &r) != nil {
			continue
		}
		label, err := p.label(labelKey{int(r.Pid), r.Label, r.LabelLen})
		if err != nil {
			slog.Debug("TLS key label unreadable", "pid", r.Pid, "err", err)
			continue
		}
		line := fmt.Appendf(nil, "%s %x %x\n", label, r.Random, r.Secret[:r.SecretLen])
		p.mu.Lock()
		for s := range p.sessions {
			if s.pod == r.PodCgroupId {
				s.send(line)
			}
		}
		p.mu.Unlock()
	}
}

type labelKey struct {
	pid  int
	addr uint64
	len  uint8
}

// maxLabels bounds the label cache. A Go program has 5 labels, and the cache is cleared when full.
const maxLabels = 1024

// label reads a key log label from the process's memory. Reading /proc/<pid>/mem faults the page in.
func (p *Prober) label(k labelKey) (string, error) {
	if l, ok := p.labels[k]; ok {
		return l, nil
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", k.pid))
	if err != nil {
		return "", err
	}
	defer f.Close()
	b := make([]byte, k.len)
	if _, err := f.ReadAt(b, int64(k.addr)); err != nil {
		return "", err
	}
	for _, c := range b {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return "", fmt.Errorf("not a key log label: %q", b)
		}
	}
	if len(p.labels) >= maxLabels {
		clear(p.labels)
	}
	p.labels[k] = string(b)
	return string(b), nil
}

// Session takes the keys of one pod's Go programs, until Close. Probe the pod's processes with Probe.
type Session struct {
	p     *Prober
	pod   uint64
	lines chan []byte

	// probeMu runs Probe and Close one at a time, so a binary's user is taken and given back once.
	probeMu sync.Mutex
	closed  bool

	mu      sync.Mutex
	used    map[devIno]bool // binaries this session holds, true if probed
	failed  []string
	dropped int
}

// Start starts a session for the pod whose sandbox process is podPID, and probes the binaries its
// processes run now.
func (p *Prober) Start(podPID int) (*Session, error) {
	rel, err := pods.PodCgroup(podPID)
	if err != nil {
		return nil, fmt.Errorf("pod cgroup: %w", err)
	}
	dir := filepath.Join(cgroupRoot, rel)
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return nil, fmt.Errorf("pod cgroup: %w", err)
	}
	s := &Session{p: p, pod: st.Ino, lines: make(chan []byte, linesBuffer), used: map[devIno]bool{}}
	p.mu.Lock()
	if p.pods[s.pod] == 0 {
		if err := p.objs.PodCgroups.Put(s.pod, uint8(1)); err != nil {
			p.mu.Unlock()
			return nil, err
		}
	}
	p.pods[s.pod]++
	p.sessions[s] = struct{}{}
	p.mu.Unlock()
	for _, pid := range resource.CgroupPIDs(dir) {
		s.Probe(pid)
	}
	return s, nil
}

// Lines returns the key log lines of the pod's Go programs, as they come.
func (s *Session) Lines() <-chan []byte { return s.lines }

func (s *Session) send(line []byte) {
	select {
	case s.lines <- line:
	default:
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
	}
}

// Probe probes the binary process pid runs, if it is a Go program with crypto/tls. Handshakes the
// process makes before Probe returns have no keys. It does nothing after Close.
func (s *Session) Probe(pid int) {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	id, err := exeID(exe)
	if err != nil || s.closed {
		return
	}
	s.mu.Lock()
	_, seen := s.used[id]
	s.mu.Unlock()
	if seen {
		return
	}
	err = s.p.use(id, exe)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used[id] = err == nil
	if err != nil && !errors.Is(err, errSkip) {
		s.failed = append(s.failed, fmt.Sprintf("%s pid %d: %v", command(pid), pid, err))
	}
}

// Probed reports whether process pid runs a binary this session probed.
func (s *Session) Probed(pid int) bool {
	id, err := exeID(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used[id]
}

// Summary returns lines for the end of a capture: binaries probed, keys dropped, and the Go binaries
// that could not be probed with the reason.
func (s *Session) Summary() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	probed := 0
	for _, ok := range s.used {
		if ok {
			probed++
		}
	}
	line := fmt.Sprintf("tls keys from Go: %d binaries probed", probed)
	if s.dropped > 0 {
		line += fmt.Sprintf("; %d keys dropped, read too slowly", s.dropped)
	}
	out := []string{line}
	for _, f := range s.failed {
		out = append(out, "tls keys from Go: not probed: "+f)
	}
	return out
}

// Close ends the session. The uprobe stays on a binary while another session uses it.
func (s *Session) Close() {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	p := s.p
	p.mu.Lock()
	delete(p.sessions, s)
	if p.pods[s.pod]--; p.pods[s.pod] <= 0 {
		delete(p.pods, s.pod)
		p.objs.PodCgroups.Delete(s.pod)
	}
	p.mu.Unlock()
	p.binMu.Lock()
	defer p.binMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.used {
		b := p.binaries[id]
		if b == nil {
			continue
		}
		if b.users--; b.users <= 0 {
			if b.link != nil {
				b.link.Close()
			}
			delete(p.binaries, id)
		}
	}
}

// use takes a user of binary id and probes it on first use. The error says why it is not probed.
func (p *Prober) use(id devIno, exe string) error {
	p.binMu.Lock()
	defer p.binMu.Unlock()
	b := p.binaries[id]
	if b == nil {
		b = &goBinary{}
		b.link, b.err = p.attach(exe)
		p.binaries[id] = b
	}
	b.users++
	return b.err
}

func (p *Prober) attach(exe string) (link.Link, error) {
	off, err := keyLogOffset(exe)
	if err != nil {
		return nil, err
	}
	// The kernel resolves /proc/<pid>/exe to the file and probes its inode, in every process that runs it.
	ex, err := link.OpenExecutable(exe)
	if err != nil {
		return nil, err
	}
	l, err := ex.Uprobe(keyLogFunc, p.objs.OnWriteKeyLog, &link.UprobeOptions{Address: off})
	if err != nil {
		return nil, fmt.Errorf("uprobe: %w", err)
	}
	slog.Debug("probing Go TLS keys", "exe", exe, "offset", off)
	return l, nil
}

func exeID(exe string) (devIno, error) {
	var st unix.Stat_t
	if err := unix.Stat(exe, &st); err != nil {
		return devIno{}, err
	}
	return devIno{uint64(st.Dev), st.Ino}, nil
}

func command(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}
