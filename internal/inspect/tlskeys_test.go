package inspect

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func tlsRecord(typ byte, body []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func clientHello(r byte) []byte {
	body := []byte{1, 0, 0, 100, 3, 3}
	body = append(body, bytes.Repeat([]byte{r}, 32)...)
	return tlsRecord(22, append(body, 0))
}

func randomHex(r byte) string { return strings.Repeat(fmt.Sprintf("%02x", r), 32) }

func keyLines(r byte, labels ...string) string {
	var b strings.Builder
	for _, l := range labels {
		fmt.Fprintf(&b, "%s %s %s\n", l, randomHex(r), strings.Repeat("ab", 32))
	}
	return b.String()
}

var (
	tls13Handshakes = []string{"CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET"}
	tls13Traffic    = []string{"CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"}
)

func TestClientHelloRandom(t *testing.T) {
	hello := clientHello(7)
	r, ok := clientHelloRandom(hello)
	if !ok || r != clientRandom(bytes.Repeat([]byte{7}, 32)) {
		t.Errorf("ClientHello: %x %v", r, ok)
	}
	serverHello := bytes.Clone(hello)
	serverHello[5] = 2
	for name, p := range map[string][]byte{
		"truncated":    hello[:42],
		"empty":        nil,
		"ServerHello":  serverHello,
		"HTTP":         []byte("GET / HTTP/1.1\r\nHost: echo\r\n\r\n" + strings.Repeat("x", 40)),
		"app data":     tlsRecord(23, make([]byte, 60)),
		"version 2.x?": append([]byte{22, 2}, hello[2:]...),
	} {
		if _, ok := clientHelloRandom(p); ok {
			t.Errorf("%s: a ClientHello", name)
		}
	}
}

func TestEncrypted(t *testing.T) {
	serverHello := tlsRecord(22, []byte{2, 0, 0, 1, 0})
	ccs := tlsRecord(20, []byte{1})
	for _, tc := range []struct {
		name string
		p    []byte
		want bool
	}{
		{"TLS 1.3 server flight", append(append(bytes.Clone(serverHello), ccs...), tlsRecord(23, make([]byte, 50))...), true},
		{"TLS 1.3 split before app data", append(bytes.Clone(serverHello), 23, 3, 3, 1, 0), true},
		{"TLS 1.2 server flight", append(bytes.Clone(serverHello), tlsRecord(22, make([]byte, 50))...), false},
		{"TLS 1.2 key exchange, CCS, Finished", append(append(tlsRecord(22, make([]byte, 30)), ccs...), tlsRecord(22, make([]byte, 40))...), true},
		{"record continued", tlsRecord(22, make([]byte, 100))[:50], false},
		{"rest of a record", make([]byte, 50), false},
		{"CCS alone", ccs, false},
	} {
		if got := encrypted(tc.p); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestKeyLogPath(t *testing.T) {
	for env, want := range map[string]string{
		"PATH=/bin\x00SSLKEYLOGFILE=/tmp/keys.log\x00HOME=/\x00": "/tmp/keys.log",
		"SSLKEYLOGFILE=/a\x00SSLKEYLOGFILE=/b\x00":               "/a",
		"XSSLKEYLOGFILE=/a\x00HOME=/\x00":                        "",
		"SSLKEYLOGFILE=\x00":                                     "",
		"":                                                       "",
	} {
		if got := keyLogPath([]byte(env)); got != want {
			t.Errorf("%q: %q, want %q", env, got, want)
		}
	}
}

func TestKeyLogLine(t *testing.T) {
	r := randomHex(1)
	for _, tc := range []struct {
		in, want string
		label    uint8
	}{
		{"CLIENT_RANDOM " + r + " abcd", "CLIENT_RANDOM " + r + " abcd\n", labelClientRandom},
		{"SERVER_TRAFFIC_SECRET_0  " + r + " ABCD\r", "SERVER_TRAFFIC_SECRET_0 " + r + " ABCD\n", labelServer0},
		{"EXPORTER_SECRET " + r + " abcd", "EXPORTER_SECRET " + r + " abcd\n", 0},
		{"# comment " + r + " abcd", "", 0},
		{"CLIENT_RANDOM " + r[2:] + " abcd", "", 0},
		{"CLIENT_RANDOM " + r + " abcx", "", 0},
		{"CLIENT_RANDOM " + r + " abc", "", 0},
		{"client_random " + r + " abcd", "", 0},
		{"CLIENT_RANDOM " + r, "", 0},
	} {
		label, got, line, ok := keyLogLine([]byte(tc.in))
		if string(line) != tc.want || ok != (tc.want != "") || label != tc.label || ok && got[0] != 1 {
			t.Errorf("%q: %q %v label %d", tc.in, line, ok, label)
		}
	}
}

func TestKeyLogRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.log")
	w, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	k := newKeyLog(f)
	var got []string
	read := func(s string) string {
		w.WriteString(s)
		got = nil
		k.read(make([]byte, 7), func(l []byte) { got = append(got, string(l)) })
		return strings.Join(got, "|")
	}
	for _, tc := range []struct{ write, want string }{
		{"", ""},
		{"one\ntwo\nthr", "one|two"},
		{"ee", ""},
		{"\n\nfour\n", "three||four"},
		{strings.Repeat("x", maxKeyLogLine+1), ""},
		{"x\nfive\n", "five"},
	} {
		if got := read(tc.write); got != tc.want {
			t.Errorf("after %.20q: %q, want %q", tc.write, got, tc.want)
		}
	}
}

func TestKeyLogTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.log")
	line := strings.Repeat("x", 99) + "\n"
	data := strings.Repeat(line, keyLogTail/100+10) + "last\n"
	os.WriteFile(path, []byte(data), 0o600)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	k := newKeyLog(f)
	n, last := 0, ""
	for i := 0; i < 10 && last != "last"; i++ {
		k.read(make([]byte, 64<<10), func(l []byte) { n++; last = string(l) })
	}
	if want := (keyLogTail-5)/100 + 1; n != want {
		t.Errorf("%d lines, want %d", n, want)
	}
}

func fakeProc(t *testing.T) (string, string) {
	proc := t.TempDir()
	mk := func(pid int, env string) string {
		root := filepath.Join(proc, fmt.Sprint(pid), "root")
		if err := os.MkdirAll(filepath.Join(root, "tmp"), 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(proc, fmt.Sprint(pid), "environ"), []byte(env), 0o600)
		return root
	}
	root := mk(7, "HOME=/\x00SSLKEYLOGFILE=/tmp/keys.log\x00")
	mk(8, "HOME=/\x00")
	root9 := mk(9, "SSLKEYLOGFILE=/keys.log\x00")
	keys := filepath.Join(root, "tmp", "keys.log")
	os.WriteFile(keys, nil, 0o600)
	os.Link(keys, filepath.Join(root9, "tmp", "keys.log"))
	os.Symlink("/tmp/keys.log", filepath.Join(root9, "keys.log"))
	return proc, keys
}

func appendFile(t *testing.T, path, s string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(s)
}

func TestTLSKeys(t *testing.T) {
	proc, keys := fakeProc(t)
	appendFile(t, keys, keyLines(1, tls13Handshakes...)+keyLines(2, "CLIENT_RANDOM")+"CLIENT_TRAFF")
	pids := map[uint16]int{443: 7, 8443: 8, 9443: 9}
	k := newTLSKeys(func(_ uint8, local, _ netip.AddrPort) (Process, bool) {
		pid, ok := pids[local.Port()]
		return Process{PID: pid}, ok
	}, proc)
	a := k.annotator()
	defer a.Close()
	flow := func(port uint16, r byte) Flow {
		return Flow{Proto: tcp, Src: ap(fmt.Sprintf("10.0.0.%d:40000", r)), Dst: ap(fmt.Sprintf("10.0.0.10:%d", port))}
	}
	check := func(name string, got []byte, want string) {
		t.Helper()
		if string(got) != want {
			t.Errorf("%s: %q\nwant %q", name, got, want)
		}
	}
	appData := tlsRecord(23, make([]byte, 20))

	check("hello 1", a.Secrets(flow(443, 1), clientHello(1)), keyLines(1, tls13Handshakes...))
	appendFile(t, keys, "IC_SECRET_0 "+randomHex(1)+" "+strings.Repeat("ab", 32)+"\n"+
		keyLines(1, "SERVER_TRAFFIC_SECRET_0"))
	check("flow 1", a.Secrets(flow(443, 1), appData), keyLines(1, "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"))
	if len(k.flows) != 0 {
		t.Errorf("flow 1 complete, still followed")
	}
	appendFile(t, keys, keyLines(3, "CLIENT_RANDOM"))
	check("flow 1 again", a.Secrets(flow(443, 1), appData), "")
	check("hello 3 (pid 9, same file)", a.Secrets(flow(9443, 3), clientHello(3)), keyLines(3, "CLIENT_RANDOM"))
	check("hello 4, no key log", a.Secrets(flow(8443, 4), clientHello(4)), "")
	check("hello 5, no owner", a.Secrets(flow(80, 5), clientHello(5)), "")
	check("hello 6", a.Secrets(flow(443, 6), clientHello(6)), "")
	check("hello 6 retransmitted", a.Secrets(flow(443, 6), clientHello(6)), "")

	all := append(tls13Handshakes, "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")
	go func() {
		time.Sleep(5 * time.Millisecond)
		appendFile(t, keys, keyLines(6, tls13Handshakes...))
		time.Sleep(5 * time.Millisecond)
		appendFile(t, keys, keyLines(6, all[2:]...))
	}()
	start := time.Now()
	check("flow 6, waited", a.Secrets(flow(443, 6), appData), keyLines(6, all...))
	if d := time.Since(start); d >= keyFlowWait {
		t.Errorf("waited %v, the whole flow budget", d)
	}
	check("flow 6, complete", a.Secrets(flow(443, 6), appData), "")

	want := "tls keys: 5 handshakes seen, 3 with keys (0 from Go, 3 from SSLKEYLOGFILE); " +
		"1 with the socket owner unknown; " +
		"1 of processes neither probed as Go nor with SSLKEYLOGFILE (or unreadable); 1 key log files read"
	if got := a.End(); strings.Join(got, "|") != want {
		t.Errorf("End %q\nwant %q", got, want)
	}
}

func TestTLSKeysLate(t *testing.T) {
	proc, keys := fakeProc(t)
	k := newTLSKeys(func(uint8, netip.AddrPort, netip.AddrPort) (Process, bool) { return Process{PID: 7}, true }, proc)
	a := k.annotator()
	defer a.Close()
	f := Flow{Proto: tcp, Src: ap("10.0.0.1:40000"), Dst: ap("10.0.0.10:443")}
	a.Secrets(f, clientHello(1))
	start := time.Now()
	a.Secrets(f, tlsRecord(23, nil))
	a.Secrets(f, tlsRecord(23, nil))
	if d := time.Since(start); d < keyFlowWait || d > 4*keyFlowWait {
		t.Errorf("waited %v, want %v once", d, keyFlowWait)
	}
	appendFile(t, keys, keyLines(1, "CLIENT_RANDOM"))
	a.Secrets(f, tlsRecord(23, nil))
	if got := a.End()[0]; !strings.HasPrefix(got, "tls keys: 1 handshakes seen, 1 with keys (0 from Go, 1 from SSLKEYLOGFILE), 1 written after encrypted packets") {
		t.Errorf("End %q", got)
	}
}

type fakeGoKeys struct {
	lines  chan []byte
	probed map[int]bool
}

func (g *fakeGoKeys) Lines() <-chan []byte { return g.lines }
func (g *fakeGoKeys) Probed(pid int) bool  { return g.probed[pid] }
func (g *fakeGoKeys) Summary() []string    { return []string{"go summary"} }

func (g *fakeGoKeys) send(s string) {
	for l := range strings.Lines(s) {
		g.lines <- []byte(l)
	}
}

func TestTLSKeysFromGo(t *testing.T) {
	proc, keys := fakeProc(t)
	g := &fakeGoKeys{lines: make(chan []byte, 100), probed: map[int]bool{7: true, 8: true}}
	pids := map[uint16]int{443: 7, 8443: 8, 9443: 9}
	k := newTLSKeys(func(_ uint8, local, _ netip.AddrPort) (Process, bool) {
		pid, ok := pids[local.Port()]
		return Process{PID: pid}, ok
	}, proc)
	k.goKeys = g
	a := k.annotator()
	defer a.Close()
	flow := func(port uint16, r byte) Flow {
		return Flow{Proto: tcp, Src: ap(fmt.Sprintf("10.0.0.%d:40000", r)), Dst: ap(fmt.Sprintf("10.0.0.10:%d", port))}
	}
	check := func(name string, got []byte, want string) {
		t.Helper()
		if string(got) != want {
			t.Errorf("%s: %q\nwant %q", name, got, want)
		}
	}
	appData := tlsRecord(23, make([]byte, 20))
	all := append(slices.Clone(tls13Handshakes), tls13Traffic...)

	// Keys that come before the ClientHello wait for it.
	g.send(keyLines(1, tls13Handshakes...))
	check("hello 1", a.Secrets(flow(443, 1), clientHello(1)), keyLines(1, tls13Handshakes...))
	go func() {
		time.Sleep(5 * time.Millisecond)
		g.send(keyLines(1, tls13Traffic...))
	}()
	check("flow 1, waited", a.Secrets(flow(443, 1), appData), keyLines(1, tls13Traffic...))

	// Pid 7 is probed and has SSLKEYLOGFILE: a key from both is written once.
	appendFile(t, keys, keyLines(2, all...))
	g.send(keyLines(2, tls13Handshakes[0]))
	check("hello 2, both", a.Secrets(flow(443, 2), clientHello(2)), keyLines(2, tls13Handshakes[0])+keyLines(2, all[1:]...))
	g.send(keyLines(2, all...))
	check("flow 2, duplicates", a.Secrets(flow(443, 2), appData), "")

	// The owner is unknown, but Go keys come.
	g.send(keyLines(3, "CLIENT_RANDOM"))
	check("hello 3, no owner", a.Secrets(flow(80, 3), clientHello(3)), keyLines(3, "CLIENT_RANDOM"))
	check("hello 4, probed, no key log", a.Secrets(flow(8443, 4), clientHello(4)), "")
	check("hello 5, not probed, key log", a.Secrets(flow(9443, 5), clientHello(5)), "")
	check("hello 6, no owner, no keys", a.Secrets(flow(80, 6), clientHello(6)), "")

	want := "tls keys: 6 handshakes seen, 3 with keys (3 from Go, 1 from SSLKEYLOGFILE); " +
		"1 with the socket owner unknown; 1 of probed Go programs without keys from crypto/tls; " +
		"1 not in the key log; 1 key log files read|go summary"
	if got := strings.Join(a.End(), "|"); got != want {
		t.Errorf("End %q\nwant %q", got, want)
	}
}

func TestTLSKeysSources(t *testing.T) {
	a := TLSKeys(TLSKeySources{OwnerWhy: "no owners", GoWhy: "no uprobes"})
	want := tlsKeysNote + "|TLS keys from Go programs: unavailable: no uprobes|" +
		"TLS keys from SSLKEYLOGFILE: unavailable, the sockets' owning processes are unknown: no owners"
	if got := strings.Join(a.Start(), "|"); got != want {
		t.Errorf("Start %q", got)
	}
	if got := a.Secrets(Flow{Proto: tcp, Src: ap("10.0.0.1:40000"), Dst: ap("10.0.0.10:443")}, clientHello(1)); got != nil {
		t.Errorf("secrets %q", got)
	}
}

func TestStreamSecrets(t *testing.T) {
	seg := func(payload string) []byte {
		h := make([]byte, 20)
		binary.BigEndian.PutUint16(h[0:], 40000)
		binary.BigEndian.PutUint16(h[2:], 80)
		h[12] = 5 << 4
		b := v4(ipv4(tcp, "10.0.0.1", "10.0.0.2", 0, append(h, payload...)))
		binary.BigEndian.PutUint16(b[14+2:], uint16(len(b)-14))
		return append(b, 0, 0, 0, 0)
	}
	var payloads []string
	o := StreamOptions{Count: 3, Annotators: []Annotator{{Secrets: func(_ Flow, p []byte) []byte {
		payloads = append(payloads, string(p))
		if string(p) == "hello" {
			return []byte("KEYS\n")
		}
		return nil
	}}}}
	src := &fakeSource{pkts: [][]byte{seg(""), seg("hello"), seg("data")}}
	blocks := runStream(t, context.Background(), src, &testWriter{}, o, fast)
	var types []string
	for _, b := range blocks {
		switch b.typ {
		case 6:
			types = append(types, "EPB")
		case 10:
			types = append(types, "DSB "+hex.EncodeToString(b.body))
		}
	}
	want := "EPB|DSB " + hex.EncodeToString([]byte("KSLT\x05\x00\x00\x00KEYS\n\x00\x00\x00")) + "|EPB|EPB"
	if strings.Join(types, "|") != want || strings.Join(payloads, "|") != "hello|data" {
		t.Errorf("blocks %q, payloads %q", types, payloads)
	}
}
