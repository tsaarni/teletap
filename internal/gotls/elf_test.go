package gotls

import (
	"debug/elf"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const tlsProgram = `package main

import (
	"crypto/tls"
	"net"
)

func main() {
	c, _ := net.Pipe()
	tls.Client(c, &tls.Config{}).Handshake()
}
`

const plainProgram = `package main

func main() { println("hi") }
`

func build(t *testing.T, src string, flags ...string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module m\n"), 0o600)
	cmd := exec.Command("go", append(append([]string{"build"}, flags...), "-o", "bin", ".")...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return filepath.Join(dir, "bin")
}

// symbolOffset is the file offset of a function from the symbol table, as cilium/ebpf computes it.
func symbolOffset(t *testing.T, path, name string) uint64 {
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	syms, _ := f.Symbols()
	for _, s := range syms {
		if s.Name != name {
			continue
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && s.Value >= p.Vaddr && s.Value < p.Vaddr+p.Memsz {
				return s.Value - p.Vaddr + p.Off
			}
		}
	}
	t.Fatalf("no symbol %s", name)
	return 0
}

func TestKeyLogOffset(t *testing.T) {
	bin := build(t, tlsProgram)
	want := symbolOffset(t, bin, keyLogFunc)
	if got, err := keyLogOffset(bin); err != nil || got != want {
		t.Errorf("symbol table: %#x %v, want %#x", got, err, want)
	}
	stripped := build(t, tlsProgram, "-ldflags=-s -w")
	if got, err := keyLogOffset(stripped); err != nil || got != want {
		t.Errorf("stripped: %#x %v, want %#x", got, err, want)
	}
	for name, path := range map[string]string{
		"no crypto/tls":           build(t, plainProgram),
		"stripped, no crypto/tls": build(t, plainProgram, "-ldflags=-s -w"),
		"not Go":                  "/bin/sh",
	} {
		if _, err := keyLogOffset(path); !errors.Is(err, errSkip) {
			t.Errorf("%s: %v, want errSkip", name, err)
		}
	}
}
