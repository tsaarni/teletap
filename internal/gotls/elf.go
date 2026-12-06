package gotls

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"errors"
	"fmt"
	"go/version"
	"os"
	"runtime"
)

const keyLogFunc = "crypto/tls.(*Config).writeKeyLog"

// errSkip marks binaries that have no keys to give: not Go, or Go without crypto/tls.
var errSkip = errors.New("not a Go program with crypto/tls")

var machines = map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}

// keyLogOffset returns the file offset of crypto/tls.(*Config).writeKeyLog in the Go executable at
// path, for a uprobe. errSkip if the program has none; another error if it cannot be probed.
func keyLogOffset(path string) (uint64, error) {
	r, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	bi, err := buildinfo.Read(r)
	if err != nil {
		return 0, errSkip
	}
	// Go 1.17 (amd64) and 1.18 (arm64) pass arguments in registers, which the BPF program reads.
	if version.IsValid(bi.GoVersion) && version.Compare(bi.GoVersion, "go1.18") < 0 {
		return 0, fmt.Errorf("built with %s, needs Go 1.18 or newer", bi.GoVersion)
	}
	f, err := elf.NewFile(r)
	if err != nil {
		return 0, err
	}
	if want := machines[runtime.GOARCH]; f.Machine != want {
		return 0, fmt.Errorf("built for %s, the node is %s", f.Machine, runtime.GOARCH)
	}
	addr, err := funcAddr(f, keyLogFunc)
	if err != nil {
		return 0, err
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && addr >= p.Vaddr && addr < p.Vaddr+p.Filesz {
			return addr - p.Vaddr + p.Off, nil
		}
	}
	return 0, fmt.Errorf("%s at %#x is in no executable segment", keyLogFunc, addr)
}

// funcAddr looks up a function in the symbol table, or in .gopclntab when the binary is stripped.
func funcAddr(f *elf.File, name string) (uint64, error) {
	syms, err := f.Symbols()
	for _, s := range syms {
		if s.Name == name && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			return s.Value, nil
		}
	}
	if err == nil {
		return 0, errSkip
	}
	pcln, text := f.Section(".gopclntab"), f.Section(".text")
	if pcln == nil || text == nil {
		return 0, errors.New("stripped, and no .gopclntab to find functions in")
	}
	data, err := pcln.Data()
	if err != nil {
		return 0, err
	}
	t, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		return 0, fmt.Errorf(".gopclntab: %w", err)
	}
	if fn := t.LookupFunc(name); fn != nil {
		return fn.Entry, nil
	}
	return 0, errSkip
}
