package profile

import (
	"bufio"
	"cmp"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

var procRoot = "/proc"

type symbol struct {
	addr, size uint64 // size 0 = up to the next symbol
	name       string
}

// symbols is a table of functions by start address.
type symbols []symbol

// sorted sorts by address. Of aliases at one address, the shortest name comes first, which lookup
// returns: clock_gettime rather than __vdso_clock_gettime.
func (t symbols) sorted() symbols {
	slices.SortFunc(t, func(a, b symbol) int {
		return cmp.Or(cmp.Compare(a.addr, b.addr), cmp.Compare(len(a.name), len(b.name)), cmp.Compare(a.name, b.name))
	})
	return t
}

func (t symbols) lookup(addr uint64) (string, bool) {
	i, found := slices.BinarySearchFunc(t, addr, func(s symbol, a uint64) int { return cmp.Compare(s.addr, a) })
	if !found {
		i--
	}
	for i > 0 && t[i-1].addr == t[i].addr {
		i--
	}
	if i < 0 || (t[i].size > 0 && addr >= t[i].addr+t[i].size) {
		return "", false
	}
	return t[i].name, true
}

// parseKallsyms reads the kernel's function symbols from /proc/kallsyms. Addresses are all zero when
// kptr_restrict hides them: the table is then empty.
func parseKallsyms(r io.Reader) symbols {
	var t symbols
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || !strings.ContainsAny(f[1], "tTwW") {
			continue
		}
		addr, err := strconv.ParseUint(f[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		t = append(t, symbol{addr: addr, name: f[2]})
	}
	return t.sorted()
}

// parsePerfMap reads a JIT's perf map: lines of "<start> <size> <name>", in hex.
func parsePerfMap(r io.Reader) symbols {
	var t symbols
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), " ", 3)
		if len(f) < 3 {
			continue
		}
		addr, err1 := strconv.ParseUint(strings.TrimPrefix(f[0], "0x"), 16, 64)
		size, err2 := strconv.ParseUint(strings.TrimPrefix(f[1], "0x"), 16, 64)
		if err1 != nil || err2 != nil || size == 0 {
			continue
		}
		t = append(t, symbol{addr: addr, size: size, name: f[2]})
	}
	return t.sorted()
}

// elfFile holds the function names of an executable or library.
type elfFile struct {
	loads []elf.ProgHeader
	syms  symbols
	gosym *gosym.Table
}

func openELF(path string) (*elfFile, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readELF(f), nil
}

// vdso is the kernel's vDSO, the same in every process on the node: teletap reads its own. Nil if it
// cannot be read.
var vdso = sync.OnceValue(func() *elfFile {
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		return nil
	}
	maps := parseMaps(f)
	f.Close()
	i := slices.IndexFunc(maps, func(m mapping) bool { return m.path == "[vdso]" })
	if i < 0 {
		return nil
	}
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		return nil
	}
	defer mem.Close()
	ef, err := elf.NewFile(io.NewSectionReader(mem, int64(maps[i].start), int64(maps[i].end-maps[i].start)))
	if err != nil {
		return nil
	}
	return readELF(ef)
})

func readELF(f *elf.File) *elfFile {
	e := &elfFile{}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			e.loads = append(e.loads, p.ProgHeader)
		}
	}
	all, _ := f.Symbols()
	dyn, _ := f.DynamicSymbols()
	for _, s := range append(all, dyn...) {
		if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Value != 0 && s.Section != elf.SHN_UNDEF {
			e.syms = append(e.syms, symbol{addr: s.Value, size: s.Size, name: s.Name})
		}
	}
	e.syms.sorted()
	// .gopclntab names the functions of Go binaries stripped of .symtab.
	if pcln, text := f.Section(".gopclntab"), f.Section(".text"); pcln != nil && text != nil {
		if data, err := pcln.Data(); err == nil {
			if t, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr)); err == nil {
				e.gosym = t
			}
		}
	}
	return e
}

// name looks up a file offset as a virtual address of its PT_LOAD segment, in Go's table first.
func (e *elfFile) name(off uint64) (string, bool) {
	for _, p := range e.loads {
		if off < p.Off || off >= p.Off+p.Filesz {
			continue
		}
		addr := off - p.Off + p.Vaddr
		if e.gosym != nil {
			if fn := e.gosym.PCToFunc(addr); fn != nil {
				return fn.Name, true
			}
		}
		return e.syms.lookup(addr)
	}
	return "", false
}

// mapping is an executable mapping of /proc/<pid>/maps.
type mapping struct {
	start, end, off uint64
	dev, inode      string // inode "0" = not a file
	path            string
}

func parseMaps(r io.Reader) []mapping {
	var out []mapping
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || len(f[1]) < 3 || f[1][2] != 'x' {
			continue
		}
		lo, hi, _ := strings.Cut(f[0], "-")
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		off, err3 := strconv.ParseUint(f[2], 16, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		out = append(out, mapping{
			start: start, end: end, off: off, dev: f[3], inode: f[4], path: strings.Join(f[5:], " "),
		})
	}
	return out
}

// process is what names the frames of one process.
type process struct {
	pid     int
	command string
	maps    []mapping
	perfMap symbols
}

// resolver names the frames of one profile, with caches for its duration.
type resolver struct {
	kernel symbols
	procs  map[int]*process
	files  map[string]*elfFile // by dev:inode; nil if not readable as ELF
}

func newResolver(kernel symbols) *resolver {
	return &resolver{kernel: kernel, procs: map[int]*process{}, files: map[string]*elfFile{}}
}

// process reads a process's command, mappings and perf map. A process that exited has none: its
// frames stay unnamed.
func (r *resolver) process(pid int) *process {
	if p, ok := r.procs[pid]; ok {
		return p
	}
	p := &process{pid: pid}
	r.procs[pid] = p
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	if b, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		p.command = strings.TrimSpace(string(b))
	}
	if f, err := os.Open(filepath.Join(dir, "maps")); err == nil {
		p.maps = parseMaps(f)
		f.Close()
	}
	// A JIT names its perf map by its PID in the container's PID namespace.
	if nspid := nsPID(dir); nspid != "" {
		if f, err := os.Open(filepath.Join(dir, "root", "tmp", "perf-"+nspid+".map")); err == nil {
			p.perfMap = parsePerfMap(f)
			f.Close()
		}
	}
	return p
}

// nsPID returns the innermost PID of the process at dir, from NSpid in its status.
func nsPID(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "NSpid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return f[len(f)-1]
			}
		}
	}
	return ""
}

// file opens the ELF file of mapping m, through map_files so that deleted files and files in the
// container's mount namespace are found.
func (r *resolver) file(p *process, m *mapping) *elfFile {
	key := m.dev + ":" + m.inode
	if e, ok := r.files[key]; ok {
		return e
	}
	dir := filepath.Join(procRoot, strconv.Itoa(p.pid))
	e, err := openELF(filepath.Join(dir, "map_files", fmt.Sprintf("%x-%x", m.start, m.end)))
	if err != nil {
		e, _ = openELF(filepath.Join(dir, "root", strings.TrimSuffix(m.path, " (deleted)")))
	}
	r.files[key] = e
	return e
}

// userFrame names a user address of process p. A caller's frame holds a return address, which can be
// past the end of the call: look it up at addr-1.
func (r *resolver) userFrame(p *process, addr uint64, caller bool) (string, bool) {
	at := lookupAt(addr, caller)
	i := slices.IndexFunc(p.maps, func(m mapping) bool { return addr >= m.start && addr < m.end })
	if i >= 0 && p.maps[i].path == "[vdso]" {
		// One ELF image mapped from its start. Only its entry points have symbols.
		if e := vdso(); e != nil {
			if name, ok := e.name(lookupAt(addr-p.maps[i].start, caller)); ok {
				return name, true
			}
		}
		return "[vdso]", true
	}
	if i < 0 || p.maps[i].inode == "0" {
		if name, ok := p.perfMap.lookup(at); ok {
			return name, true
		}
		if i >= 0 && p.maps[i].path != "" {
			return fmt.Sprintf("%s+0x%x", p.maps[i].path, addr-p.maps[i].start), false
		}
		return fmt.Sprintf("0x%x", addr), false
	}
	m := &p.maps[i]
	off := addr - m.start + m.off
	if e := r.file(p, m); e != nil {
		if name, ok := e.name(lookupAt(off, caller)); ok {
			return name, true
		}
	}
	return fmt.Sprintf("%s+0x%x", filepath.Base(strings.TrimSuffix(m.path, " (deleted)")), off), false
}

// frames names a sample's stacks, kernel frames first, leaf first. resolved is false when the leaf
// user frame has no name.
func (r *resolver) frames(p *process, user, kernel []uint64) (frames []string, resolved bool) {
	resolved = true
	for i, addr := range kernel {
		name, ok := r.kernel.lookup(lookupAt(addr, i > 0))
		if !ok {
			name = fmt.Sprintf("0x%x", addr)
		}
		frames = append(frames, name+" [k]")
	}
	for i, addr := range user {
		name, ok := r.userFrame(p, addr, i > 0)
		if i == 0 {
			resolved = ok
		}
		frames = append(frames, name)
	}
	return frames, resolved
}

func lookupAt(addr uint64, caller bool) uint64 {
	if caller && addr > 0 {
		return addr - 1
	}
	return addr
}
