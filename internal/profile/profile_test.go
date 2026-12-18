package profile

import (
	"debug/elf"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
)

func TestParseCPUList(t *testing.T) {
	got, err := parseCPUList("0-2,5,7-8")
	if err != nil || !slices.Equal(got, []int{0, 1, 2, 5, 7, 8}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "a", "3-1", "1-"} {
		if _, err := parseCPUList(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestKallsyms(t *testing.T) {
	syms := parseKallsyms(strings.NewReader(`ffffffff81000200 T do_syscall_64
ffffffff81000000 T _stext
ffffffff81000100 d some_data
ffffffffc0001000 t nf_hook	[nf_tables]
`))
	for addr, want := range map[uint64]string{
		0xffffffff81000000: "_stext",
		0xffffffff81000150: "_stext",
		0xffffffff81000210: "do_syscall_64",
		0xffffffffc0001004: "nf_hook",
	} {
		if got, ok := syms.lookup(addr); !ok || got != want {
			t.Errorf("%x: got %q, %v, want %q", addr, got, ok, want)
		}
	}
	if _, ok := syms.lookup(0xffffffff80000000); ok {
		t.Error("address before the first symbol has a name")
	}
	if hidden := parseKallsyms(strings.NewReader("0000000000000000 T _stext\n")); len(hidden) != 0 {
		t.Errorf("zero addresses kept: %v", hidden)
	}
}

func TestPerfMap(t *testing.T) {
	syms := parsePerfMap(strings.NewReader("7f0000001000 40 LFoo;::bar\n0x7f0000002000 0x10 Interpreter\nbad line\n"))
	if got, ok := syms.lookup(0x7f000000103f); !ok || got != "LFoo;::bar" {
		t.Errorf("got %q, %v", got, ok)
	}
	if _, ok := syms.lookup(0x7f0000001040); ok {
		t.Error("address past the symbol's size has a name")
	}
	if got, _ := syms.lookup(0x7f0000002008); got != "Interpreter" {
		t.Errorf("got %q", got)
	}
}

func TestParseMaps(t *testing.T) {
	maps := parseMaps(strings.NewReader(`00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/my app
00651000-00652000 rw-p 00051000 08:02 173521 /usr/bin/my app
7f2c00000000-7f2c00010000 rwxp 00000000 00:00 0
7ffd0e5f2000-7ffd0e5f4000 r-xp 00000000 00:00 0 [vdso]
`))
	want := []mapping{
		{start: 0x400000, end: 0x452000, dev: "08:02", inode: "173521", path: "/usr/bin/my app"},
		{start: 0x7f2c00000000, end: 0x7f2c00010000, dev: "00:00", inode: "0"},
		{start: 0x7ffd0e5f2000, end: 0x7ffd0e5f4000, dev: "00:00", inode: "0", path: "[vdso]"},
	}
	if !reflect.DeepEqual(maps, want) {
		t.Errorf("got %+v", maps)
	}
}

func TestUserFrame(t *testing.T) {
	r := newResolver(nil)
	p := r.process(os.Getpid())
	if p.command == "" || len(p.maps) == 0 {
		t.Fatalf("own process not read: %+v", p)
	}
	addr := uint64(reflect.ValueOf(TestUserFrame).Pointer())
	for _, caller := range []bool{false, true} {
		name, ok := r.userFrame(p, addr+8, caller)
		if !ok || name != "github.com/tsaarni/teletap/internal/profile.TestUserFrame" {
			t.Errorf("caller %v: got %q, %v", caller, name, ok)
		}
	}
	p.maps = append(p.maps, mapping{start: 0x1000, end: 0x2000, dev: "00:00", inode: "0"})
	p.perfMap = symbols{{addr: 0x1800, size: 0x100, name: "jitted"}}
	if name, ok := r.userFrame(p, 0x1810, false); !ok || name != "jitted" {
		t.Errorf("perf map: got %q, %v", name, ok)
	}
	if name, ok := r.userFrame(p, 0x1010, false); ok || name != "0x1010" {
		t.Errorf("anonymous: got %q, %v", name, ok)
	}
	v := slices.IndexFunc(p.maps, func(m mapping) bool { return m.path == "[vdso]" })
	if v < 0 {
		t.Fatal("no [vdso] mapping")
	}
	// Offset 0x10 is in the ELF header, in no function.
	if name, ok := r.userFrame(p, p.maps[v].start+0x10, false); !ok || name != "[vdso]" {
		t.Errorf("vDSO internals: got %q, %v", name, ok)
	}
}

func TestReport(t *testing.T) {
	r := newResolver(symbols{{addr: 0x100, name: "do_syscall_64"}})
	r.procs[10] = &process{pid: 10, command: "server", maps: []mapping{
		{start: 0x1000, end: 0x2000, dev: "08:01", inode: "5", path: "/lib/libx.so"},
	}}
	r.files["08:01:5"] = &elfFile{
		loads: []elf.ProgHeader{{Off: 0, Vaddr: 0, Filesz: 0x1000}},
		syms:  symbols{{addr: 0x100, size: 0x80, name: "work"}, {addr: 0x200, size: 0x80, name: "main"}},
	}
	r.procs[11] = &process{pid: 11, command: "sidecar"}
	targets := []resource.Target{{
		Pod:        &pods.Pod{Namespace: "demo", Name: "echo"},
		Containers: []pods.Container{{Name: "app"}, {Name: "side"}},
	}}
	owners := map[uint64]owner{1: {container: "app"}, 2: {container: "side"}}
	counts := []stackCount{
		{cgroup: 1, pid: 10, user: []uint64{0x1110, 0x1210}, n: 6},
		{cgroup: 1, pid: 10, user: []uint64{0x1210}, kernel: []uint64{0x110}, n: 2},
		{cgroup: 1, pid: 10, user: []uint64{0x1900, 0x1210}, n: 2},
		{cgroup: 2, pid: 11, user: []uint64{0x5000}, n: 1},
	}
	o := Options{Duration: 2 * time.Second, FrequencyHz: 10, Top: 2}
	p := &Profiler{node: "worker"}
	rows := p.report(r, targets, owners, counts, map[uint64]uint64{1: 3}, o, time.Unix(0, 0))

	if len(rows) != 1 || rows[0].Pod != "demo/echo" || rows[0].Lost != 3 || len(rows[0].Containers) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	app := rows[0].Containers[0].Processes
	if len(app) != 1 {
		t.Fatalf("app processes: %+v", app)
	}
	got := app[0]
	if got.Samples != 10 || got.UsageCores != 0.5 || got.UnresolvedPct != 20 {
		t.Errorf("process: %+v", got)
	}
	wantFuncs := []Function{
		{Name: "work", SelfPct: 60, TotalPct: 60},
		{Name: "do_syscall_64 [k]", SelfPct: 20, TotalPct: 20},
	}
	if !reflect.DeepEqual(got.Functions, wantFuncs) {
		t.Errorf("functions: %+v", got.Functions)
	}
	wantStacks := []Stack{
		{Pct: 60, Samples: 6, Frames: []string{"work", "main"}},
		{Pct: 20, Samples: 2, Frames: []string{"do_syscall_64 [k]", "main"}},
	}
	if !reflect.DeepEqual(got.Stacks, wantStacks) {
		t.Errorf("stacks: %+v", got.Stacks)
	}
	if side := rows[0].Containers[1].Processes; len(side) != 1 || side[0].Stacks[0].Frames[0] != "0x5000" {
		t.Errorf("side: %+v", side)
	}

	o.Processes = []string{"serv*"}
	rows = p.report(r, targets, owners, counts, nil, o, time.Unix(0, 0))
	if len(rows[0].Containers[0].Processes) != 1 || len(rows[0].Containers[1].Processes) != 0 {
		t.Errorf("processes filter: %+v", rows[0].Containers)
	}
}

func TestVDSO(t *testing.T) {
	e := vdso()
	if e == nil {
		t.Fatal("vDSO not read")
	}
	i := slices.IndexFunc(e.syms, func(s symbol) bool { return strings.HasSuffix(s.name, "_clock_gettime") })
	if i < 0 {
		t.Fatalf("no clock_gettime in %v", e.syms)
	}
	// The image is mapped from its start: the symbol's address is its offset in the mapping. An alias
	// at the same address may name it.
	if name, ok := e.name(e.syms[i].addr - e.loads[0].Vaddr + e.loads[0].Off); !ok || !strings.HasSuffix(name, "clock_gettime") {
		t.Errorf("name at %s = %q, %v", e.syms[i].name, name, ok)
	}
}

func TestSymbolAliases(t *testing.T) {
	syms := symbols{{addr: 0x20, name: "next"}, {addr: 0x10, name: "__vdso_clock_gettime"}, {addr: 0x10, name: "clock_gettime"}}.sorted()
	if name, _ := syms.lookup(0x10); name != "clock_gettime" {
		t.Errorf("lookup at the start = %q, want the shortest alias", name)
	}
	if name, _ := syms.lookup(0x18); name != "clock_gettime" {
		t.Errorf("lookup inside = %q, want the shortest alias", name)
	}
}
