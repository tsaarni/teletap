package resource

import (
	"bufio"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var procRoot = "/proc"

// clockTicks is USER_HZ, the unit of the times in /proc/<pid>/stat. It is 100 on every Linux architecture.
const clockTicks = 100

type procSample struct {
	pid         int
	command     string
	cpuTicks    uint64 // utime + stime
	minflt      uint64
	majflt      uint64
	threads     int
	vsize       uint64
	rss         uint64
	voluntary   uint64
	involuntary uint64
	io          map[string]uint64
	fds         int
	smaps       []Smaps
	threadStats map[int]threadSample
}

type threadSample struct {
	name       string
	runNs      uint64
	waitNs     uint64
	migrations *uint64
}

// ProcessStats is the JSON form of a process's stats.
type ProcessStats struct {
	PID                 int             `json:"pid"`
	Command             string          `json:"command"`
	CPU                 ProcessCPU      `json:"cpu"`
	Memory              ProcessMemory   `json:"memory"`
	Disk                *ProcessDisk    `json:"disk,omitempty"`
	Paging              Paging          `json:"paging"`
	ContextSwitches     ContextSwitches `json:"context_switches"`
	ThreadCount         int             `json:"thread_count"`
	FileDescriptorCount int             `json:"file_descriptor_count"`
	Smaps               any             `json:"smaps,omitempty"`
	Threads             []ThreadStats   `json:"threads,omitempty"`
}

// ProcessCPU is the CPU use of a process.
type ProcessCPU struct {
	UsageCores *float64 `json:"usage_cores,omitempty"`
	TimeS      float64  `json:"time_s"`
}

// ProcessMemory is the resident and virtual memory of a process.
type ProcessMemory struct {
	UsageBytes   uint64 `json:"usage_bytes"`
	VirtualBytes uint64 `json:"virtual_bytes"`
}

// ProcessDisk is the I/O of a process, from /proc/<pid>/io. Chars count all read and write syscalls, page cache included.
type ProcessDisk struct {
	ReadBytes     uint64 `json:"read_bytes"`
	WriteBytes    uint64 `json:"write_bytes"`
	ReadChars     uint64 `json:"read_chars"`
	WriteChars    uint64 `json:"write_chars"`
	ReadSyscalls  uint64 `json:"read_syscalls"`
	WriteSyscalls uint64 `json:"write_syscalls"`
}

// ContextSwitches counts the times a process gave up the CPU (voluntary) or was preempted.
type ContextSwitches struct {
	Voluntary   uint64 `json:"voluntary"`
	Involuntary uint64 `json:"involuntary"`
}

// ThreadStats is the CPU use of a thread.
type ThreadStats struct {
	TID  int       `json:"tid"`
	Name string    `json:"name"`
	CPU  ThreadCPU `json:"cpu"`
}

// ThreadCPU is the scheduler stats of a thread. Migrations is nil without CONFIG_SCHED_DEBUG.
type ThreadCPU struct {
	UsageCores *float64 `json:"usage_cores,omitempty"`
	TimeS      float64  `json:"time_s"`
	WaitS      float64  `json:"wait_s"`
	Migrations *uint64  `json:"migrations,omitempty"`
}

// Smaps holds the fields of /proc/<pid>/smaps in bytes, summed over the mappings of one path, or over all
// mappings for smaps_rollup (no path, and no size).
type Smaps struct {
	Path              string `json:"path,omitempty"`
	SizeBytes         uint64 `json:"size_bytes,omitempty"`
	RSSBytes          uint64 `json:"rss_bytes"`
	PSSBytes          uint64 `json:"pss_bytes"`
	PSSDirtyBytes     uint64 `json:"pss_dirty_bytes"`
	SharedCleanBytes  uint64 `json:"shared_clean_bytes"`
	SharedDirtyBytes  uint64 `json:"shared_dirty_bytes"`
	PrivateCleanBytes uint64 `json:"private_clean_bytes"`
	PrivateDirtyBytes uint64 `json:"private_dirty_bytes"`
	ReferencedBytes   uint64 `json:"referenced_bytes"`
	AnonymousBytes    uint64 `json:"anonymous_bytes"`
	LazyFreeBytes     uint64 `json:"lazyfree_bytes"`
	AnonHugePageBytes uint64 `json:"anon_hugepages_bytes"`
	SwapBytes         uint64 `json:"swap_bytes"`
	SwapPSSBytes      uint64 `json:"swap_pss_bytes"`
	LockedBytes       uint64 `json:"locked_bytes"`
}

// readProcs reads the processes of a cgroup and its child cgroups whose command matches o.Processes.
// Processes that exit while being read are left out.
func readProcs(dir string, o Options) map[int]*procSample {
	out := map[int]*procSample{}
	for _, pid := range CgroupPIDs(dir) {
		p, err := readProc(pid, o)
		if err == nil && MatchAny(o.Processes, p.command) {
			out[pid] = p
		}
	}
	return out
}

// CgroupPIDs returns the processes of a cgroup directory and its child cgroups.
func CgroupPIDs(dir string) []int {
	var pids []int
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(p, "cgroup.procs"))
		if err != nil {
			return nil
		}
		for f := range strings.FieldsSeq(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil {
				pids = append(pids, pid)
			}
		}
		return nil
	})
	return pids
}

func readProc(pid int, o Options) (*procSample, error) {
	dir := fmt.Sprintf("%s/%d", procRoot, pid)
	b, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return nil, err
	}
	p, err := parseStat(string(b))
	if err != nil {
		return nil, err
	}
	p.pid = pid
	if !MatchAny(o.Processes, p.command) {
		return p, nil
	}
	if b, err := os.ReadFile(dir + "/status"); err == nil {
		st := parseColon(string(b))
		p.voluntary, p.involuntary = st["voluntary_ctxt_switches"], st["nonvoluntary_ctxt_switches"]
	}
	if b, err := os.ReadFile(dir + "/io"); err == nil {
		p.io = parseColon(string(b))
	}
	if fds, err := os.ReadDir(dir + "/fd"); err == nil {
		p.fds = len(fds)
	}
	switch o.Smaps {
	case "rollup":
		if b, err := os.ReadFile(dir + "/smaps_rollup"); err == nil {
			p.smaps = parseSmaps(string(b), true)
		}
	case "mappings":
		if b, err := os.ReadFile(dir + "/smaps"); err == nil {
			p.smaps = parseSmaps(string(b), false)
		}
	}
	if len(o.Threads) > 0 {
		p.threadStats = readThreads(dir, o.Threads)
	}
	return p, nil
}

// parseStat parses /proc/<pid>/stat. The command is in parentheses and may contain spaces and
// parentheses, so the fields are counted from the last ')'.
func parseStat(s string) (*procSample, error) {
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return nil, fmt.Errorf("invalid stat %q", s)
	}
	f := strings.Fields(s[end+1:])
	// f[0] is field 3 (state) of proc_pid_stat(5).
	field := func(n int) uint64 {
		if n-3 >= len(f) {
			return 0
		}
		v, _ := strconv.ParseUint(f[n-3], 10, 64)
		return v
	}
	if len(f) < 22 {
		return nil, fmt.Errorf("short stat %q", s)
	}
	return &procSample{
		command:  s[open+1 : end],
		minflt:   field(10),
		majflt:   field(12),
		cpuTicks: field(14) + field(15),
		threads:  int(field(20)),
		vsize:    field(23),
		rss:      field(24) * uint64(os.Getpagesize()),
	}, nil
}

// parseColon parses "key: value" lines such as /proc/<pid>/status, io and sched, keeping the numeric values.
func parseColon(s string) map[string]uint64 {
	m := map[string]uint64{}
	for line := range strings.Lines(s) {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
			m[strings.TrimSpace(k)] = n
		}
	}
	return m
}

var smapsHeader = regexp.MustCompile(`^[0-9a-f]+-[0-9a-f]+ \S+ \S+ \S+ \S+\s*(.*)$`)

// parseSmaps sums smaps fields per mapped path. Anonymous mappings are "[anon]". With rollup, all is one entry without a path.
func parseSmaps(s string, rollup bool) []Smaps {
	byPath := map[string]*Smaps{}
	var cur *Smaps
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := sc.Text()
		if m := smapsHeader.FindStringSubmatch(line); m != nil {
			p := m[1]
			if rollup {
				p = ""
			} else if p == "" {
				p = "[anon]"
			}
			if byPath[p] == nil {
				byPath[p] = &Smaps{Path: p}
			}
			cur = byPath[p]
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || cur == nil {
			continue
		}
		f := strings.Fields(v)
		if len(f) != 2 || f[1] != "kB" {
			continue
		}
		n, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		if field := smapsField(cur, k); field != nil {
			*field += n * 1024
		}
	}
	out := make([]Smaps, 0, len(byPath))
	for _, p := range slices.Sorted(maps.Keys(byPath)) {
		out = append(out, *byPath[p])
	}
	return out
}

func smapsField(s *Smaps, key string) *uint64 {
	switch key {
	case "Size":
		return &s.SizeBytes
	case "Rss":
		return &s.RSSBytes
	case "Pss":
		return &s.PSSBytes
	case "Pss_Dirty":
		return &s.PSSDirtyBytes
	case "Shared_Clean":
		return &s.SharedCleanBytes
	case "Shared_Dirty":
		return &s.SharedDirtyBytes
	case "Private_Clean":
		return &s.PrivateCleanBytes
	case "Private_Dirty":
		return &s.PrivateDirtyBytes
	case "Referenced":
		return &s.ReferencedBytes
	case "Anonymous":
		return &s.AnonymousBytes
	case "LazyFree":
		return &s.LazyFreeBytes
	case "AnonHugePages":
		return &s.AnonHugePageBytes
	case "Swap":
		return &s.SwapBytes
	case "SwapPss":
		return &s.SwapPSSBytes
	case "Locked":
		return &s.LockedBytes
	}
	return nil
}

// readThreads reads the scheduler stats of the threads whose name matches. The migration count needs
// /proc/<pid>/task/<tid>/sched, which only kernels with CONFIG_SCHED_DEBUG have.
func readThreads(dir string, patterns []string) map[int]threadSample {
	out := map[int]threadSample{}
	entries, _ := os.ReadDir(dir + "/task")
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		td := dir + "/task/" + e.Name()
		comm, err := os.ReadFile(td + "/comm")
		name := strings.TrimSpace(string(comm))
		if err != nil || !MatchAny(patterns, name) {
			continue
		}
		b, err := os.ReadFile(td + "/schedstat")
		f := strings.Fields(string(b))
		if err != nil || len(f) < 2 {
			continue
		}
		t := threadSample{name: name}
		t.runNs, _ = strconv.ParseUint(f[0], 10, 64)
		t.waitNs, _ = strconv.ParseUint(f[1], 10, 64)
		if b, err := os.ReadFile(td + "/sched"); err == nil {
			if v, ok := parseColon(string(b))["se.nr_migrations"]; ok {
				t.migrations = &v
			}
		}
		out[tid] = t
	}
	return out
}

func (p *procSample) stats(prev *procSample, window float64) ProcessStats {
	st := ProcessStats{
		PID:                 p.pid,
		Command:             p.command,
		CPU:                 ProcessCPU{TimeS: seconds(float64(p.cpuTicks) / clockTicks)},
		Memory:              ProcessMemory{UsageBytes: p.rss, VirtualBytes: p.vsize},
		Paging:              Paging{FaultsMinor: p.minflt, FaultsMajor: p.majflt},
		ContextSwitches:     ContextSwitches{Voluntary: p.voluntary, Involuntary: p.involuntary},
		ThreadCount:         p.threads,
		FileDescriptorCount: p.fds,
	}
	// A pid reused by another process between the reads is not the same process.
	if prev != nil && prev.command != p.command {
		prev = nil
	}
	if prev != nil && window > 0 {
		st.CPU.UsageCores = cores(float64(delta(p.cpuTicks, prev.cpuTicks))/clockTicks, window)
	}
	if p.io != nil {
		st.Disk = &ProcessDisk{
			ReadBytes: p.io["read_bytes"], WriteBytes: p.io["write_bytes"],
			ReadChars: p.io["rchar"], WriteChars: p.io["wchar"],
			ReadSyscalls: p.io["syscr"], WriteSyscalls: p.io["syscw"],
		}
	}
	switch {
	case len(p.smaps) == 1 && p.smaps[0].Path == "":
		st.Smaps = p.smaps[0]
	case len(p.smaps) > 0:
		st.Smaps = p.smaps
	}
	for _, tid := range slices.Sorted(maps.Keys(p.threadStats)) {
		t := p.threadStats[tid]
		ts := ThreadStats{TID: tid, Name: t.name, CPU: ThreadCPU{
			TimeS: seconds(float64(t.runNs) / 1e9), WaitS: seconds(float64(t.waitNs) / 1e9), Migrations: t.migrations,
		}}
		if prev != nil && window > 0 {
			if old, ok := prev.threadStats[tid]; ok && old.name == t.name {
				ts.CPU.UsageCores = cores(float64(delta(t.runNs, old.runNs))/1e9, window)
			}
		}
		st.Threads = append(st.Threads, ts)
	}
	return st
}

func sortedPIDs(m map[int]*procSample) []int { return slices.Sorted(maps.Keys(m)) }

// MatchAny reports whether s matches one of the patterns, with the syntax of path.Match.
func MatchAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}
