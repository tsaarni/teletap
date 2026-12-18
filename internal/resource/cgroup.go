package resource

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var cgroupRoot = "/sys/fs/cgroup"

type cgroupSample struct {
	cpu       map[string]uint64 // cpu.stat
	cpuMax    string
	cpus      string
	memory    uint64
	memStat   map[string]uint64
	memEvents map[string]uint64
	memPeak   *uint64
	memMax    *uint64
	memHigh   *uint64
	pids      uint64
	pidsMax   *uint64
	io        Disk
	psi       map[string]psi // by resource: cpu, memory, io
}

type psi struct {
	some, full psiLine
	hasFull    bool
}

type psiLine struct {
	avg10 float64
	total uint64 // microseconds
}

// readCgroup reads the files of a cgroup v2 directory. Only memory.current is required: controllers that
// are not enabled for the cgroup leave their fields empty.
func readCgroup(dir string) (cgroupSample, error) {
	var s cgroupSample
	var err error
	if s.memory, err = readUint(dir, "memory.current"); err != nil {
		return s, err
	}
	s.cpu, _ = readKeyed(dir, "cpu.stat")
	s.cpuMax, _ = readString(dir, "cpu.max")
	s.cpus, _ = readString(dir, "cpuset.cpus.effective")
	s.memStat, _ = readKeyed(dir, "memory.stat")
	s.memEvents, _ = readKeyed(dir, "memory.events")
	s.memPeak = readLimit(dir, "memory.peak")
	s.memMax = readLimit(dir, "memory.max")
	s.memHigh = readLimit(dir, "memory.high")
	s.pids, _ = readUint(dir, "pids.current")
	s.pidsMax = readLimit(dir, "pids.max")
	s.io, _ = readIOStat(dir)
	s.psi = map[string]psi{}
	for _, r := range []string{"cpu", "memory", "io"} {
		if p, err := readPSI(dir, r+".pressure"); err == nil {
			s.psi[r] = p
		}
	}
	return s, nil
}

func (s *cgroupSample) stats(prev *cgroupSample, window float64, st *ContainerStats) {
	us := func(m map[string]uint64, k string) float64 { return seconds(float64(m[k]) / 1e6) }
	cpu := &CPU{
		TimeS:      us(s.cpu, "usage_usec"),
		UserS:      us(s.cpu, "user_usec"),
		SystemS:    us(s.cpu, "system_usec"),
		ThrottledS: us(s.cpu, "throttled_usec"),
		CPUs:       s.cpus,
	}
	if quota, period, ok := parseCPUMax(s.cpuMax); ok {
		cpu.LimitCores = new(Round(quota/period, 4))
	}
	if prev != nil && window > 0 {
		cpu.UsageCores = cores(float64(delta(s.cpu["usage_usec"], prev.cpu["usage_usec"]))/1e6, window)
		periods := delta(s.cpu["nr_periods"], prev.cpu["nr_periods"])
		cpu.ThrottledPct = pct(float64(delta(s.cpu["nr_throttled"], prev.cpu["nr_throttled"])), float64(periods))
	}
	st.CPU = cpu

	ms := s.memStat
	ws := s.memory - min(s.memory, ms["inactive_file"])
	mem := &Memory{
		UsageBytes:      s.memory,
		WorkingSetBytes: ws,
		AnonBytes:       ms["anon"],
		FileBytes:       ms["file"],
		ShmemBytes:      ms["shmem"],
		PeakBytes:       s.memPeak,
		LimitBytes:      s.memMax,
		HighBytes:       s.memHigh,
		OOMKills:        s.memEvents["oom_kill"],
		HighEvents:      s.memEvents["high"],
	}
	if k, ok := ms["kernel"]; ok {
		mem.KernelBytes = new(k)
	}
	if s.memMax != nil {
		mem.LimitUtilizationPct = pct(float64(ws), float64(*s.memMax))
	}
	st.Memory = mem
	st.Paging = &Paging{FaultsMinor: ms["pgfault"] - min(ms["pgfault"], ms["pgmajfault"]), FaultsMajor: ms["pgmajfault"]}
	st.Pids = &Pids{Count: s.pids, Limit: s.pidsMax}
	st.Disk = &Disk{ReadBytes: s.io.ReadBytes, WriteBytes: s.io.WriteBytes, ReadOperations: s.io.ReadOperations, WriteOperations: s.io.WriteOperations}

	if len(s.psi) == 0 {
		return
	}
	p := &Pressure{}
	set := func(r string, some, full **float64) {
		cur, ok := s.psi[r]
		if !ok {
			return
		}
		if prev == nil || window <= 0 {
			*some = new(cur.some.avg10)
			if cur.hasFull {
				*full = new(cur.full.avg10)
			}
			return
		}
		old, ok := prev.psi[r]
		if !ok {
			return
		}
		*some = pct(float64(delta(cur.some.total, old.some.total))/1e6, window)
		if cur.hasFull {
			*full = pct(float64(delta(cur.full.total, old.full.total))/1e6, window)
		}
	}
	set("cpu", &p.CPUSomePct, &p.CPUFullPct)
	set("memory", &p.MemorySomePct, &p.MemoryFullPct)
	set("io", &p.IOSomePct, &p.IOFullPct)
	st.Pressure = p
}

// parseCPUMax parses cpu.max, "<quota> <period>" in microseconds. ok is false without a limit.
func parseCPUMax(s string) (quota, period float64, ok bool) {
	f := strings.Fields(s)
	if len(f) != 2 || f[0] == "max" {
		return 0, 0, false
	}
	q, err1 := strconv.ParseFloat(f[0], 64)
	p, err2 := strconv.ParseFloat(f[1], 64)
	if err1 != nil || err2 != nil || p <= 0 {
		return 0, 0, false
	}
	return q, p, true
}

func readString(dir, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return strings.TrimSpace(string(b)), err
}

func readUint(dir, name string) (uint64, error) {
	s, err := readString(dir, name)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(s, 10, 64)
}

// readLimit reads a file holding a number or "max". It returns nil for "max" or when the file is missing.
func readLimit(dir, name string) *uint64 {
	v, err := readUint(dir, name)
	if err != nil {
		return nil
	}
	return &v
}

// readKeyed reads a file of "key value" lines, such as memory.stat.
func readKeyed(dir, name string) (map[string]uint64, error) {
	s, err := readString(dir, name)
	if err != nil {
		return nil, err
	}
	return parseKeyed(s), nil
}

func parseKeyed(s string) map[string]uint64 {
	m := map[string]uint64{}
	for line := range strings.Lines(s) {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
			m[f[0]] = v
		}
	}
	return m
}

// readIOStat sums io.stat over all devices. Lines are "<major>:<minor> rbytes=N wbytes=N rios=N wios=N ...".
func readIOStat(dir string) (Disk, error) {
	s, err := readString(dir, "io.stat")
	if err != nil {
		return Disk{}, err
	}
	return parseIOStat(s), nil
}

func parseIOStat(s string) Disk {
	var d Disk
	for line := range strings.Lines(s) {
		f := strings.Fields(line)
		for _, kv := range f[min(1, len(f)):] {
			k, v, ok := strings.Cut(kv, "=")
			n, err := strconv.ParseUint(v, 10, 64)
			if !ok || err != nil {
				continue
			}
			switch k {
			case "rbytes":
				d.ReadBytes += n
			case "wbytes":
				d.WriteBytes += n
			case "rios":
				d.ReadOperations += n
			case "wios":
				d.WriteOperations += n
			}
		}
	}
	return d
}

// readPSI reads a pressure file:
//
//	some avg10=0.00 avg60=0.00 avg300=0.00 total=551877203
//	full avg10=0.00 avg60=0.00 avg300=0.00 total=354775582
func readPSI(dir, name string) (psi, error) {
	s, err := readString(dir, name)
	if err != nil {
		return psi{}, err
	}
	return parsePSI(s)
}

func parsePSI(s string) (psi, error) {
	var p psi
	hasSome := false
	for line := range strings.Lines(s) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		var l psiLine
		for _, kv := range f[1:] {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "avg10":
				l.avg10, _ = strconv.ParseFloat(v, 64)
			case "total":
				l.total, _ = strconv.ParseUint(v, 10, 64)
			}
		}
		switch f[0] {
		case "some":
			p.some, hasSome = l, true
		case "full":
			p.full, p.hasFull = l, true
		}
	}
	if !hasSome {
		return psi{}, fmt.Errorf("no some line in %q", s)
	}
	return p, nil
}

// ParseCPUList parses a kernel CPU list such as "0-3,5", as in cpuset.cpus.
func ParseCPUList(s string) ([]int, error) {
	var cpus []int
	for part := range strings.SplitSeq(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 0 {
			return nil, fmt.Errorf("invalid CPU list %q", s)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return nil, fmt.Errorf("invalid CPU list %q", s)
			}
		}
		for c := a; c <= b; c++ {
			cpus = append(cpus, c)
		}
	}
	return cpus, nil
}
