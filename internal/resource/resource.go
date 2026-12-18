// Package resource reads the CPU, memory, pressure and I/O stats of containers from cgroup v2, and of their
// processes, threads and files from /proc.
package resource

import (
	"errors"
	"fmt"
	"math"
	"path"
	"path/filepath"
	"slices"
	"time"
)

// Options selects the stats that cost more to read. The zero value reads the container's cgroup only.
type Options struct {
	Processes   []string // comm patterns of the processes to read
	Smaps       string   // "", "rollup" or "mappings"
	Threads     []string // name patterns of the threads to read, of the processes
	Mountpoints []string // paths in the container; "*" for the directory mounts on a disk
	Files       []string // patterns of paths in the container, with ** for any directories
	Perf        bool     // hardware counters, counted from the first read of a Sampler
}

// Validate checks the patterns and that process details come with Processes.
func (o Options) Validate() error {
	switch o.Smaps {
	case "", "rollup", "mappings":
	default:
		return fmt.Errorf("invalid smaps %q: want rollup or mappings", o.Smaps)
	}
	if len(o.Processes) == 0 && (o.Smaps != "" || len(o.Threads) > 0) {
		return errors.New("smaps and threads need processes")
	}
	for _, p := range append(append([]string{}, o.Processes...), o.Threads...) {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("invalid pattern %q", p)
		}
	}
	for _, p := range append(append([]string{}, o.Mountpoints...), o.Files...) {
		if !filepath.IsAbs(p) && !(p == "*" && slices.Contains(o.Mountpoints, p)) {
			return fmt.Errorf("path %q is not absolute", p)
		}
	}
	for _, p := range o.Files {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("invalid pattern %q", p)
		}
	}
	return nil
}

// Sample is the raw state of one container at one time. Stats turns two of them into rates.
type Sample struct {
	At      time.Time
	name    string
	pid     int
	cg      cgroupSample
	procs   map[int]*procSample
	fs      []Filesystem
	files   []Files
	perf    *perfReading
	perfErr string
}

// Read reads a container from its cgroup, relative to /sys/fs/cgroup, and main process pid. It fails only
// on an unreadable cgroup; unreadable processes and paths are left out.
func Read(name string, pid int, cgroup string, o Options) (*Sample, error) {
	s := &Sample{At: time.Now(), name: name, pid: pid}
	dir := filepath.Join(cgroupRoot, cgroup)
	var err error
	if s.cg, err = readCgroup(dir); err != nil {
		return nil, err
	}
	if len(o.Processes) > 0 {
		s.procs = readProcs(dir, o)
	}
	root := fmt.Sprintf("%s/%d/root", procRoot, pid)
	s.fs = readFilesystems(pid, root, o.Mountpoints)
	for _, p := range o.Files {
		s.files = append(s.files, sizeFiles(root, p))
	}
	return s, nil
}

// Stats returns the stats of cur, with rates over the time since prev. With a nil prev the rates are left
// out and pressure is the kernel's 10-second average.
func Stats(prev, cur *Sample) ContainerStats {
	window := 0.0
	if prev != nil {
		window = cur.At.Sub(prev.At).Seconds()
	}
	st := ContainerStats{Name: cur.name, PID: cur.pid, Filesystems: cur.fs, Files: cur.files}
	var pcg *cgroupSample
	if prev != nil {
		pcg = &prev.cg
	}
	cur.cg.stats(pcg, window, &st)
	st.Perf = perfStats(prev, cur)
	for _, pid := range sortedPIDs(cur.procs) {
		var pp *procSample
		if prev != nil {
			pp = prev.procs[pid]
		}
		st.Processes = append(st.Processes, cur.procs[pid].stats(pp, window))
	}
	return st
}

// ContainerStats is the JSON form of a container's stats. Pointer fields are left out when unknown.
type ContainerStats struct {
	Name        string         `json:"container"`
	PID         int            `json:"pid,omitempty"`
	Error       string         `json:"error,omitempty"`
	CPU         *CPU           `json:"cpu,omitempty"`
	Memory      *Memory        `json:"memory,omitempty"`
	Paging      *Paging        `json:"paging,omitempty"`
	Pressure    *Pressure      `json:"pressure,omitempty"`
	Pids        *Pids          `json:"pids,omitempty"`
	Disk        *Disk          `json:"disk,omitempty"`
	Filesystems []Filesystem   `json:"filesystems,omitempty"`
	Files       []Files        `json:"files,omitempty"`
	Perf        *Perf          `json:"perf,omitempty"`
	Processes   []ProcessStats `json:"processes,omitempty"`
}

// Perf is the hardware counts of a container on all CPUs, since a Sampler first read it. RunningPct
// below 100 means others shared the counters.
type Perf struct {
	Instructions *uint64  `json:"instructions,omitempty"`
	Cycles       *uint64  `json:"cycles,omitempty"`
	RunningPct   *float64 `json:"running_pct,omitempty"`
	Error        string   `json:"error,omitempty"`
}

func perfStats(prev, cur *Sample) *Perf {
	switch {
	case cur.perfErr != "":
		return &Perf{Error: cur.perfErr}
	case cur.perf == nil:
		return nil
	}
	p := &Perf{Instructions: new(cur.perf.instructions), Cycles: new(cur.perf.cycles)}
	if prev != nil && prev.perf != nil {
		p.RunningPct = pct(float64(delta(cur.perf.running, prev.perf.running)), float64(delta(cur.perf.enabled, prev.perf.enabled)))
	}
	return p
}

// CPU is the CPU use of a container. Rates need two reads.
type CPU struct {
	UsageCores   *float64 `json:"usage_cores,omitempty"`
	TimeS        float64  `json:"time_s"`
	UserS        float64  `json:"user_s"`
	SystemS      float64  `json:"system_s"`
	ThrottledPct *float64 `json:"throttled_pct,omitempty"`
	ThrottledS   float64  `json:"throttled_s"`
	LimitCores   *float64 `json:"limit_cores,omitempty"`
	CPUs         string   `json:"cpus,omitempty"`
}

// Memory is the memory use and limits of a container.
type Memory struct {
	UsageBytes          uint64   `json:"usage_bytes"`
	WorkingSetBytes     uint64   `json:"working_set_bytes"`
	AnonBytes           uint64   `json:"anon_bytes"`
	FileBytes           uint64   `json:"file_bytes"`
	ShmemBytes          uint64   `json:"shmem_bytes"`
	KernelBytes         *uint64  `json:"kernel_bytes,omitempty"`
	PeakBytes           *uint64  `json:"peak_bytes,omitempty"`
	LimitBytes          *uint64  `json:"limit_bytes,omitempty"`
	HighBytes           *uint64  `json:"high_bytes,omitempty"`
	LimitUtilizationPct *float64 `json:"limit_utilization_pct,omitempty"`
	OOMKills            uint64   `json:"oom_kills"`
	HighEvents          uint64   `json:"high_events"`
}

// Paging counts page faults.
type Paging struct {
	FaultsMinor uint64 `json:"faults_minor"`
	FaultsMajor uint64 `json:"faults_major"`
}

// Pressure is the share of time tasks waited for a resource (PSI), in percent.
type Pressure struct {
	CPUSomePct    *float64 `json:"cpu_some_pct,omitempty"`
	CPUFullPct    *float64 `json:"cpu_full_pct,omitempty"`
	MemorySomePct *float64 `json:"memory_some_pct,omitempty"`
	MemoryFullPct *float64 `json:"memory_full_pct,omitempty"`
	IOSomePct     *float64 `json:"io_some_pct,omitempty"`
	IOFullPct     *float64 `json:"io_full_pct,omitempty"`
}

// Pids is the number of tasks of a container and their limit.
type Pids struct {
	Count uint64  `json:"count"`
	Limit *uint64 `json:"limit,omitempty"`
}

// Disk is the block device I/O of a container, over all devices.
type Disk struct {
	ReadBytes       uint64 `json:"read_bytes"`
	WriteBytes      uint64 `json:"write_bytes"`
	ReadOperations  uint64 `json:"read_operations"`
	WriteOperations uint64 `json:"write_operations"`
}

// Filesystem is the use of the filesystem holding a path of the container. Device is the disk it is on,
// as major:minor, empty for filesystems without one (tmpfs, NFS).
type Filesystem struct {
	Mountpoint     string `json:"mountpoint"`
	Device         string `json:"device,omitempty"`
	UsageBytes     uint64 `json:"usage_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	CapacityBytes  uint64 `json:"capacity_bytes"`
}

// Files is the total size of the files matching a pattern. Truncated means the walk stopped at maxFiles entries.
type Files struct {
	Pattern        string `json:"pattern"`
	Count          int    `json:"count"`
	SizeBytes      int64  `json:"size_bytes"`
	DiskUsageBytes int64  `json:"disk_usage_bytes"`
	Truncated      bool   `json:"truncated,omitempty"`
	Error          string `json:"error,omitempty"`
}

// pct returns 100*d/total rounded to 2 decimals, or nil when total is not positive.
func pct(d, total float64) *float64 {
	if total <= 0 {
		return nil
	}
	return new(Round(100*d/total, 2))
}

// Round rounds to n decimals, to keep the JSON short: cores to 4, seconds to 3, percentages to 2.
func Round(v float64, n int) float64 {
	p := math.Pow10(n)
	return math.Round(v*p) / p
}

func cores(cpuSeconds, window float64) *float64 { return new(Round(cpuSeconds/window, 4)) }

func seconds(v float64) float64 { return Round(v, 3) }

// delta returns cur-prev of a cumulative counter, 0 if it went back (a reset).
func delta(cur, prev uint64) uint64 {
	if cur < prev {
		return 0
	}
	return cur - prev
}
