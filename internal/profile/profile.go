package profile

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/resource"
	"github.com/tsaarni/teletap/internal/trace"
)

const maxStackDepth = 127

var (
	cgroupRoot = "/sys/fs/cgroup"
	cpuOnline  = "/sys/devices/system/cpu/online"
)

// Options select what a profile samples and keeps.
type Options struct {
	Processes   []string // comm patterns of the processes kept; all if empty
	Duration    time.Duration
	FrequencyHz int // samples per second per CPU
	Top         int // functions and stacks kept per process
}

// Profiler takes CPU profiles of containers. Each profile loads its own BPF objects, so profiles can
// run at the same time.
type Profiler struct {
	node       string
	spec       *ebpf.CollectionSpec
	kernelOnce sync.Once
	kernelSyms symbols
}

// New checks that the kernel can sample stacks with BPF on a software CPU clock, and fails if not.
func New(node string) (*Profiler, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	spec, err := loadProfile()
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
	p := &Profiler{node: node, spec: spec}
	s, err := p.start(nil, 1)
	if err != nil {
		return nil, err
	}
	s.close()
	return p, nil
}

// Profile samples the containers of targets for o.Duration and returns one row per pod. It returns
// early with the context's error if ctx ends first.
func (p *Profiler) Profile(ctx context.Context, targets []resource.Target, o Options) ([]PodProfile, error) {
	owners := map[uint64]owner{}
	for i, t := range targets {
		for _, c := range t.Containers {
			for _, id := range cgroupIDs(filepath.Join(cgroupRoot, c.Cgroup)) {
				owners[id] = owner{target: i, container: c.Name}
			}
		}
	}
	if len(owners) == 0 {
		// Nothing to sample on this node: skip the BPF maps and the wait.
		return p.report(newResolver(nil), targets, owners, nil, nil, o, time.Now().UTC()), nil
	}
	s, err := p.start(owners, o.FrequencyHz)
	if err != nil {
		return nil, err
	}
	defer s.close()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(o.Duration):
	}
	end := time.Now().UTC()
	s.stop()
	counts, lost, err := s.read()
	if err != nil {
		return nil, err
	}
	return p.report(newResolver(p.kernel()), targets, owners, counts, lost, o, end), nil
}

type owner struct {
	target    int
	container string
}

// session is one profile's BPF objects and perf events.
type session struct {
	objs   profileObjects
	events []int
}

// start loads the BPF objects, fills the cgroup filter with owners and starts sampling on every online
// CPU at hz.
func (p *Profiler) start(owners map[uint64]owner, hz int) (*session, error) {
	s := &session{}
	if err := p.spec.Copy().LoadAndAssign(&s.objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF: %w", err)
	}
	for id := range owners {
		if err := s.objs.Cgroups.Put(id, uint8(1)); err != nil {
			s.close()
			return nil, fmt.Errorf("cgroup filter: %w", err)
		}
	}
	cpus, err := onlineCPUs()
	if err != nil {
		s.close()
		return nil, err
	}
	attr := unix.PerfEventAttr{
		Type:   unix.PERF_TYPE_SOFTWARE,
		Config: unix.PERF_COUNT_SW_CPU_CLOCK,
		Size:   uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Sample: uint64(hz),
		Bits:   unix.PerfBitFreq | unix.PerfBitDisabled,
	}
	for _, cpu := range cpus {
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			s.close()
			return nil, fmt.Errorf("perf_event_open on CPU %d: %w", cpu, err)
		}
		s.events = append(s.events, fd)
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, s.objs.OnSample.FD()); err != nil {
			s.close()
			return nil, fmt.Errorf("attach BPF to perf event: %w", err)
		}
	}
	for _, fd := range s.events {
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			s.close()
			return nil, fmt.Errorf("enable perf event: %w", err)
		}
	}
	return s, nil
}

func (s *session) stop() {
	for _, fd := range s.events {
		_ = unix.Close(fd)
	}
	s.events = nil
}

func (s *session) close() {
	s.stop()
	_ = s.objs.Close()
}

// stackCount is the number of samples of one process with one pair of stacks, leaf first.
type stackCount struct {
	cgroup uint64
	pid    int
	user   []uint64
	kernel []uint64
	n      uint64
}

// read returns the sampled stacks and the lost samples per cgroup. Call it after stop.
func (s *session) read() ([]stackCount, map[uint64]uint64, error) {
	stacks := map[int32][]uint64{}
	stack := func(id int32) []uint64 {
		if id < 0 {
			return nil
		}
		if st, ok := stacks[id]; ok {
			return st
		}
		var raw [maxStackDepth]uint64
		var st []uint64
		if s.objs.Stacks.Lookup(uint32(id), &raw) == nil {
			n := slices.Index(raw[:], 0)
			if n < 0 {
				n = len(raw)
			}
			st = raw[:n:n]
		}
		stacks[id] = st
		return st
	}

	var out []stackCount
	var k profileSampleKey
	var n uint64
	it := s.objs.Samples.Iterate()
	for it.Next(&k, &n) {
		out = append(out, stackCount{
			cgroup: k.Cgroup, pid: int(k.Pid), user: stack(k.UserStack), kernel: stack(k.KernelStack), n: n,
		})
	}
	if err := it.Err(); err != nil {
		return nil, nil, fmt.Errorf("read samples: %w", err)
	}
	lost := map[uint64]uint64{}
	var cg uint64
	it = s.objs.Lost.Iterate()
	for it.Next(&cg, &n) {
		lost[cg] = n
	}
	if err := it.Err(); err != nil {
		return nil, nil, fmt.Errorf("read lost samples: %w", err)
	}
	return out, lost, nil
}

// cgroupIDs returns the IDs (inode numbers) of the cgroup at dir and its child cgroups. Child cgroups
// created later are not profiled.
func cgroupIDs(dir string) []uint64 {
	var ids []uint64
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		var st unix.Stat_t
		if unix.Stat(path, &st) == nil {
			ids = append(ids, st.Ino)
		}
		return nil
	})
	return ids
}

func onlineCPUs() ([]int, error) {
	b, err := os.ReadFile(cpuOnline)
	if err != nil {
		return nil, err
	}
	return parseCPUList(strings.TrimSpace(string(b)))
}

// parseCPUList parses a kernel CPU list such as "0-3,5".
func parseCPUList(s string) ([]int, error) {
	var cpus []int
	for part := range strings.SplitSeq(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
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
