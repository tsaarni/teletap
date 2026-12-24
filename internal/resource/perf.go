package resource

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

var (
	pmuDevices = "/sys/bus/event_source/devices"
	cpuOnline  = "/sys/devices/system/cpu/online"
)

// perfEvents are the hardware events counted per container, in the order of a group's values.
var perfEvents = []uint64{unix.PERF_COUNT_HW_INSTRUCTIONS, unix.PERF_COUNT_HW_CPU_CYCLES}

// perfCounter counts the hardware events of one cgroup: a group per CPU, its first fd the leader.
type perfCounter struct {
	groups [][]int
}

// perfReading is the sum of a counter's groups. Enabled and running are nanoseconds the cgroup ran on a
// CPU, and the counters with it.
type perfReading struct {
	instructions, cycles uint64
	enabled, running     uint64
}

// openPerf starts counting the cgroup at dir on every online CPU, each on the PMU of its CPU.
func openPerf(dir string) (*perfCounter, error) {
	cpus, err := perfCPUs()
	if err != nil {
		return nil, err
	}
	cg, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(cg)
	p := &perfCounter{}
	for _, c := range cpus {
		var group []int
		for _, ev := range perfEvents {
			attr := unix.PerfEventAttr{
				Type:        unix.PERF_TYPE_HARDWARE,
				Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
				Config:      c.pmuType<<32 | ev,
				Read_format: unix.PERF_FORMAT_GROUP | unix.PERF_FORMAT_TOTAL_TIME_ENABLED | unix.PERF_FORMAT_TOTAL_TIME_RUNNING,
			}
			leader := -1
			if len(group) > 0 {
				leader = group[0]
			}
			fd, err := unix.PerfEventOpen(&attr, cg, c.cpu, leader, unix.PERF_FLAG_PID_CGROUP|unix.PERF_FLAG_FD_CLOEXEC)
			if err != nil {
				p.groups = append(p.groups, group)
				p.close()
				if errors.Is(err, unix.ENOENT) {
					return nil, fmt.Errorf("no hardware PMU for CPU %d, common in VMs: %w", c.cpu, err)
				}
				return nil, fmt.Errorf("perf_event_open on CPU %d: %w", c.cpu, err)
			}
			group = append(group, fd)
		}
		p.groups = append(p.groups, group)
	}
	return p, nil
}

func (p *perfCounter) read() (perfReading, error) {
	var r perfReading
	// nr, time_enabled, time_running, then a value per event.
	buf := make([]byte, 8*(3+len(perfEvents)))
	for _, g := range p.groups {
		n, err := unix.Read(g[0], buf)
		if err != nil {
			return r, fmt.Errorf("read perf counters: %w", err)
		}
		if n != len(buf) {
			return r, fmt.Errorf("read perf counters: %d bytes", n)
		}
		u := func(i int) uint64 { return binary.LittleEndian.Uint64(buf[8*i:]) }
		r.enabled += u(1)
		r.running += u(2)
		r.instructions += u(3)
		r.cycles += u(4)
	}
	return r, nil
}

func (p *perfCounter) close() {
	for _, g := range p.groups {
		for _, fd := range g {
			_ = unix.Close(fd)
		}
	}
	p.groups = nil
}

type perfCPU struct {
	cpu     int
	pmuType uint64 // goes in config bits 32-63 of a hardware event; 0 for the default PMU
}

// perfCPUs returns the online CPUs with the PMU to count each on: on hybrid CPUs each core type has its
// own (cpu_core, cpu_atom).
func perfCPUs() ([]perfCPU, error) {
	b, err := os.ReadFile(cpuOnline)
	if err != nil {
		return nil, err
	}
	online, err := ParseCPUList(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	pmuOf := map[int]uint64{}
	dirs, _ := filepath.Glob(filepath.Join(pmuDevices, "cpu_*"))
	for _, d := range dirs {
		t, err1 := os.ReadFile(filepath.Join(d, "type"))
		c, err2 := os.ReadFile(filepath.Join(d, "cpus"))
		if err1 != nil || err2 != nil {
			continue
		}
		typ, err1 := strconv.ParseUint(strings.TrimSpace(string(t)), 10, 32)
		cpus, err2 := ParseCPUList(strings.TrimSpace(string(c)))
		if err1 != nil || err2 != nil {
			continue
		}
		for _, cpu := range cpus {
			pmuOf[cpu] = typ
		}
	}
	out := make([]perfCPU, len(online))
	for i, cpu := range online {
		out[i] = perfCPU{cpu: cpu, pmuType: pmuOf[cpu]}
	}
	return out, nil
}
