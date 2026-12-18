package fault

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/resource"
)

var (
	cgroupRoot = "/sys/fs/cgroup"
	sysBlock   = "/sys/block"
)

// cpuPeriod is the cpu.max period written by cpu_max_cores, in microseconds, as runc writes it.
const cpuPeriod = 100000

func (c *Cgroup) validate() error {
	if !c.Freeze && c.CPUMaxCores == 0 && c.CPUSetCPUs == "" && c.MemoryHighBytes == 0 && c.MemoryMaxBytes == 0 && c.IOMax == nil {
		return errors.New("needs at least one of freeze, cpu_max_cores, cpuset_cpus, memory_high_bytes, memory_max_bytes or io_max")
	}
	// The kernel's minimum quota is 1 ms per period.
	if c.CPUMaxCores != 0 && (math.IsNaN(c.CPUMaxCores) || c.CPUMaxCores < 0.01 || c.CPUMaxCores > 1e6) {
		return errors.New("cpu_max_cores must be within 0.01..1000000")
	}
	if c.CPUSetCPUs != "" {
		if _, err := resource.ParseCPUList(c.CPUSetCPUs); err != nil {
			return fmt.Errorf("cpuset_cpus: %w", err)
		}
	}
	if m := c.IOMax; m != nil {
		if m.keys() == "" {
			return errors.New("io_max needs at least one limit")
		}
		for _, mp := range m.Mountpoints {
			if !filepath.IsAbs(mp) {
				return fmt.Errorf("io_max: mountpoint %q is not absolute", mp)
			}
		}
	}
	return nil
}

func (c *Cgroup) summary() string {
	var b strings.Builder
	if c.Freeze {
		b.WriteString(" freeze")
	}
	if c.CPUMaxCores > 0 {
		fmt.Fprintf(&b, " cpu_max_cores %g", c.CPUMaxCores)
	}
	if c.CPUSetCPUs != "" {
		b.WriteString(" cpuset_cpus " + c.CPUSetCPUs)
	}
	if c.MemoryHighBytes > 0 {
		fmt.Fprintf(&b, " memory_high_bytes %d", c.MemoryHighBytes)
	}
	if c.MemoryMaxBytes > 0 {
		fmt.Fprintf(&b, " memory_max_bytes %d", c.MemoryMaxBytes)
	}
	if m := c.IOMax; m != nil {
		b.WriteString(" io_max " + m.keys())
		if len(m.Mountpoints) > 0 {
			b.WriteString(" on " + strings.Join(m.Mountpoints, ","))
		}
	}
	return b.String()
}

// keys returns the limits in io.max syntax, such as "rbps=1048576 wiops=100".
func (m IOMax) keys() string {
	var ks []string
	for _, kv := range []struct {
		key string
		v   uint64
	}{{"rbps", m.ReadBytesPerS}, {"wbps", m.WriteBytesPerS}, {"riops", m.ReadOperationsPerS}, {"wiops", m.WriteOperationsPerS}} {
		if kv.v > 0 {
			ks = append(ks, kv.key+"="+strconv.FormatUint(kv.v, 10))
		}
	}
	return strings.Join(ks, " ")
}

// cgroupSetting is a value for a cgroup file. For io.max it is the line of one device.
type cgroupSetting struct {
	file, value string
	device      string   // major:minor, io.max only
	mountpoints []string // that resolved to device
}

// settings returns the values of the files other than io.max, which depends on the container.
func (c *Cgroup) settings() []cgroupSetting {
	var out []cgroupSetting
	add := func(file, value string) { out = append(out, cgroupSetting{file: file, value: value}) }
	if c.CPUMaxCores > 0 {
		add("cpu.max", fmt.Sprintf("%d %d", int64(math.Round(c.CPUMaxCores*cpuPeriod)), cpuPeriod))
	}
	if c.CPUSetCPUs != "" {
		add("cpuset.cpus", c.CPUSetCPUs)
	}
	if c.MemoryHighBytes > 0 {
		add("memory.high", strconv.FormatUint(c.MemoryHighBytes, 10))
	}
	if c.MemoryMaxBytes > 0 {
		add("memory.max", strconv.FormatUint(c.MemoryMaxBytes, 10))
	}
	if c.Freeze {
		add("cgroup.freeze", "1")
	}
	return out
}

// ioSettings returns the io.max lines for a container: for the disks of its mountpoints, or every disk
// of the node without mountpoints.
func (m *IOMax) ioSettings(pid int) ([]cgroupSetting, error) {
	var devs []string
	byDev := map[string][]string{}
	if len(m.Mountpoints) == 0 {
		var err error
		if devs, err = diskDevices(); err != nil {
			return nil, err
		}
	}
	for _, mp := range m.Mountpoints {
		dev, err := resource.MountDisk(pid, mp)
		if err != nil {
			return nil, fmt.Errorf("io_max: %w", err)
		}
		if _, ok := byDev[dev]; !ok {
			devs = append(devs, dev)
		}
		byDev[dev] = append(byDev[dev], mp)
	}
	out := make([]cgroupSetting, len(devs))
	for i, d := range devs {
		out[i] = cgroupSetting{file: "io.max", value: d + " " + m.keys(), device: d, mountpoints: byDev[d]}
	}
	return out, nil
}

// diskDevices returns the major:minor numbers of the node's disks. io.max takes whole disks only, and
// virtual block devices (loop, ram, zram) are left out.
func diskDevices() ([]string, error) {
	ents, err := os.ReadDir(sysBlock)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(sysBlock, name, "dev"))
		if err != nil {
			continue
		}
		out = append(out, strings.TrimSpace(string(b)))
	}
	if len(out) == 0 {
		return nil, errors.New("io_max: no disks found")
	}
	return out, nil
}

// cgroupWant is a cgroup file, or an io.max device line, of one container that a fault wants set.
type cgroupWant struct {
	fault, pod, container string
	dir                   string
	cgroupSetting
}

func (w cgroupWant) key() string { return w.dir + "/" + w.file + " " + w.device }

// cgroupWants returns the files a cgroup fault sets in the running containers of its pods, and errors.
// Pods come from local by sandbox: kept installs can have old containers.
func cgroupWants(e *faultEntry, installs []install, local map[string]*pods.Pod) ([]cgroupWant, []string) {
	cg := e.spec.Action.Cgroup
	var out []cgroupWant
	var errs []string
	for _, in := range installs {
		p := local[in.pod.Sandbox]
		if p == nil {
			continue
		}
		for _, c := range p.Containers {
			if c.PID == 0 || c.Cgroup == "" || (len(e.spec.Containers) > 0 && !resource.MatchAny(e.spec.Containers, c.Name)) {
				continue
			}
			settings := cg.settings()
			if cg.IOMax != nil {
				io, err := cg.IOMax.ioSettings(c.PID)
				if err != nil {
					errs = append(errs, fmt.Sprintf("%s %s: %v", p.Ref(), c.Name, err))
				}
				settings = append(settings, io...)
			}
			for _, s := range settings {
				out = append(out, cgroupWant{
					fault: e.spec.Name, pod: p.Ref(), container: c.Name,
					dir: filepath.Join(cgroupRoot, c.Cgroup), cgroupSetting: s,
				})
			}
		}
	}
	return out, errs
}

// cgroupFile is a cgroup file, or an io.max device line, that a fault has written, with the value to
// restore.
type cgroupFile struct {
	dir, file, device string
	original          string
	value             string // as last written
	written           string // as read back after the last write
	overwritten       bool
}

// syncCgroups writes each wanted file as the first fault in want order sets it, and restores the files
// no fault wants. It returns the installs and errors by fault.
func (m *Manager) syncCgroups(want []cgroupWant) (map[string][]CgroupInstall, map[string][]string) {
	installs := map[string][]CgroupInstall{}
	errs := map[string][]string{}
	owner := map[string]string{}
	for _, w := range want {
		k := w.key()
		in := CgroupInstall{Pod: w.pod, Container: w.container, File: w.file, Device: w.device, Mountpoints: w.mountpoints}
		if o, ok := owner[k]; ok {
			in.HeldBy = o
			installs[w.fault] = append(installs[w.fault], in)
			continue
		}
		owner[k] = w.fault
		f, err := m.applyCgroup(w)
		if cgroupGone(w.dir, err) {
			// The container ended after the pods were listed.
			delete(owner, k)
			continue
		}
		if err == nil && w.file == "cpuset.cpus" {
			err = checkEffectiveCPUs(w.dir, w.value)
		}
		if err != nil {
			slog.Warn("setting cgroup file failed", "fault", w.fault, "pod", w.pod, "container", w.container,
				"file", w.file, "err", err)
			errs[w.fault] = append(errs[w.fault], fmt.Sprintf("%s %s %s: %v", w.pod, w.container, w.file, err))
		}
		if f != nil {
			in.Value, in.Original, in.Overwritten = f.written, f.original, f.overwritten
		}
		installs[w.fault] = append(installs[w.fault], in)
	}
	for k, f := range m.cgroups {
		if _, ok := owner[k]; !ok {
			if err := f.restore(); err != nil {
				slog.Warn("restoring cgroup file failed", "file", k, "err", err)
			}
			delete(m.cgroups, k)
		}
	}
	return installs, errs
}

// applyCgroup writes a wanted file if it does not have the wanted value. The first write records the
// original value to restore.
func (m *Manager) applyCgroup(w cgroupWant) (*cgroupFile, error) {
	f := m.cgroups[w.key()]
	switch {
	case f == nil:
		orig, err := readCgroupFile(w.dir, w.file, w.device)
		if err != nil {
			return nil, err
		}
		f = &cgroupFile{dir: w.dir, file: w.file, device: w.device, original: orig}
		m.cgroups[w.key()] = f
	case f.value == w.value:
		cur, err := readCgroupFile(w.dir, w.file, w.device)
		if err != nil || cur == f.written {
			return f, err
		}
		slog.Info("cgroup file changed by someone else, writing it again", "fault", w.fault, "pod", w.pod,
			"container", w.container, "file", w.file, "device", w.device, "value", cur)
		f.overwritten = true
	default:
		f.overwritten = false
	}
	f.value, f.written = "", ""
	if err := writeCgroupFile(w.dir, w.file, w.value); err != nil {
		return f, err
	}
	f.value = w.value
	var err error
	f.written, err = readCgroupFile(w.dir, w.file, w.device)
	return f, err
}

// restore writes the original value back. A cgroup that is gone, as its container ended, is not an error.
func (f *cgroupFile) restore() error {
	v := f.original
	switch {
	case f.device != "" && v == "":
		// io.max lists only the devices with limits.
		v = f.device + " rbps=max wbps=max riops=max wiops=max"
	case f.file == "cpuset.cpus" && v == "":
		// A cgroup with tasks cannot go back to empty (ENOSPC), but all node CPUs give the same
		// CPUs. An empty file was not written.
		if cur, err := readCgroupFile(f.dir, f.file, ""); err == nil && cur == "" {
			return nil
		}
		all, err := readCgroupFile(cgroupRoot, "cpuset.cpus.effective", "")
		if err != nil {
			return err
		}
		v = all
	}
	if err := writeCgroupFile(f.dir, f.file, v); !cgroupGone(f.dir, err) {
		return err
	}
	return nil
}

// checkEffectiveCPUs reports CPUs of cpuset.cpus that the container does not get. The kernel takes
// CPUs outside the parent's set, but uses the parent's set instead.
func checkEffectiveCPUs(dir, want string) error {
	eff, err := readCgroupFile(dir, "cpuset.cpus.effective", "")
	if err != nil {
		return err
	}
	w, _ := resource.ParseCPUList(want)
	e, err := resource.ParseCPUList(eff)
	if err != nil || !slices.Equal(w, e) {
		return fmt.Errorf("the container runs on CPUs %s: cpuset_cpus must be within the pod's and node's CPUs", eff)
	}
	return nil
}

// cgroupGone reports whether err is from a removed cgroup. A live one gives the same errors (ENOENT,
// ENODEV) for a disabled controller or a disk io.max rejects.
func cgroupGone(dir string, err error) bool {
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENODEV) {
		return false
	}
	_, err = os.ReadFile(filepath.Join(dir, "cgroup.events"))
	return err != nil
}

// readCgroupFile reads a cgroup file, or for a device the line of io.max that has it, "" if none.
func readCgroupFile(dir, file, device string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil || device == "" {
		return strings.TrimSpace(string(b)), err
	}
	for line := range strings.Lines(string(b)) {
		if strings.HasPrefix(line, device+" ") {
			return strings.TrimSpace(line), nil
		}
	}
	return "", nil
}

// writeCgroupFile writes a cgroup file without creating it, so a missing file stays ENOENT.
func writeCgroupFile(dir, file, value string) error {
	f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(value); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
