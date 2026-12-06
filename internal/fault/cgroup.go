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
	if !c.Freeze && c.CPUMaxCores == 0 && c.MemoryHighBytes == 0 && c.MemoryMaxBytes == 0 && c.IOMax == nil {
		return errors.New("needs at least one of freeze, cpu_max_cores, memory_high_bytes, memory_max_bytes or io_max")
	}
	// The kernel's minimum quota is 1 ms per period.
	if c.CPUMaxCores != 0 && (math.IsNaN(c.CPUMaxCores) || c.CPUMaxCores < 0.01 || c.CPUMaxCores > 1e6) {
		return errors.New("cpu_max_cores must be within 0.01..1000000")
	}
	if m := c.IOMax; m != nil && *m == (IOMax{}) {
		return errors.New("io_max needs at least one limit")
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
	if c.MemoryHighBytes > 0 {
		fmt.Fprintf(&b, " memory_high_bytes %d", c.MemoryHighBytes)
	}
	if c.MemoryMaxBytes > 0 {
		fmt.Fprintf(&b, " memory_max_bytes %d", c.MemoryMaxBytes)
	}
	if m := c.IOMax; m != nil {
		b.WriteString(" io_max " + m.keys())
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

// cgroupSetting is one cgroup file and the lines to write to it, each with its own write.
type cgroupSetting struct {
	file  string
	lines []string
}

func (c *Cgroup) settings() ([]cgroupSetting, error) {
	var out []cgroupSetting
	add := func(file string, lines ...string) { out = append(out, cgroupSetting{file, lines}) }
	if c.CPUMaxCores > 0 {
		add("cpu.max", fmt.Sprintf("%d %d", int64(math.Round(c.CPUMaxCores*cpuPeriod)), cpuPeriod))
	}
	if c.MemoryHighBytes > 0 {
		add("memory.high", strconv.FormatUint(c.MemoryHighBytes, 10))
	}
	if c.MemoryMaxBytes > 0 {
		add("memory.max", strconv.FormatUint(c.MemoryMaxBytes, 10))
	}
	if m := c.IOMax; m != nil {
		disks, err := diskDevices()
		if err != nil {
			return nil, err
		}
		lines := make([]string, len(disks))
		for i, d := range disks {
			lines[i] = d + " " + m.keys()
		}
		add("io.max", lines...)
	}
	if c.Freeze {
		add("cgroup.freeze", "1")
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

// cgroupWant is a cgroup file of one container that a fault wants set.
type cgroupWant struct {
	fault, pod, container string
	dir                   string
	cgroupSetting
}

func (w cgroupWant) key() string { return w.dir + "/" + w.file }

// cgroupWants returns the files a cgroup fault sets in the running containers of its pods. Pods are taken
// from local by sandbox, as kept installs can have old containers.
func cgroupWants(e *faultEntry, installs []install, local map[string]*pods.Pod) ([]cgroupWant, error) {
	settings, err := e.spec.Action.Cgroup.settings()
	if err != nil {
		return nil, err
	}
	var out []cgroupWant
	for _, in := range installs {
		p := local[in.pod.Sandbox]
		if p == nil {
			continue
		}
		for _, c := range p.Containers {
			if c.PID == 0 || c.Cgroup == "" || (len(e.spec.Containers) > 0 && !resource.MatchAny(e.spec.Containers, c.Name)) {
				continue
			}
			for _, s := range settings {
				out = append(out, cgroupWant{
					fault: e.spec.Name, pod: p.Ref(), container: c.Name,
					dir: filepath.Join(cgroupRoot, c.Cgroup), cgroupSetting: s,
				})
			}
		}
	}
	return out, nil
}

// cgroupFile is a cgroup file that a fault has written, with the value to restore.
type cgroupFile struct {
	dir, file   string
	original    string
	lines       []string // as last written
	written     string   // as read back after the last write
	overwritten bool
}

// syncCgroups writes each wanted file as the first fault in want order sets it, and restores the files
// no fault wants. It returns the installs and errors by fault.
func (m *Manager) syncCgroups(want []cgroupWant) (map[string][]CgroupInstall, map[string][]string) {
	installs := map[string][]CgroupInstall{}
	errs := map[string][]string{}
	owner := map[string]string{}
	for _, w := range want {
		k := w.key()
		in := CgroupInstall{Pod: w.pod, Container: w.container, File: w.file}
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
		orig, err := readCgroupFile(w.dir, w.file)
		if err != nil {
			return nil, err
		}
		f = &cgroupFile{dir: w.dir, file: w.file, original: orig}
		m.cgroups[w.key()] = f
	case slices.Equal(f.lines, w.lines):
		cur, err := readCgroupFile(w.dir, w.file)
		if err != nil || cur == f.written {
			return f, err
		}
		slog.Info("cgroup file changed by someone else, writing it again", "fault", w.fault, "pod", w.pod,
			"container", w.container, "file", w.file, "value", cur)
		f.overwritten = true
	default:
		f.overwritten = false
	}
	f.lines, f.written = nil, ""
	if err := writeCgroupFile(w.dir, w.file, w.lines); err != nil {
		return f, err
	}
	f.lines = slices.Clone(w.lines)
	var err error
	f.written, err = readCgroupFile(w.dir, w.file)
	return f, err
}

// restore writes the original value back. A cgroup that is gone, as its container ended, is not an error.
func (f *cgroupFile) restore() error {
	lines := []string{f.original}
	if f.file == "io.max" {
		lines = ioMaxRestore(f.original, f.lines)
	}
	if err := writeCgroupFile(f.dir, f.file, lines); !cgroupGone(f.dir, err) {
		return err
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

// ioMaxRestore returns the io.max lines that undo the written lines: each disk's original line, or no
// limits if it had none. io.max lists only the disks with limits.
func ioMaxRestore(original string, written []string) []string {
	orig := map[string]string{}
	for line := range strings.Lines(original) {
		if dev, _, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			orig[dev] = strings.TrimSpace(line)
		}
	}
	var out []string
	for _, w := range written {
		dev, _, _ := strings.Cut(w, " ")
		if line, ok := orig[dev]; ok {
			out = append(out, line)
		} else {
			out = append(out, dev+" rbps=max wbps=max riops=max wiops=max")
		}
	}
	return out
}

func readCgroupFile(dir, file string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	return strings.TrimSpace(string(b)), err
}

// writeCgroupFile writes each line with its own write: the kernel parses one setting per write.
func writeCgroupFile(dir, file string, lines []string) error {
	f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	for _, l := range lines {
		if _, err := f.WriteString(l); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}
