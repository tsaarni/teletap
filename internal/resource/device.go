package resource

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

var sysDevBlock = "/sys/dev/block"

// mount is a line of /proc/<pid>/mountinfo.
type mount struct {
	dev       string // major:minor
	point     string
	fstype    string
	superOpts string
}

// parseMountinfo parses /proc/<pid>/mountinfo, skipping malformed lines.
func parseMountinfo(s string) []mount {
	var out []mount
	for line := range strings.Lines(s) {
		pre, post, ok := strings.Cut(strings.TrimSpace(line), " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 5 || len(g) < 3 {
			continue
		}
		out = append(out, mount{dev: f[2], point: unescapeMount(f[4]), fstype: g[0], superOpts: g[2]})
	}
	return out
}

// unescapeMount decodes the octal escapes (\040 for a space) of mountinfo paths.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// upperdir returns the upperdir option of an overlay mount, a path on the node.
func (m mount) upperdir() string {
	for o := range strings.SplitSeq(m.superOpts, ",") {
		if dir, ok := strings.CutPrefix(o, "upperdir="); ok {
			return dir
		}
	}
	return ""
}

// MountDisk returns the disk (major:minor) holding a path of the container with main process pid. An
// overlay is on its upperdir's disk. tmpfs and NFS paths are an error.
func MountDisk(pid int, path string) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/mountinfo", procRoot, pid))
	if err != nil {
		return "", err
	}
	return mountDisk(pid, parseMountinfo(string(b)), path)
}

func mountDisk(pid int, mounts []mount, path string) (string, error) {
	dev, err := statDev(fmt.Sprintf("%s/%d/root%s", procRoot, pid, path))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(dev, "0:") {
		return wholeDisk(dev)
	}
	for _, m := range mounts {
		if m.dev != dev {
			continue
		}
		if m.fstype == "overlay" && m.upperdir() != "" {
			// teletap runs in the node's PID namespace: process 1's root is the node's.
			up, err := statDev(fmt.Sprintf("%s/1/root%s", procRoot, m.upperdir()))
			if err != nil {
				return "", fmt.Errorf("%s: overlay upperdir: %w", path, err)
			}
			if !strings.HasPrefix(up, "0:") {
				return wholeDisk(up)
			}
		}
		return "", fmt.Errorf("%s: %s has no block device", path, m.fstype)
	}
	return "", fmt.Errorf("%s: no block device", path)
}

func statDev(path string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)), nil
}

// wholeDisk returns the disk of a block device: a partition's parent, as io.max does not take partitions.
// Other devices, dm ones included, are returned as they are.
func wholeDisk(dev string) (string, error) {
	p, err := filepath.EvalSymlinks(filepath.Join(sysDevBlock, dev))
	if err != nil {
		return "", fmt.Errorf("block device %s: %w", dev, err)
	}
	if _, err := os.Stat(filepath.Join(p, "partition")); errors.Is(err, os.ErrNotExist) {
		return dev, nil
	}
	disk, err := readString(filepath.Dir(p), "dev")
	if err != nil {
		return "", fmt.Errorf("disk of partition %s: %w", dev, err)
	}
	return disk, nil
}

// diskMounts returns the directory mounts of a container that are on a disk, for mountpoints=*. File
// mounts (/etc/hosts, /dev/termination-log) are left out.
func diskMounts(pid int, mounts []mount) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range mounts {
		if seen[m.point] {
			continue
		}
		seen[m.point] = true
		fi, err := os.Stat(fmt.Sprintf("%s/%d/root%s", procRoot, pid, m.point))
		if err != nil || !fi.IsDir() {
			continue
		}
		if _, err := mountDisk(pid, mounts, m.point); err == nil {
			out = append(out, m.point)
		}
	}
	return out
}
