package pods

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// CgroupNames names a pod's containers by cgroup v2 ID, the inode of the
// cgroup's directory (bpf_get_current_cgroup_id). The containers' cgroups
// are under the pod's cgroup, the parent of the sandbox's, with the
// container ID in their path. The directories are read at the first lookup
// and again on a miss, at most every cgroupRefresh; IDs once read stay known
// after the container is gone. Not safe for concurrent use.
type CgroupNames struct {
	pid        int // the sandbox process
	containers func() ContainerSet
	names      map[uint64]string
	readAt     time.Time // zero: never
}

const (
	cgroupRefresh = time.Second
	maxCgroupDirs = 1024 // bounds one walk of the pod's cgroups
)

// NewCgroupNames names the containers of the pod whose sandbox process is
// pid. containers returns their IDs and names.
func NewCgroupNames(pid int, containers func() ContainerSet) *CgroupNames {
	return &CgroupNames{pid: pid, containers: containers, names: map[uint64]string{}}
}

// Name returns the name of the pod's container in cgroup id, or "" if
// unknown.
func (c *CgroupNames) Name(id uint64) string {
	if name, ok := c.names[id]; ok || time.Since(c.readAt) < cgroupRefresh {
		return name
	}
	c.readAt = time.Now()
	if err := c.read(); err != nil {
		slog.Debug("pod cgroups unknown", "pid", c.pid, "err", err)
	}
	return c.names[id]
}

// read adds the pod's cgroups to names. teletap must see the node's cgroup
// tree (the node's cgroup namespace).
func (c *CgroupNames) read() error {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", c.pid))
	if err != nil {
		return err
	}
	rel, err := podCgroup(string(b))
	if err != nil {
		return err
	}
	cs := c.containers()
	ids := slices.Sorted(maps.Keys(cs))
	n := 0
	dir := filepath.Join("/sys/fs/cgroup", rel)
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if n++; n > maxCgroupDirs {
			return fs.SkipAll
		}
		i := slices.IndexFunc(ids, func(id string) bool { return strings.Contains(path, id) })
		info, err := d.Info()
		if i < 0 || err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			c.names[st.Ino] = cs[ids[i]]
		}
		return nil
	})
}

// podCgroup returns the pod's cgroup v2 path, the parent of the sandbox's,
// from /proc/<pid>/cgroup. It refuses paths outside our cgroup namespace and
// parents that don't look like a pod's (kubepods-...-pod<uid>.slice,
// /kubepods/.../pod<uid>), so the walk stays within the pod.
func podCgroup(cgroupFile string) (string, error) {
	rel := ""
	for line := range strings.Lines(cgroupFile) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			rel = p
			break
		}
	}
	if rel == "" {
		return "", errors.New("no cgroup v2")
	}
	if strings.Contains(rel, "..") {
		return "", fmt.Errorf("cgroup %s is outside our cgroup namespace", rel)
	}
	parent := filepath.Dir(rel)
	if !strings.Contains(filepath.Base(parent), "pod") {
		return "", fmt.Errorf("cgroup %s is not a pod's", parent)
	}
	return parent, nil
}
