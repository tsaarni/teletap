// Package pods finds the pods on this node (through NRI and the Kubernetes API) and resolves pod, Service and address selectors.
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

// CgroupNames maps cgroup IDs to container names for one pod. It reads the cgroup tree lazily and at most once per second.
type CgroupNames struct {
	pid        int
	containers func() ContainerSet
	names      map[uint64]string
	missed     map[uint64]bool
	readAt     time.Time
}

const (
	cgroupRefresh = time.Second
	maxCgroupDirs = 1024
)

// NewCgroupNames returns a CgroupNames for the pod whose process is pid. containers lists the pod's containers by ID.
func NewCgroupNames(pid int, containers func() ContainerSet) *CgroupNames {
	return &CgroupNames{pid: pid, containers: containers, names: map[uint64]string{}, missed: map[uint64]bool{}}
}

// Name returns the container name for a cgroup ID, or "". A new ID is looked up at once, so a container
// that just started is found.
func (c *CgroupNames) Name(id uint64) string {
	if name, ok := c.names[id]; ok || (c.missed[id] && time.Since(c.readAt) < cgroupRefresh) {
		return name
	}
	c.readAt = time.Now()
	clear(c.missed)
	if err := c.read(); err != nil {
		slog.Debug("pod cgroups unknown", "pid", c.pid, "err", err)
	}
	name, ok := c.names[id]
	if !ok {
		c.missed[id] = true
	}
	return name
}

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

// ProcessCgroup returns the cgroup v2 path of a process, relative to /sys/fs/cgroup.
func ProcessCgroup(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	return cgroupPath(string(b))
}

func cgroupPath(cgroupFile string) (string, error) {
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
	return rel, nil
}

// PodCgroup returns the cgroup v2 path of the pod whose sandbox process is pid, relative to /sys/fs/cgroup.
func PodCgroup(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	return podCgroup(string(b))
}

func podCgroup(cgroupFile string) (string, error) {
	rel, err := cgroupPath(cgroupFile)
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(rel)
	if !strings.Contains(filepath.Base(parent), "pod") {
		return "", fmt.Errorf("cgroup %s is not a pod's", parent)
	}
	return parent, nil
}
