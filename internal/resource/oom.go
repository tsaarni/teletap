package resource

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// OOMWatcher reports OOM kills in containers as they happen, from inotify on their memory.events files.
type OOMWatcher struct {
	fd     int
	onKill func(pod, container string)

	mu   sync.Mutex
	byWD map[int32]*oomWatch
	// byID keeps an entry for a container that exited while NRI was disconnected: Remove never comes for it.
	byID    map[string]*oomWatch
	parents map[string]*oomParent
}

type oomWatch struct {
	pod, container string
	wd             int32
	watching       bool
	dir            string
	parent         *oomParent
	kills          uint64 // in memory.events at the last check
	reported       uint64
}

// oomParent is the pod's cgroup: its memory.events counts its containers' kills, also of a removed
// container cgroup. Two containers killed within milliseconds can have one kill counted twice.
type oomParent struct {
	dir   string
	kills uint64 // at the first Add, plus those reported since
	refs  int
}

// NewOOMWatcher returns a watcher that calls onKill once for each process the OOM killer kills in a
// watched container. Call Run to start it.
func NewOOMWatcher(onKill func(pod, container string)) (*OOMWatcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &OOMWatcher{
		fd: fd, onKill: onKill,
		byWD: map[int32]*oomWatch{}, byID: map[string]*oomWatch{}, parents: map[string]*oomParent{},
	}, nil
}

// Add watches the container with ID id and cgroup, relative to /sys/fs/cgroup. Kills before Add are not
// reported. Adding a watched container again does nothing.
func (w *OOMWatcher) Add(id, pod, container, cgroup string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.byID[id] != nil {
		return nil
	}
	dir := filepath.Join(cgroupRoot, cgroup)
	kills, err := readOOMKills(dir)
	if err != nil {
		return err
	}
	wd, err := unix.InotifyAddWatch(w.fd, filepath.Join(dir, "memory.events"), unix.IN_MODIFY)
	if err != nil {
		return err
	}
	pdir := filepath.Dir(dir)
	p := w.parents[pdir]
	if p == nil {
		p = &oomParent{dir: pdir}
		p.kills, _ = readOOMKills(pdir)
		w.parents[pdir] = p
	}
	p.refs++
	o := &oomWatch{pod: pod, container: container, wd: int32(wd), watching: true, dir: dir, parent: p, kills: kills}
	w.byWD[o.wd] = o
	w.byID[id] = o
	return nil
}

// Remove forgets a container, after reporting kills not seen yet. It returns the kills reported for the
// container since Add.
func (w *OOMWatcher) Remove(id string) uint64 {
	w.mu.Lock()
	o := w.byID[id]
	if o == nil {
		w.mu.Unlock()
		return 0
	}
	delete(w.byID, id)
	var n uint64
	if o.watching {
		n = w.check(o)
		_, _ = unix.InotifyRmWatch(w.fd, uint32(o.wd))
		w.release(o)
	}
	reported := o.reported
	w.mu.Unlock()
	w.report(o, n)
	return reported
}

// Run reads inotify events until reading fails.
func (w *OOMWatcher) Run() {
	buf := make([]byte, 64*1024)
	for {
		n, err := unix.Read(w.fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			slog.Warn("oom watcher stopped", "err", err)
			return
		}
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			wd := int32(binary.NativeEndian.Uint32(buf[off:]))
			mask := binary.NativeEndian.Uint32(buf[off+4:])
			nameLen := int(binary.NativeEndian.Uint32(buf[off+12:]))
			off += unix.SizeofInotifyEvent + nameLen
			w.event(wd, mask)
		}
	}
}

func (w *OOMWatcher) event(wd int32, mask uint32) {
	w.mu.Lock()
	o := w.byWD[wd]
	if o == nil {
		w.mu.Unlock()
		return
	}
	n := w.check(o)
	// IN_IGNORED: the cgroup was removed and the kernel dropped the watch. Remove still returns the kills.
	if mask&unix.IN_IGNORED != 0 {
		w.release(o)
	}
	w.mu.Unlock()
	w.report(o, n)
}

// check returns the kills since the last check, or if the container's cgroup is gone, those in the pod
// not reported for any container. The caller holds w.mu.
func (w *OOMWatcher) check(o *oomWatch) uint64 {
	p := o.parent
	var n uint64
	if kills, err := readOOMKills(o.dir); err == nil {
		if kills > o.kills {
			n, o.kills = kills-o.kills, kills
		}
		// Only kills reported for a container: those of a sibling whose cgroup is gone stay for its check.
		p.kills += n
	} else if pkills, err := readOOMKills(p.dir); err == nil && pkills > p.kills {
		n, p.kills = pkills-p.kills, pkills
	}
	o.reported += n
	return n
}

// release stops the inotify bookkeeping of a container. The caller holds w.mu.
func (w *OOMWatcher) release(o *oomWatch) {
	o.watching = false
	delete(w.byWD, o.wd)
	if o.parent.refs--; o.parent.refs == 0 {
		delete(w.parents, o.parent.dir)
	}
}

func (w *OOMWatcher) report(o *oomWatch, n uint64) {
	for range n {
		w.onKill(o.pod, o.container)
	}
}

func readOOMKills(dir string) (uint64, error) {
	s, err := readString(dir, "memory.events")
	if err != nil {
		return 0, err
	}
	return parseKeyed(s)["oom_kill"], nil
}
