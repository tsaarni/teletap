package fault

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"teletap/internal/pods"
)

// Redirect faults are cgroup connect4/connect6 programs (connect.c) on the
// pod's cgroup: they rewrite the destination of the pod's TCP connect()
// calls, so they act on new connections of all containers in the pod. Each
// pod gets its own program instance with its redirect faults as rules; a
// change loads a new instance and swaps it into the cgroup links.
const maxRedirects = 16 // MAX_RULES in connect.c

// redirEntry is one redirect fault on one pod, in fault order.
type redirEntry struct {
	Fault  string
	Match  pods.Match
	Pct    int
	Target pods.Target
}

func (e redirEntry) key() string {
	return fmt.Sprintf("%s|%s|%d|%v|%d", e.Fault, e.Match.String(), e.Pct, e.Target.IPs, e.Target.Port)
}

// redirPod is the redirect program instance on one pod's cgroup.
type redirPod struct {
	pid       int // sandbox (pause) process, node PID namespace
	pod       string
	objs      *connectObjects
	links     []link.Link
	installed []redirEntry
	totals    map[string][2]uint64 // counters of replaced instances, per fault
}

// apply makes the pod's cgroup carry exactly the given redirects.
func (r *redirPod) apply(want []redirEntry) error {
	if slices.EqualFunc(want, r.installed, func(a, b redirEntry) bool { return a.key() == b.key() }) {
		return nil
	}
	if len(want) > maxRedirects {
		return fmt.Errorf("at most %d redirect faults per pod", maxRedirects)
	}
	r.saveTotals()
	if len(want) == 0 {
		r.close()
		return nil
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	objs := &connectObjects{}
	if err := loadConnectObjects(objs, nil); err != nil {
		return fmt.Errorf("load connect programs: %w", err)
	}
	if err := fillRules(objs, want); err != nil {
		objs.Close()
		return err
	}
	if r.links == nil {
		cg, err := podCgroup(r.pid)
		if err != nil {
			objs.Close()
			return err
		}
		for _, a := range []struct {
			prog *ebpf.Program
			typ  ebpf.AttachType
		}{{objs.Redirect4, ebpf.AttachCGroupInet4Connect}, {objs.Redirect6, ebpf.AttachCGroupInet6Connect}} {
			l, err := link.AttachCgroup(link.CgroupOptions{Path: cg, Attach: a.typ, Program: a.prog})
			if err != nil {
				for _, l := range r.links {
					l.Close()
				}
				r.links = nil
				objs.Close()
				return fmt.Errorf("attach to cgroup %s: %w", cg, err)
			}
			r.links = append(r.links, l)
		}
	} else {
		for i, p := range []*ebpf.Program{objs.Redirect4, objs.Redirect6} {
			if err := r.links[i].Update(p); err != nil {
				objs.Close()
				return fmt.Errorf("update cgroup link: %w", err)
			}
		}
		r.objs.Close()
	}
	r.objs, r.installed = objs, want
	return nil
}

func (r *redirPod) close() {
	for _, l := range r.links {
		l.Close()
	}
	if r.objs != nil {
		r.objs.Close()
	}
	r.links, r.objs, r.installed = nil, nil, nil
}

// counts returns per installed fault the connects to its peers and ports,
// and the connections redirected.
func (r *redirPod) counts() map[string][2]uint64 {
	out := map[string][2]uint64{}
	for f, t := range r.totals {
		out[f] = t
	}
	if r.objs == nil {
		return out
	}
	for i, e := range r.installed {
		var seen, redirected uint64
		r.objs.Counts.Lookup(uint32(2*i), &seen)
		r.objs.Counts.Lookup(uint32(2*i+1), &redirected)
		t := out[e.Fault]
		out[e.Fault] = [2]uint64{t[0] + seen, t[1] + redirected}
	}
	return out
}

// saveTotals keeps the counters of the current instance before it is replaced.
func (r *redirPod) saveTotals() {
	r.totals = r.counts()
	for f := range r.totals {
		if !slices.ContainsFunc(r.installed, func(e redirEntry) bool { return e.Fault == f }) {
			delete(r.totals, f) // fault no longer on this pod
		}
	}
}

func fillRules(objs *connectObjects, want []redirEntry) error {
	for i, e := range want {
		rule := connectRule{
			Used:    1,
			Pct:     uint32(e.Pct),
			AnyPeer: b2u(len(e.Match.Nets) == 0),
			AnyPort: b2u(len(e.Match.Ports) == 0),
			ToPort:  e.Target.Port,
		}
		if rule.Pct == 0 {
			rule.Pct = 100
		}
		for _, ip := range e.Target.IPs {
			if v4 := ip.To4(); v4 != nil {
				if rule.Has4 == 0 {
					rule.Has4 = 1
					copy(rule.To4[:], v4)
				}
			} else if rule.Has6 == 0 {
				rule.Has6 = 1
				copy(rule.To6[:], ip.To16())
			}
		}
		if err := objs.Rules.Put(uint32(i), rule); err != nil {
			return fmt.Errorf("redirect rule: %w", err)
		}
		for _, n := range e.Match.Nets {
			ones, _ := n.Mask.Size()
			key := connectPeerKey{Rule: uint32(i)}
			if v4 := n.IP.To4(); v4 != nil && len(n.Mask) == 4 {
				copy(key.Addr[:], net.IPv4(v4[0], v4[1], v4[2], v4[3]).To16()) // ::ffff:a.b.c.d
				key.Prefixlen = 32 + 96 + uint32(ones)
			} else {
				copy(key.Addr[:], n.IP.To16())
				key.Prefixlen = 32 + uint32(ones)
			}
			if err := objs.Peers.Put(key, uint8(1)); err != nil {
				return fmt.Errorf("redirect peers: %w", err)
			}
		}
		for _, p := range e.Match.Ports {
			if err := objs.Ports.Put(connectPortKey{Rule: uint32(i), Port: uint32(p)}, uint8(1)); err != nil {
				return fmt.Errorf("redirect ports: %w", err)
			}
		}
	}
	return nil
}

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// nodeCgroupRoot is the node's cgroup2 mount, seen through the node's init
// process (teletap runs with hostPID).
const nodeCgroupRoot = "/proc/1/root/sys/fs/cgroup"

// podCgroup returns the path of the cgroup of the pod whose sandbox runs as
// pid: the parent of the sandbox container's cgroup. /proc/<pid>/cgroup
// shows paths relative to the reader's cgroup namespace, so it is read from
// the node's.
func podCgroup(pid int) (string, error) {
	data, err := readInNodeCgroupNS(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		rel, ok := strings.CutPrefix(sc.Text(), "0::")
		if !ok {
			continue
		}
		pod := filepath.Dir(filepath.Clean(rel))
		if strings.Contains(pod, "..") || !strings.Contains(filepath.Base(pod), "pod") {
			return "", fmt.Errorf("pid %d: unexpected cgroup %q", pid, rel)
		}
		path := filepath.Join(nodeCgroupRoot, pod)
		if _, err := os.Stat(path); err != nil {
			return "", err
		}
		return path, nil
	}
	return "", fmt.Errorf("pid %d: no cgroup v2 entry", pid)
}

func readInNodeCgroupNS(file string) ([]byte, error) {
	runtime.LockOSThread()
	self, err := unix.Open("/proc/thread-self/ns/cgroup", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	defer unix.Close(self)
	node, err := unix.Open("/proc/1/ns/cgroup", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	defer unix.Close(node)
	if err := unix.Setns(node, unix.CLONE_NEWCGROUP); err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("enter node cgroup namespace: %w", err)
	}
	data, rerr := os.ReadFile(file)
	if err := unix.Setns(self, unix.CLONE_NEWCGROUP); err != nil {
		// Keep the thread locked: the runtime discards it.
		return nil, errors.Join(rerr, fmt.Errorf("restore cgroup namespace: %w", err))
	}
	runtime.UnlockOSThread()
	return data, rerr
}
