package inspect

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"teletap/internal/pods"
)

// Process comments: which process of the pod holds the socket of a flow,
// e.g. "process app/nginx pid 123" (container/comm, node PID). Unlike
// Sockets, which walks /proc/*/fd of the whole node, only the pod is read:
//
//   - The flow's socket inode comes from the pod's socket tables,
//     /proc/<pid>/net/{tcp,tcp6,udp,udp6} of the sandbox process (they show
//     its netns, so no setns): the exact 5-tuple or else, for a connection
//     not accepted yet or unconnected UDP, the listening or bound socket on
//     the local port.
//   - The holders of socket inodes come from /proc/<pid>/fd of the pod's
//     processes: those in the cgroups under the pod's cgroup (the parent of
//     the sandbox's), with the container named by its ID in the cgroup path.
//
// Both are snapshots, read again only on a miss and at most every
// sockRefresh and ownerRefresh. A miss that may not refresh yet is deferred:
// the flow's later packets retry it (procRetryFor).

const (
	sockRefresh  = 200 * time.Millisecond
	ownerRefresh = time.Second
	// Bounds of one walk of the pod's processes.
	maxOwnerProcs = 4096
	maxOwnerFDs   = 1 << 17
	ownerWalkTime = 500 * time.Millisecond
)

// sockKey is a socket in the pod's socket tables. Bound sockets (listening,
// unconnected UDP) have a zero remote, and an unspecified local address if
// bound to all.
type sockKey struct {
	proto         uint8
	local, remote netip.AddrPort
}

// sockTable maps the pod's sockets to their inodes.
type sockTable struct {
	conns map[sockKey]uint64 // connected
	bound map[sockKey]uint64 // listening TCP, unconnected UDP
}

// find returns the inode of the socket of a flow: connected to remote, or
// else bound to local's port.
func (t sockTable) find(proto uint8, local, remote netip.AddrPort) (uint64, bool) {
	if ino, ok := t.conns[sockKey{proto, local, remote}]; ok {
		return ino, true
	}
	for _, a := range []netip.Addr{local.Addr(), netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if ino, ok := t.bound[sockKey{proto, netip.AddrPortFrom(a, local.Port()), netip.AddrPort{}}]; ok {
			return ino, true
		}
	}
	return 0, false
}

// sockOwner is a process holding a socket.
type sockOwner struct {
	pid       int
	comm      string
	container string // "" if unknown
}

func (o sockOwner) String() string {
	name := o.comm
	if o.container != "" {
		name = o.container + "/" + o.comm
	}
	return fmt.Sprintf("process %s pid %d", name, o.pid)
}

// procFinder finds the processes holding the pod's sockets. Only the writer
// uses it.
type procFinder struct {
	// readSocks reads the socket tables, scanOwners walks the pod's
	// processes; fakes in tests.
	readSocks  func() sockTable
	scanOwners func() map[uint64]sockOwner
	now        func() time.Time

	socks   sockTable
	sockAt  time.Time // last read; zero: never
	owners  map[uint64]sockOwner
	ownerAt time.Time
}

// newProcFinder finds the processes of the pod whose sandbox process is pid.
// containers names them.
func newProcFinder(pid int, containers func() pods.ContainerSet) *procFinder {
	return &procFinder{
		readSocks:  func() sockTable { return readSockTable(fmt.Sprintf("/proc/%d/net", pid)) },
		scanOwners: func() map[uint64]sockOwner { return podSockOwners(pid, containers()) },
		now:        time.Now,
	}
}

// lookup returns the comment for the process holding the pod's socket of a
// flow, or "" if not found. done is false if the lookup should be retried on
// a later packet: a snapshot was too recent to read again.
func (p *procFinder) lookup(proto uint8, local, remote netip.AddrPort) (comment string, done bool) {
	ino, ok := p.socks.find(proto, local, remote)
	if !ok {
		if !p.due(p.sockAt, sockRefresh) {
			return "", false
		}
		p.socks, p.sockAt = p.readSocks(), p.now()
		if ino, ok = p.socks.find(proto, local, remote); !ok {
			return "", true // not the pod's socket, or already closed
		}
	}
	o, ok := p.owners[ino]
	if !ok {
		if !p.due(p.ownerAt, ownerRefresh) {
			return "", false
		}
		p.owners, p.ownerAt = p.scanOwners(), p.now()
		if o, ok = p.owners[ino]; !ok {
			return "", true
		}
	}
	return o.String(), true
}

func (p *procFinder) due(last time.Time, every time.Duration) bool {
	return last.IsZero() || p.now().Sub(last) >= every
}

// readSockTable reads the TCP and UDP sockets of a netns from its /proc/net
// directory. Unreadable tables are left out.
func readSockTable(dir string) sockTable {
	t := sockTable{conns: map[sockKey]uint64{}, bound: map[sockKey]uint64{}}
	for _, f := range []struct {
		name  string
		proto uint8
	}{{"tcp", unix.IPPROTO_TCP}, {"tcp6", unix.IPPROTO_TCP}, {"udp", unix.IPPROTO_UDP}, {"udp6", unix.IPPROTO_UDP}} {
		fh, err := os.Open(filepath.Join(dir, f.name))
		if err != nil {
			continue
		}
		parseSockTable(fh, f.proto, t)
		fh.Close()
	}
	return t
}

// tcpListen is TCP_LISTEN in /proc/net/tcp's st column.
const tcpListen = 0x0A

// parseSockTable adds the sockets of a /proc/net/{tcp,tcp6,udp,udp6} table
// to t. IPv4-mapped addresses are unmapped. Sockets without an inode
// (TIME_WAIT) and bound TCP sockets that don't listen are left out.
func parseSockTable(r io.Reader, proto uint8, t sockTable) {
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		local, ok1 := parseSockAddr(f[1])
		remote, ok2 := parseSockAddr(f[2])
		st, err1 := strconv.ParseUint(f[3], 16, 8)
		ino, err2 := strconv.ParseUint(f[9], 10, 64)
		if !ok1 || !ok2 || err1 != nil || err2 != nil || ino == 0 {
			continue
		}
		if !remote.Addr().IsUnspecified() || remote.Port() != 0 {
			t.conns[sockKey{proto, local, remote}] = ino
		} else if proto == unix.IPPROTO_UDP || st == tcpListen {
			t.bound[sockKey{proto, local, netip.AddrPort{}}] = ino
		}
	}
}

// parseSockAddr parses an address of /proc/net/tcp: "0100007F:0050". The
// address is printed as 32-bit words in host byte order, the port as a
// number.
func parseSockAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok || len(h) != 8 && len(h) != 32 {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(h)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if err != nil || err2 != nil {
		return netip.AddrPort{}, false
	}
	b := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
}

// podSockOwners maps the socket inodes held by the processes of the pod
// whose sandbox process is pid to the processes. The first holder found is
// kept (sockets are shared after fork).
func podSockOwners(pid int, containers pods.ContainerSet) map[uint64]sockOwner {
	owners := map[uint64]sockOwner{}
	dir, err := podCgroupDir(pid)
	if err != nil {
		slog.Debug("capture: pod processes unknown", "pid", pid, "err", err)
		return owners
	}
	ids := slices.Sorted(maps.Keys(containers))
	deadline := time.Now().Add(ownerWalkTime)
	procs, fds := 0, 0
	errStop := errors.New("limit")
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
		if err != nil {
			return nil
		}
		container := ""
		for _, id := range ids {
			if strings.Contains(path, id) {
				container = containers[id]
				break
			}
		}
		for _, s := range strings.Fields(string(b)) {
			if procs >= maxOwnerProcs || fds >= maxOwnerFDs || time.Now().After(deadline) {
				return errStop
			}
			procs++
			p, _ := strconv.Atoi(s)
			fds += procSockets(p, container, owners)
		}
		return nil
	})
	return owners
}

// procSockets adds the sockets held by process pid to owners and returns how
// many file descriptors it read.
func procSockets(pid int, container string, owners map[uint64]sockOwner) int {
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(fdDir)
	if err != nil {
		return 0
	}
	comm := ""
	for _, e := range ents {
		link, err := os.Readlink(fdDir + "/" + e.Name())
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		ino, err := strconv.ParseUint(strings.TrimSuffix(link[len("socket:["):], "]"), 10, 64)
		if err != nil {
			continue
		}
		if _, seen := owners[ino]; seen {
			continue
		}
		if comm == "" {
			b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
			comm = strings.TrimSpace(string(b))
		}
		owners[ino] = sockOwner{pid: pid, comm: comm, container: container}
	}
	return len(ents)
}

// podCgroupDir is the pod's cgroup directory: the parent of the sandbox
// process's cgroup, under /sys/fs/cgroup (cgroup v2, or the v1 pids
// hierarchy). teletap must see the node's cgroup tree (cgroup namespace of
// the node).
func podCgroupDir(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	rel, mount, err := podCgroup(string(b))
	if err != nil {
		return "", err
	}
	return filepath.Join("/sys/fs/cgroup", mount, rel), nil
}

// podCgroup returns the pod's cgroup, the parent of the sandbox's, from
// /proc/<pid>/cgroup, and the hierarchy's directory under /sys/fs/cgroup.
// It refuses paths outside our cgroup namespace and parents that don't look
// like a pod's (kubepods-...-pod<uid>.slice, /kubepods/.../pod<uid>), so the
// walk stays within the pod.
func podCgroup(cgroupFile string) (rel, mount string, err error) {
	var v1 string
	for line := range strings.Lines(cgroupFile) {
		f := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(f) != 3 {
			continue
		}
		if f[0] == "0" && f[1] == "" {
			rel, mount = f[2], ""
			break
		}
		if slices.Contains(strings.Split(f[1], ","), "pids") {
			v1 = f[2]
		}
	}
	if rel == "" && v1 != "" {
		rel, mount = v1, "pids"
	}
	if rel == "" {
		return "", "", errors.New("no cgroup v2 or pids cgroup")
	}
	if strings.Contains(rel, "..") {
		return "", "", fmt.Errorf("cgroup %s is outside our cgroup namespace", rel)
	}
	parent := filepath.Dir(rel)
	if !strings.Contains(filepath.Base(parent), "pod") {
		return "", "", fmt.Errorf("cgroup %s is not a pod's", parent)
	}
	return parent, mount, nil
}
