// Package netns runs code in the network namespace of a process.
package netns

import (
	"fmt"
	"runtime"

	"github.com/vishvananda/netlink"
	vns "github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Do runs fn on a thread switched into the network namespace of pid.
// pid 0 means our own namespace, which is the node's (hostNetwork).
// Sockets created inside fn stay in that namespace after we switch back.
// Goroutines started inside fn do NOT run in the namespace.
func Do(pid int, fn func() error) error {
	if pid == 0 {
		return fn()
	}
	runtime.LockOSThread()
	orig, err := vns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer orig.Close()
	target, err := vns.GetFromPid(pid)
	if err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("netns of pid %d: %w", pid, err)
	}
	defer target.Close()
	if err := vns.Set(target); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	ferr := fn()
	if err := vns.Set(orig); err != nil {
		// Keep the thread locked: the runtime discards it when this
		// goroutine exits, instead of reusing a thread in the wrong netns.
		return fmt.Errorf("restore netns: %w", err)
	}
	runtime.UnlockOSThread()
	return ferr
}

// Handle returns a netlink handle bound to the network namespace of pid.
func Handle(pid int) (*netlink.Handle, error) {
	if pid == 0 {
		return netlink.NewHandle(unix.NETLINK_ROUTE)
	}
	ns, err := vns.GetFromPid(pid)
	if err != nil {
		return nil, fmt.Errorf("netns of pid %d: %w", pid, err)
	}
	defer ns.Close()
	return netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
}

// Open returns a handle to the network namespace of pid, for APIs that take a
// namespace file descriptor. The caller closes it.
func Open(pid int) (vns.NsHandle, error) {
	return vns.GetFromPid(pid)
}
