// Package netns runs code and opens netlink handles inside the network namespace of a process.
package netns

import (
	"fmt"
	"runtime"

	"github.com/vishvananda/netlink"
	vns "github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Do runs fn in the network namespace of pid. Pid 0 means the current namespace.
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
		return fmt.Errorf("restore netns: %w", err)
	}
	runtime.UnlockOSThread()
	return ferr
}

// Handle returns a netlink handle for the network namespace of pid. Pid 0 means the current namespace.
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

func Open(pid int) (vns.NsHandle, error) {
	return vns.GetFromPid(pid)
}
