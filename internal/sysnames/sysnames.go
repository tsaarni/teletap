// Package sysnames names the syscalls and errnos of the node's architecture.
package sysnames

//go:generate go run sysnames_gen.go

import (
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// MaxErrno is the highest errno a syscall returns.
const MaxErrno = 4095

// kernelErrnos are the kernel's internal errnos that syscalls return when a signal interrupts them.
var kernelErrnos = map[uint32]string{
	512: "ERESTARTSYS", 513: "ERESTARTNOINTR", 514: "ERESTARTNOHAND", 516: "ERESTART_RESTARTBLOCK",
}

var (
	once     sync.Once
	syscallN map[string]uint32
	errnoN   map[string]uint32
)

func reverse() {
	syscallN = map[string]uint32{}
	for n, s := range syscalls {
		syscallN[s] = n
	}
	errnoN = map[string]uint32{}
	for n := uint32(MaxErrno); n > 0; n-- {
		if s := errnoName(n); s != "" {
			errnoN[s] = n
		}
	}
}

// Syscall returns the name of syscall n, or its number if it has none.
func Syscall(n uint32) string {
	if s, ok := syscalls[n]; ok {
		return s
	}
	return strconv.FormatUint(uint64(n), 10)
}

// SyscallNumber returns the number of a syscall name, false if this architecture has no such syscall.
func SyscallNumber(name string) (uint32, bool) {
	once.Do(reverse)
	n, ok := syscallN[name]
	return n, ok
}

// Errno returns the name of errno n, or its number if it has none.
func Errno(n uint32) string {
	if s := errnoName(n); s != "" {
		return s
	}
	return strconv.FormatUint(uint64(n), 10)
}

// ErrnoNumber returns the number of an errno name, false if there is none.
func ErrnoNumber(name string) (uint32, bool) {
	once.Do(reverse)
	n, ok := errnoN[name]
	return n, ok
}

func errnoName(n uint32) string {
	if s, ok := kernelErrnos[n]; ok {
		return s
	}
	return unix.ErrnoName(syscall.Errno(n))
}
