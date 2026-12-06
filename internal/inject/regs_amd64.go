package inject

import "golang.org/x/sys/unix"

// skipSyscall makes the kernel skip the syscall the thread is entering: syscall -1 returns ENOSYS.
func skipSyscall(tid int) error {
	var r unix.PtraceRegs
	if err := unix.PtraceGetRegs(tid, &r); err != nil {
		return err
	}
	r.Orig_rax = ^uint64(0)
	return unix.PtraceSetRegs(tid, &r)
}

// setReturn sets the return value of the syscall the thread is leaving.
func setReturn(tid int, v int64) error {
	var r unix.PtraceRegs
	if err := unix.PtraceGetRegs(tid, &r); err != nil {
		return err
	}
	r.Rax = uint64(v)
	return unix.PtraceSetRegs(tid, &r)
}
