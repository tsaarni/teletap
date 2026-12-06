package inject

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// ntARMSystemCall is the register set of the syscall number. It is not in x0..x30.
const ntARMSystemCall = 0x404

// skipSyscall makes the kernel skip the syscall the thread is entering: syscall -1 returns ENOSYS.
func skipSyscall(tid int) error {
	nr := int32(-1)
	iov := unix.Iovec{Base: (*byte)(unsafe.Pointer(&nr)), Len: uint64(unsafe.Sizeof(nr))}
	return ptracePtr(unix.PTRACE_SETREGSET, tid, ntARMSystemCall, unsafe.Pointer(&iov))
}

// setReturn sets the return value of the syscall the thread is leaving.
func setReturn(tid int, v int64) error {
	var r unix.PtraceRegsArm64
	if err := unix.PtraceGetRegSetArm64(tid, unix.NT_PRSTATUS, &r); err != nil {
		return err
	}
	r.Regs[0] = uint64(v)
	return unix.PtraceSetRegSetArm64(tid, unix.NT_PRSTATUS, &r)
}
