package sysnames

import "testing"

func TestNames(t *testing.T) {
	for n, want := range map[uint32]string{111: "ECONNREFUSED", 512: "ERESTARTSYS", 4000: "4000"} {
		if got := Errno(n); got != want {
			t.Errorf("Errno(%d) = %q, want %q", n, got, want)
		}
	}
	if n, ok := ErrnoNumber("EIO"); !ok || n != 5 {
		t.Errorf("ErrnoNumber(EIO) = %d, %v", n, ok)
	}
	n, ok := SyscallNumber("connect")
	if !ok || Syscall(n) != "connect" {
		t.Errorf("connect = %d, %v", n, ok)
	}
	if _, ok := SyscallNumber("nosuchcall"); ok {
		t.Error("nosuchcall found")
	}
}
