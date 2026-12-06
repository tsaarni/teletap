package trace

import (
	"slices"
	"testing"

	"github.com/tsaarni/teletap/internal/event"
)

func TestExitStatus(t *testing.T) {
	for _, tc := range []struct {
		status uint32
		code   int
		signal string
	}{
		{0, 0, ""},
		{3 << 8, 3, ""},
		{9, 0, "SIGKILL"},
		{0x80 | 6, 0, "SIGABRT"}, // core dumped
	} {
		code, sig := exitStatus(tc.status)
		if sig != tc.signal || (sig == "" && (code == nil || *code != tc.code)) || (sig != "" && code != nil) {
			t.Errorf("exitStatus(%#x) = %v, %q", tc.status, code, sig)
		}
	}
}

func TestSplitArgs(t *testing.T) {
	for in, want := range map[string][]string{
		"curl\x00-s\x00\x00x\x00": {"curl", "-s", "", "x"},
		"sh\x00-c\x00ech":         {"sh", "-c", "ech"}, // cut at the BPF buffer size
		"":                        nil,
	} {
		if got := splitArgs([]byte(in)); !slices.Equal(got, want) {
			t.Errorf("splitArgs(%q) = %q", in, got)
		}
	}
}

func TestNames(t *testing.T) {
	if got := errnoName(111); got != "ECONNREFUSED" {
		t.Errorf("errnoName(111) = %q", got)
	}
	if got := errnoName(512); got != "ERESTARTSYS" {
		t.Errorf("errnoName(512) = %q", got)
	}
	if got := errnoName(4000); got != "4000" {
		t.Errorf("errnoName(4000) = %q", got)
	}
	n, ok := lookupName("connect", maxSyscall, syscallName)
	if !ok || syscallName(n) != "connect" {
		t.Errorf("connect = %d, %v", n, ok)
	}
}

func TestSyscallFilter(t *testing.T) {
	if _, err := NewSyscallFilter([]string{"nosuchcall"}, nil); err == nil {
		t.Error("unknown syscall accepted")
	}
	if _, err := NewSyscallFilter(nil, []string{"ENOSUCH"}); err == nil {
		t.Error("unknown errno accepted")
	}
	ev := func(sc, errno string) *event.Event {
		return &event.Event{EventName: event.SyscallError, Syscall: sc, Errno: errno}
	}

	all, _ := NewSyscallFilter(nil, nil)
	if !all.Keep(ev("openat", "ENOENT")) || all.Keep(ev("read", "EAGAIN")) || all.Keep(ev("read", "ERESTARTSYS")) {
		t.Error("default filter: want all but the noisy errnos")
	}
	if eagain, _ := lookupName("EAGAIN", maxErrno+1, errnoName); all.wantsErrno(eagain) || !all.wantsErrno(2) {
		t.Error("default filter in BPF: want all but the noisy errnos")
	}

	if all.Keep(ev("futex", "ETIMEDOUT")) || !all.Keep(ev("connect", "ETIMEDOUT")) {
		t.Error("default filter: want all ETIMEDOUT but futex's")
	}
	for _, f := range []*SyscallFilter{must(NewSyscallFilter([]string{"futex"}, nil)), must(NewSyscallFilter(nil, []string{"ETIMEDOUT"}))} {
		if !f.Keep(ev("futex", "ETIMEDOUT")) {
			t.Error("futex ETIMEDOUT dropped when futex or ETIMEDOUT is listed")
		}
	}

	f, err := NewSyscallFilter([]string{"connect"}, []string{"EAGAIN", "ECONNREFUSED"})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Keep(ev("connect", "EAGAIN")) || !f.Keep(ev("connect", "ECONNREFUSED")) {
		t.Error("listed errnos dropped")
	}
	if f.Keep(ev("connect", "ETIMEDOUT")) || f.Keep(ev("openat", "ECONNREFUSED")) {
		t.Error("errno or syscall not listed kept")
	}
	connect, _ := lookupName("connect", maxSyscall, syscallName)
	if !f.wantsSyscall(connect) || f.wantsSyscall(connect+1) || !f.wantsErrno(111) || f.wantsErrno(2) {
		t.Error("BPF filter does not match the lists")
	}
}

func must(f *SyscallFilter, err error) *SyscallFilter {
	if err != nil {
		panic(err)
	}
	return f
}
