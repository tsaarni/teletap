package fault

import (
	"strings"
	"testing"
	"time"

	"github.com/tsaarni/teletap/internal/pods"
	"github.com/tsaarni/teletap/internal/sysnames"
)

func TestSyscallSpecValidate(t *testing.T) {
	fail := &Syscall{Syscalls: pods.StrList{"connect"}, Errno: "ECONNREFUSED"}
	tests := []struct {
		name string
		spec Spec
		err  string
	}{
		{"errno", Spec{Action: Action{Syscall: fail}}, ""},
		{"delay", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"fsync"}, DelayMs: 100}}}, ""},
		{"paths", Spec{Processes: pods.StrList{"postgres"}, Containers: pods.StrList{"db"},
			Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"openat", "fsync"}, Paths: pods.StrList{"/data/**"}, Errno: "EIO"}}}, ""},
		{"no syscalls", Spec{Action: Action{Syscall: &Syscall{Errno: "EIO"}}}, "syscalls is required"},
		{"no effect", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}}}}, "errno, delay_ms or hold"},
		{"hold", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"connect"}, Hold: true, Count: 1}}}, ""},
		{"hold with errno", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"connect"}, Hold: true, Errno: "EIO"}}}, "hold takes no"},
		{"hold with delay", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"connect"}, Hold: true, DelayMs: 5}}}, "hold takes no"},
		{"negative count", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}, Errno: "EIO", Count: -1}}}, "count"},
		{"unknown syscall", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"nosuchcall"}, Errno: "EIO"}}}, "unknown syscall"},
		{"unknown errno", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}, Errno: "ENOSUCH"}}}, "unknown errno"},
		{"paths without file", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"connect"}, Paths: pods.StrList{"/x"}, Errno: "EIO"}}}, "connect takes no path"},
		{"relative path", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}, Paths: pods.StrList{"x"}, Errno: "EIO"}}}, "not absolute"},
		{"bad path pattern", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}, Paths: pods.StrList{"/["}, Errno: "EIO"}}}, "invalid pattern"},
		{"negative delay", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}, DelayMs: -1}}}, "delay_ms"},
		{"pct", Spec{Action: Action{Syscall: &Syscall{Syscalls: pods.StrList{"read"}, Errno: "EIO", CallsPct: 101}}}, "calls_pct"},
		{"bad process pattern", Spec{Processes: pods.StrList{"["}, Action: Action{Syscall: fail}}, "processes"},
		{"with peers", Spec{Selection: pods.Selection{Peers: pods.StrList{"demo/echo"}}, Action: Action{Syscall: fail}}, "no peers"},
		{"processes with cgroup", Spec{Processes: pods.StrList{"app"}, Action: Action{Cgroup: &Cgroup{Freeze: true}}}, "only for syscall"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.spec
			s.Name = "f"
			s.Pods = pods.StrList{"demo/app=client"}
			err := s.validate()
			switch {
			case tt.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.err != "" && err == nil:
				t.Fatalf("want error containing %q, got none", tt.err)
			case tt.err != "" && !strings.Contains(err.Error(), tt.err):
				t.Fatalf("want error containing %q, got %v", tt.err, err)
			}
		})
	}
}

func TestSyscallRule(t *testing.T) {
	e := &faultEntry{id: 7, spec: Spec{Name: "f", Processes: pods.StrList{"pg*"}, Action: Action{Syscall: &Syscall{
		Syscalls: pods.StrList{"fsync"}, Errno: "EIO", DelayMs: 2.5,
	}}}}
	r := e.rule()
	fsync, _ := sysnames.SyscallNumber("fsync")
	if r.ID != 7 || r.Fault != "f" || !r.Syscalls[fsync] || len(r.Syscalls) != 1 || r.Errno != 5 ||
		r.Delay != 2500*time.Microsecond || r.Pct != 100 || r.Processes[0] != "pg*" {
		t.Errorf("rule = %+v", r)
	}
}

func TestSyscallSummary(t *testing.T) {
	s := Spec{Containers: pods.StrList{"db"}, Processes: pods.StrList{"postgres"}, Action: Action{Syscall: &Syscall{
		Syscalls: pods.StrList{"fsync", "fdatasync"}, Paths: pods.StrList{"/data/**"}, Errno: "EIO", DelayMs: 200, CallsPct: 10,
	}}}
	want := "syscall fsync,fdatasync delay 200ms errno EIO 10% of calls on /data/**; containers db; processes postgres"
	if got := s.Summary(); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
