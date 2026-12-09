package fault

import (
	"strings"
	"testing"

	"github.com/tsaarni/teletap/internal/pods"
)

func TestSpecValidate(t *testing.T) {
	sel := pods.Selection{Pods: pods.StrList{"demo/app=client"}}
	netem := &NetemSpec{DelayMs: 10}
	tests := []struct {
		name  string
		match *PacketMatch
		act   Action
		err   string
	}{
		{"after_s with netem", &PacketMatch{AfterS: 5}, Action{Netem: netem}, ""},
		{"connections_pct with netem", &PacketMatch{ConnectionsPct: 10}, Action{Netem: netem}, ""},
		{"connections_pct 100", &PacketMatch{ConnectionsPct: 100}, Action{Netem: netem}, ""},
		{"connections_pct too large", &PacketMatch{ConnectionsPct: 101}, Action{Netem: netem}, "connections_pct"},
		{"after_s negative", &PacketMatch{AfterS: -1}, Action{Netem: netem}, "after_s"},
		{"after_s with dns", &PacketMatch{AfterS: 1, DNSNames: []string{"a.b"}}, Action{Netem: netem}, "cannot be combined"},
		{"close without match", nil, Action{Close: "reset"}, ""},
		{"close after bytes", &PacketMatch{AfterBytes: 100}, Action{Close: "reset"}, ""},
		{"close after time, some connections", &PacketMatch{AfterS: 2, ConnectionsPct: 50}, Action{Close: "reset"}, ""},
		{"close on fin", &PacketMatch{TCPFlags: []string{"fin"}}, Action{Close: "reset"}, ""},
		{"close on syn", &PacketMatch{TCPFlags: []string{"syn"}}, Action{Close: "reset"}, "handshake"},
		{"close fin", nil, Action{Close: "fin"}, ""},
		{"close fin after time, some", &PacketMatch{AfterS: 30, ConnectionsPct: 10}, Action{Close: "fin"}, ""},
		{"close fin after bytes", &PacketMatch{AfterBytes: 10}, Action{Close: "fin"}, "close=reset for after_bytes"},
		{"close bogus", nil, Action{Close: "rst"}, "invalid close"},
		{"close with dns", &PacketMatch{DNSNames: []string{"a.b"}}, Action{Close: "reset"}, "dns_names"},
		{"close and netem", nil, Action{Close: "reset", Netem: netem}, "exactly one"},
		{"reject with match", &PacketMatch{AfterS: 1}, Action{Reject: true}, "reject cannot"},
		{"redirect to service", nil, Action{Redirect: "demo/echo-broken"}, ""},
		{"redirect to service port", &PacketMatch{ConnectionsPct: 5}, Action{Redirect: "demo/echo:8080"}, ""},
		{"redirect to address", nil, Action{Redirect: "10.0.0.5:9999"}, ""},
		{"redirect to labels", nil, Action{Redirect: "demo/app=x"}, "want a Service, a Pod or an address"},
		{"redirect to namespace", nil, Action{Redirect: "demo"}, "want a Service, a Pod or an address"},
		{"redirect bad port", nil, Action{Redirect: "demo/echo:http"}, "invalid port"},
		{"redirect after bytes", &PacketMatch{AfterBytes: 5}, Action{Redirect: "demo/echo"}, "only connections_pct"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Spec{Name: "f", Selection: sel, Match: tt.match, Action: tt.act}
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

func TestCgroupSpecValidate(t *testing.T) {
	cg := &Cgroup{Freeze: true}
	tests := []struct {
		name string
		spec Spec
		err  string
	}{
		{"freeze", Spec{Action: Action{Cgroup: cg}}, ""},
		{"containers", Spec{Containers: pods.StrList{"app", "side*"}, Action: Action{Cgroup: cg}}, ""},
		{"bad pattern", Spec{Containers: pods.StrList{"["}, Action: Action{Cgroup: cg}}, "invalid pattern"},
		{"empty", Spec{Action: Action{Cgroup: &Cgroup{}}}, "at least one"},
		{"cpu", Spec{Action: Action{Cgroup: &Cgroup{CPUMaxCores: 0.5}}}, ""},
		{"cpu too small", Spec{Action: Action{Cgroup: &Cgroup{CPUMaxCores: 0.001}}}, "cpu_max_cores"},
		{"cpu negative", Spec{Action: Action{Cgroup: &Cgroup{CPUMaxCores: -1}}}, "cpu_max_cores"},
		{"io_max empty", Spec{Action: Action{Cgroup: &Cgroup{IOMax: &IOMax{}}}}, "io_max"},
		{"with peers", Spec{Selection: pods.Selection{Peers: pods.StrList{"demo/echo"}}, Action: Action{Cgroup: cg}}, "no peers"},
		{"with direction", Spec{Direction: Ingress, Action: Action{Cgroup: cg}}, "no peers"},
		{"with match", Spec{Match: &PacketMatch{AfterS: 1}, Action: Action{Cgroup: cg}}, "no peers"},
		{"and netem", Spec{Action: Action{Cgroup: cg, Netem: &NetemSpec{DelayMs: 1}}}, "exactly one"},
		{"containers with netem", Spec{Containers: pods.StrList{"app"}, Action: Action{Netem: &NetemSpec{DelayMs: 1}}}, "only for cgroup"},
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

func TestDiagReqSerialize(t *testing.T) {
	if n := len((&diagReq{fam: 10}).Serialize()); n != 56 {
		t.Fatalf("inet_diag_req_v2 serialized to %d bytes, want 56", n)
	}
}

func TestSpecSummary(t *testing.T) {
	for _, tc := range []struct {
		spec Spec
		want string
	}{
		{Spec{Action: Action{Netem: &NetemSpec{DelayMs: 100, JitterMs: 10, LossPct: 5, RateKbit: 1000}}},
			"netem delay 100ms jitter 10ms loss 5% rate 1000kbit; egress"},
		{Spec{Peers: pods.StrList{"demo/app=db"}, Ports: []uint16{5432, 5433},
			Direction: Both, Action: Action{Reject: true}},
			"reject; both; peers demo/app=db; ports 5432,5433"},
		{Spec{Match: &PacketMatch{AfterS: 30, ConnectionsPct: 10}, Action: Action{Close: "fin"}},
			"close fin; egress; match after 30s 10% of connections"},
		{Spec{Match: &PacketMatch{DNSNames: []string{"a.example"}}, Action: Action{DNSAnswer: "nxdomain"}, Disabled: true},
			"dns_answer nxdomain; egress; match dns_names a.example; disabled"},
		{Spec{Containers: pods.StrList{"app"}, Action: Action{Cgroup: &Cgroup{
			Freeze: true, CPUMaxCores: 0.5, MemoryMaxBytes: 1000, IOMax: &IOMax{ReadBytesPerS: 10, WriteOperationsPerS: 5},
		}}}, "cgroup freeze cpu_max_cores 0.5 memory_max_bytes 1000 io_max rbps=10 wiops=5; containers app"},
	} {
		if got := tc.spec.Summary(); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
}
