package resource

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func cgroupFiles(usageUsec, periods, throttled, someTotal string) map[string]string {
	return map[string]string{
		"memory.current":        "1000000\n",
		"memory.stat":           "anon 600000\nfile 400000\nshmem 0\nkernel 50000\ninactive_file 300000\npgfault 120\npgmajfault 20\n",
		"memory.events":         "low 0\nhigh 3\nmax 0\noom 1\noom_kill 1\n",
		"memory.max":            "2000000\n",
		"memory.high":           "max\n",
		"cpu.stat":              "usage_usec " + usageUsec + "\nuser_usec 1500000\nsystem_usec 500000\nnr_periods " + periods + "\nnr_throttled " + throttled + "\nthrottled_usec 250000\n",
		"cpu.max":               "50000 100000\n",
		"cpuset.cpus.effective": "0-3\n",
		"pids.current":          "7\n",
		"pids.max":              "max\n",
		"io.stat":               "8:0 rbytes=100 wbytes=200 rios=1 wios=2 dbytes=0 dios=0\n8:16 rbytes=10 wbytes=20 rios=1 wios=1\n",
		"cpu.pressure":          "some avg10=1.50 avg60=0.00 avg300=0.00 total=" + someTotal + "\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=0\n",
	}
}

func TestStats(t *testing.T) {
	dir := t.TempDir()
	cgroupRoot = dir
	t.Cleanup(func() { cgroupRoot = "/sys/fs/cgroup" })

	writeFiles(t, dir, cgroupFiles("2000000", "100", "10", "0"))
	prev, err := Read("app", 1, "/", Options{})
	if err != nil {
		t.Fatal(err)
	}
	// 0.5 s of CPU and 0.1 s of CPU pressure over a 1 s window, throttled in 5 of 10 periods.
	writeFiles(t, dir, cgroupFiles("2500000", "110", "15", "100000"))
	cur, err := Read("app", 1, "/", Options{})
	if err != nil {
		t.Fatal(err)
	}
	cur.At = prev.At.Add(time.Second)

	st := Stats(prev, cur)
	if got := *st.CPU.UsageCores; got != 0.5 {
		t.Errorf("usage_cores = %v, want 0.5", got)
	}
	if got := *st.CPU.ThrottledPct; got != 50 {
		t.Errorf("throttled_pct = %v, want 50", got)
	}
	if got := *st.CPU.LimitCores; got != 0.5 {
		t.Errorf("limit_cores = %v, want 0.5", got)
	}
	if st.CPU.TimeS != 2.5 || st.CPU.CPUs != "0-3" {
		t.Errorf("cpu = %+v", st.CPU)
	}
	m := st.Memory
	if m.WorkingSetBytes != 700000 || m.AnonBytes != 600000 || *m.LimitBytes != 2000000 || m.HighBytes != nil {
		t.Errorf("memory = %+v", m)
	}
	if *m.LimitUtilizationPct != 35 || m.OOMKills != 1 || m.HighEvents != 3 || *m.KernelBytes != 50000 {
		t.Errorf("memory = %+v", m)
	}
	if st.Paging.FaultsMinor != 100 || st.Paging.FaultsMajor != 20 {
		t.Errorf("paging = %+v", st.Paging)
	}
	if st.Pids.Count != 7 || st.Pids.Limit != nil {
		t.Errorf("pids = %+v", st.Pids)
	}
	if *st.Disk != (Disk{ReadBytes: 110, WriteBytes: 220, ReadOperations: 2, WriteOperations: 3}) {
		t.Errorf("disk = %+v", st.Disk)
	}
	if got := *st.Pressure.CPUSomePct; got < 9.99 || got > 10.01 {
		t.Errorf("cpu_some_pct = %v, want 10", got)
	}
	if st.Pressure.MemorySomePct != nil {
		t.Errorf("memory pressure without a file: %v", *st.Pressure.MemorySomePct)
	}

	// One read: no rates, pressure from avg10.
	st = Stats(nil, cur)
	if st.CPU.UsageCores != nil || st.CPU.ThrottledPct != nil {
		t.Errorf("rates without a window: %+v", st.CPU)
	}
	if *st.Pressure.CPUSomePct != 1.5 || *st.Pressure.CPUFullPct != 0.5 {
		t.Errorf("pressure = %+v", st.Pressure)
	}
}

func TestParseStat(t *testing.T) {
	// Field 2 may hold spaces and parentheses.
	s := "42 (my (app) x) S 1 42 42 0 -1 4194560 500 0 7 0 250 50 0 0 20 0 3 0 100 4096000 256 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
	p, err := parseStat(s)
	if err != nil {
		t.Fatal(err)
	}
	if p.command != "my (app) x" || p.minflt != 500 || p.majflt != 7 || p.cpuTicks != 300 || p.threads != 3 || p.vsize != 4096000 {
		t.Errorf("parseStat = %+v", p)
	}
	if p.rss != 256*uint64(os.Getpagesize()) {
		t.Errorf("rss = %d", p.rss)
	}
}

func TestParseSmaps(t *testing.T) {
	s := `55d0c0a00000-55d0c0a21000 rw-p 00000000 00:00 0                          [heap]
Size:                132 kB
Rss:                  12 kB
Pss:                  12 kB
Private_Dirty:        12 kB
VmFlags: rd wr mr mw me ac sd
7f1c2e000000-7f1c2e021000 rw-p 00000000 00:00 0
Size:                  4 kB
Rss:                   4 kB
7f1c2e100000-7f1c2e121000 rw-p 00000000 00:00 0
Size:                  8 kB
`
	got := parseSmaps(s, false)
	if len(got) != 2 || got[0].Path != "[anon]" || got[0].SizeBytes != 12*1024 || got[1].Path != "[heap]" || got[1].PrivateDirtyBytes != 12*1024 {
		t.Errorf("parseSmaps = %+v", got)
	}
	rollup := parseSmaps("55d0c0a00000-7ffd00000000 ---p 00000000 00:00 0                          [rollup]\nRss:  100 kB\nPss:  50 kB\n", true)
	if len(rollup) != 1 || rollup[0].Path != "" || rollup[0].RSSBytes != 100*1024 || rollup[0].PSSBytes != 50*1024 {
		t.Errorf("rollup = %+v", rollup)
	}
}

func TestMatchElems(t *testing.T) {
	for _, tc := range []struct {
		pat, name string
		want      bool
	}{
		{"data/*.db", "data/a.db", true},
		{"data/*.db", "data/x/a.db", false},
		{"data/**/*.db", "data/a.db", true},
		{"data/**/*.db", "data/x/y/a.db", true},
		{"**", "a/b/c", true},
		{"data/**", "other/a", false},
	} {
		if got := matchElems(split(tc.pat), split(tc.name)); got != tc.want {
			t.Errorf("matchElems(%q, %q) = %v, want %v", tc.pat, tc.name, got, tc.want)
		}
	}
	if matchPrefix(split("data/*/x"), split("other")) || !matchPrefix(split("data/**/x"), split("data/a/b")) {
		t.Error("matchPrefix")
	}
}

func split(s string) []string { return strings.Split(s, "/") }

func TestSizeFiles(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"data/a.db": "12345", "data/x/b.db": "123", "data/x/c.log": "1", "other/d.db": "1"})
	got := sizeFiles(root, "/data/**/*.db")
	if got.Count != 2 || got.SizeBytes != 8 {
		t.Errorf("sizeFiles = %+v", got)
	}
}

func TestOptionsValidate(t *testing.T) {
	for _, o := range []Options{
		{Smaps: "all"},
		{Smaps: "rollup"},
		{Threads: []string{"x"}},
		{Processes: []string{"["}},
		{Mountpoints: []string{"data"}},
	} {
		if o.Validate() == nil {
			t.Errorf("Validate(%+v) = nil, want an error", o)
		}
	}
	if err := (Options{Processes: []string{"*"}, Smaps: "rollup", Files: []string{"/data/**"}}).Validate(); err != nil {
		t.Error(err)
	}
}

func TestKeepNetwork(t *testing.T) {
	n := NetworkStats{Retransmits: 3, Drops: map[string]uint64{"NO_SOCKET": 1}}
	for _, tc := range []struct {
		fields []string
		want   string
	}{
		{nil, "full"},
		{[]string{"network"}, "full"},
		{[]string{"cpu.usage_cores"}, "nil"},
		{[]string{"network.missing"}, "nil"},
		{[]string{"network.drops.NO_SOCKET"}, "map[drops:map[NO_SOCKET:1]]"},
	} {
		got, err := KeepNetwork(n, tc.fields)
		if err != nil {
			t.Fatal(err)
		}
		s := fmt.Sprint(got)
		switch {
		case tc.want == "nil" && got != nil, tc.want == "full" && !reflect.DeepEqual(got, any(n)), tc.want != "nil" && tc.want != "full" && s != tc.want:
			t.Errorf("KeepNetwork(%v) = %v, want %s", tc.fields, got, tc.want)
		}
	}
}

func TestParseCPUList(t *testing.T) {
	got, err := ParseCPUList("0-2,5,7-8")
	if err != nil || !reflect.DeepEqual(got, []int{0, 1, 2, 5, 7, 8}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "a", "3-1", "1-", "-1", "0,,2"} {
		if _, err := ParseCPUList(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
