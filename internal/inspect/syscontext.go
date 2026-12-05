package inspect

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/netns"
)

// CounterGroup is a set of named kernel counters. Tracked groups are always reported in the deltas.
type CounterGroup struct {
	Name     string
	Counters []Counter
	Tracked  bool
}

// Counter is a counter value. Deltas are computed against the start of the capture.
type Counter struct {
	Name  string
	Value uint64
}

// CounterDeltas returns one line per group with the counters that changed between start and end.
func CounterDeltas(start, end []CounterGroup) []string {
	var lines []string
	before := map[string]CounterGroup{}
	for _, g := range start {
		before[g.Name] = g
	}
	seen := map[string]bool{}
	for _, g := range end {
		seen[g.Name] = true
		old, kept := before[g.Name]
		was := map[string]uint64{}
		for _, c := range old.Counters {
			was[c.Name] = c.Value
		}
		var parts []string
		for _, c := range g.Counters {
			d := c.Value
			if c.Value >= was[c.Name] {
				d -= was[c.Name]
			}
			if d != 0 {
				parts = append(parts, fmt.Sprintf("%s %d", c.Name, d))
			}
		}
		name := g.Name
		if g.Tracked && !kept {
			name += " (added during capture)"
		}
		switch {
		case len(parts) > 0:
			lines = append(lines, name+": "+strings.Join(parts, ", "))
		case g.Tracked:
			lines = append(lines, name+": no change")
		}
	}
	for _, g := range start {
		if g.Tracked && !seen[g.Name] {
			lines = append(lines, g.Name+": removed during capture")
		}
	}
	return lines
}

func networkCounters(pid int, iface string) Annotator {
	var start []CounterGroup
	read := func() []CounterGroup { return []CounterGroup{netCounters(pid, iface)} }
	return Annotator{
		Start: func() []string { start = read(); return nil },
		End:   func() []string { return CounterDeltas(start, read()) },
	}
}

func netCounters(pid int, iface string) CounterGroup {
	g := CounterGroup{Name: "pod network (nstat)"}
	dir := fmt.Sprintf("/proc/%d/net", pid)
	if pid == 0 {
		dir, g.Name = "/proc/1/net", "node network"
	}
	for _, f := range []struct {
		file string
		keys []string
	}{
		{"snmp", []string{"Tcp:RetransSegs", "Tcp:OutRsts"}},
		{"netstat", []string{"TcpExt:ListenOverflows", "TcpExt:ListenDrops", "TcpExt:TCPTimeouts"}},
	} {
		fh, err := os.Open(dir + "/" + f.file)
		if err != nil {
			continue
		}
		vals := parseProcNet(fh)
		fh.Close()
		for _, k := range f.keys {
			if v, ok := vals[k]; ok {
				_, name, _ := strings.Cut(k, ":")
				g.Counters = append(g.Counters, Counter{name, v})
			}
		}
	}
	if h, err := netns.Handle(pid); err == nil {
		if l, err := h.LinkByName(iface); err == nil && l.Attrs().Statistics != nil {
			s := l.Attrs().Statistics
			g.Counters = append(g.Counters,
				Counter{iface + " rx_dropped", s.RxDropped}, Counter{iface + " tx_dropped", s.TxDropped})
		}
		h.Close()
	}
	return g
}

func parseProcNet(r io.Reader) map[string]uint64 {
	out := map[string]uint64{}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	var names []string
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if names == nil || names[0] != f[0] {
			names = f
			continue
		}
		for i := 1; i < len(f) && i < len(names); i++ {
			if v, err := strconv.ParseUint(f[i], 10, 64); err == nil {
				out[strings.TrimSuffix(f[0], ":")+":"+names[i]] = v
			}
		}
		names = nil
	}
	return out
}

func KernelRelease() string {
	var u unix.Utsname
	unix.Uname(&u)
	return unix.ByteSliceToString(u.Release[:])
}

func clockComment() string {
	var tx unix.Timex
	state, err := unix.Adjtimex(&tx)
	if err != nil {
		return ""
	}
	return clockText(state, tx.Status, int64(tx.Esterror))
}

func clockText(state int, status int32, esterrorUs int64) string {
	if status&unix.STA_UNSYNC != 0 || state == unix.TIME_ERROR {
		return "clock not synchronized (adjtimex): timestamps may not line up with captures from other nodes"
	}
	est := fmt.Sprintf("%d µs", esterrorUs)
	if esterrorUs >= 1000 {
		est = fmt.Sprintf("%.1f ms", float64(esterrorUs)/1000)
	}
	return "clock synchronized, est. error ±" + est
}

func offloadComment(ifc Interface) string {
	if ifc.MTU == 0 && ifc.Offloads == nil {
		return ""
	}
	s := fmt.Sprintf("mtu %d", ifc.MTU)
	if ifc.Offloads == nil {
		return s
	}
	on := func(o string) bool { return slices.Contains(ifc.Offloads, o) }
	s += "; offloads: " + cmp.Or(strings.Join(ifc.Offloads, " "), "none")
	if on("tso") || on("gso") || on("gro") {
		s += ". Frames larger than the MTU are segmentation/receive offload aggregates"
	}
	if on("tx-csum") {
		s += ". Outbound checksums are left to the NIC (never filled in on veth): Wireshark shows them as bad"
	}
	return s
}
