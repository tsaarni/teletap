package profile

import (
	"cmp"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tsaarni/teletap/internal/resource"
)

// PodProfile is the CPU profile of one pod over [Timestamp - DurationS, Timestamp].
type PodProfile struct {
	Timestamp   time.Time          `json:"timestamp"`
	DurationS   float64            `json:"duration_s"`
	FrequencyHz int                `json:"frequency_hz"`
	Pod         string             `json:"pod"`
	Node        string             `json:"node"`
	Lost        uint64             `json:"lost"`
	Containers  []ContainerProfile `json:"containers"`
}

// ContainerProfile holds the processes of one container that were sampled.
type ContainerProfile struct {
	Name      string           `json:"name"`
	Processes []ProcessProfile `json:"processes,omitempty"`
}

// ProcessProfile is the profile of one process. Percentages are shares of its samples.
type ProcessProfile struct {
	PID           int        `json:"pid"`
	Command       string     `json:"command"`
	Samples       uint64     `json:"samples"`
	UsageCores    float64    `json:"usage_cores"`
	UnresolvedPct float64    `json:"unresolved_pct"`
	Functions     []Function `json:"functions"`
	Stacks        []Stack    `json:"stacks"`
}

// Function is a function seen in a process's stacks.
type Function struct {
	Name     string  `json:"name"`
	SelfPct  float64 `json:"self_pct"`
	TotalPct float64 `json:"total_pct"`
}

// Stack is a stack seen in a process's samples, leaf first.
type Stack struct {
	Pct     float64  `json:"pct"`
	Samples uint64   `json:"samples"`
	Frames  []string `json:"frames"`
}

// kernel returns the kernel's symbols, read once. Without them kernel frames are addresses.
func (p *Profiler) kernel() symbols {
	p.kernelOnce.Do(func() {
		if f, err := os.Open("/proc/kallsyms"); err == nil {
			p.kernelSyms = parseKallsyms(f)
			f.Close()
		}
	})
	return p.kernelSyms
}

// procAgg collects the samples of one process.
type procAgg struct {
	proc       *process
	samples    uint64
	unresolved uint64
	stacks     map[string]*Stack
}

// report names the frames of counts with r and builds the rows of targets, in their order.
func (p *Profiler) report(r *resolver, targets []resource.Target, owners map[uint64]owner,
	counts []stackCount, lost map[uint64]uint64, o Options, end time.Time,
) []PodProfile {
	procs := map[owner]map[int]*procAgg{}
	for _, c := range counts {
		own, ok := owners[c.cgroup]
		if !ok {
			continue
		}
		if procs[own] == nil {
			procs[own] = map[int]*procAgg{}
		}
		a := procs[own][c.pid]
		if a == nil {
			a = &procAgg{proc: r.process(c.pid), stacks: map[string]*Stack{}}
			procs[own][c.pid] = a
		}
		frames, resolved := r.frames(a.proc, c.user, c.kernel)
		a.samples += c.n
		if !resolved {
			a.unresolved += c.n
		}
		if len(frames) == 0 {
			continue
		}
		key := strings.Join(frames, "\n")
		if st := a.stacks[key]; st != nil {
			st.Samples += c.n
		} else {
			a.stacks[key] = &Stack{Samples: c.n, Frames: frames}
		}
	}

	seconds := o.Duration.Seconds()
	rows := make([]PodProfile, len(targets))
	for i, t := range targets {
		rows[i] = PodProfile{
			Timestamp: end, DurationS: resource.Round(seconds, 3), FrequencyHz: o.FrequencyHz,
			Pod: t.Pod.Ref(), Node: p.node, Containers: []ContainerProfile{},
		}
		for _, c := range t.Containers {
			cp := ContainerProfile{Name: c.Name}
			for pid, a := range procs[owner{target: i, container: c.Name}] {
				if len(o.Processes) > 0 && !resource.MatchAny(o.Processes, a.proc.command) {
					continue
				}
				cp.Processes = append(cp.Processes, a.profile(pid, float64(o.FrequencyHz)*seconds, o.Top))
			}
			slices.SortFunc(cp.Processes, func(a, b ProcessProfile) int {
				return cmp.Or(cmp.Compare(b.Samples, a.Samples), cmp.Compare(a.PID, b.PID))
			})
			rows[i].Containers = append(rows[i].Containers, cp)
		}
		slices.SortFunc(rows[i].Containers, func(a, b ContainerProfile) int { return cmp.Compare(a.Name, b.Name) })
	}
	for cg, n := range lost {
		if own, ok := owners[cg]; ok {
			rows[own.target].Lost += n
		}
	}
	return rows
}

// profile builds the process's row, with ticks the samples one fully busy core would give.
func (a *procAgg) profile(pid int, ticks float64, top int) ProcessProfile {
	pct := func(n uint64) float64 { return resource.Round(100*float64(n)/float64(a.samples), 2) }
	self := map[string]uint64{}
	total := map[string]uint64{}
	stacks := make([]Stack, 0, len(a.stacks))
	for _, st := range a.stacks {
		self[st.Frames[0]] += st.Samples
		seen := map[string]bool{}
		for _, f := range st.Frames {
			if !seen[f] {
				seen[f] = true
				total[f] += st.Samples
			}
		}
		stacks = append(stacks, *st)
	}

	funcs := make([]Function, 0, len(self))
	for name, n := range self {
		funcs = append(funcs, Function{Name: name, SelfPct: pct(n), TotalPct: pct(total[name])})
	}
	slices.SortFunc(funcs, func(x, y Function) int {
		return cmp.Or(cmp.Compare(self[y.Name], self[x.Name]), cmp.Compare(total[y.Name], total[x.Name]),
			cmp.Compare(x.Name, y.Name))
	})
	slices.SortFunc(stacks, func(x, y Stack) int {
		return cmp.Or(cmp.Compare(y.Samples, x.Samples), slices.Compare(x.Frames, y.Frames))
	})
	funcs = funcs[:min(top, len(funcs))]
	stacks = stacks[:min(top, len(stacks))]
	for i := range stacks {
		stacks[i].Pct = pct(stacks[i].Samples)
	}
	return ProcessProfile{
		PID: pid, Command: a.proc.command, Samples: a.samples,
		UsageCores:    resource.Round(float64(a.samples)/ticks, 4),
		UnresolvedPct: pct(a.unresolved),
		Functions:     funcs, Stacks: stacks,
	}
}
