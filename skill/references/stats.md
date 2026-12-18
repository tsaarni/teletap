# Resource stats and recordings

## Stats

```python
tt.stats("shop/api")                                    # per container, over 1 s: cpu cores, throttling, memory, pressure, pids, network
tt.stats("shop/api", window_s=0)                        # one read, at once: no rates, pressure is the kernel's avg10
tt.stats("shop/api", "api", processes="*", smaps="rollup", threads="*")  # per process and thread
tt.stats("shop/app=db", mountpoints="/var/lib/postgresql/data", files="/var/lib/postgresql/data/**/*.conf")  # filesystem use and disk, file sizes
tt.stats(fields=["cpu.usage_cores", "memory.working_set_bytes"])          # only these fields
tt.stats("shop/api", perf=True)                                            # hardware counters: instructions, cycles
```

- Rows are containers (the pause container never), with `pod`, `container`, `node`, `time`, `window_s`, and the stats nested: `r["cpu"]["usage_cores"]`, `r["memory"]["limit_utilization_pct"]`, `r["pressure"]["memory_some_pct"]`, `r["network"]["retransmits"]`. Fields that are not known, such as rates in the first sample, are left out: use `.get()`.
- Field names are OpenTelemetry's metric names with the unit as a suffix (`container.memory.working_set` is `memory.working_set_bytes`); the rest are the kernel's (PSI, smaps, cgroup files). Cumulative fields (`time_s`, `oom_kills`, `disk`, `paging`, `network`) only grow; the others are gauges.
- `cpu.usage_cores` and `throttled_pct` are over the window; `pressure.*_pct` is the share of the window in which some (`_some_`) or all (`_full_`) tasks waited for CPU, memory or I/O.
- `memory.working_set_bytes` (usage less inactive page cache) is what the limit and eviction compare to; `limit_utilization_pct` is it against `memory.max`. `anon_bytes` is the container's anonymous memory (cgroup `anon`); a process's `memory.usage_bytes` is its RSS, file-backed pages included. `oom_kills` counts processes killed in the container, which may keep running.
- `network` is the pod's TCP event totals since teletap started (connects, retransmits, resets, drops by reason), from tracing; left out without it and for `host_network` pods. Stats include `host_network` pods.
- `processes` and `threads` match the command (`comm`, 15 characters) with `*` patterns. Rows of `r["processes"]` have `pid`, `command`, and nested `cpu` (`time_s`, `usage_cores`), `memory` (`usage_bytes`, `virtual_bytes`), `thread_count`, `file_descriptor_count`. Process times and sizes are from `/proc`, `smaps` from `smaps_rollup` or, with `smaps="mappings"`, summed per mapped path.
- With `mountpoints` (paths in the container, or `"*"` for every directory mount on a disk), rows have the filesystems with their `device`, and the table adds a FILESYSTEMS column: `path=device use%`, `-` for no disk.
- With `perf` (also on `record`), rows have `perf`: `instructions` and `cycles` from the CPU's counters, on every CPU (P- and E-cores summed), counted from the first read of the call or recording, so over the window in `stats` (`window_s` must be above 0). Instructions retired stay the same when the CPU is slower, throttled or shared, unlike `cpu.time_s`: compare versions of a program by them. `cycles / cpu.time_s` is the mean clock. `running_pct` below 100 means other perf users took turns with the counters and the counts miss the rest; `perf.error` says why there are none, such as a VM without them.

## Recordings: stats over time

```python
import time

with tt.record("r", ["shop/app=web", "shop/api"], interval_s=1, ttl_s=600) as r:
    time.sleep(10)
    base = r.summary(last_s=10)                       # per container: gauges {min, avg, max, p95, last}, cumulative {delta}
    with tt.set("slow", "shop/app=web", "shop/api", delay_ms=200):
        time.sleep(10)
        during = r.summary(last_s=10)
    ttd.compare(base, during)                          # fields that changed 10% or more; fields=[...] for chosen ones
r.samples(last_s=5)                                    # the samples, as stats() rows with TIME
r.summary(fields=["cpu.usage_cores", "network.retransmits"])
tt.record("m", "shop/api", thresholds=[dict(name="mem", metric="memory.limit_utilization_pct", above=90)])
tt.record("w", "shop/api", thresholds=[dict(name="busy", metric="cpu.usage_cores", above=0.05, for_s=5)])
tt.recording("m"); tt.recordings(); tt.delete_recording("m"); tt.clear_recordings()
```

- A recording samples every node's matching containers every `interval_s` (default 1, minimum 0.1) and keeps the last 3600 rounds. It follows pods as they come and go, and ends at `ttl_s`, on `delete`, at the end of a `with` block, or when teletap stops. `record` with the same spec (only `ttl_s` changed) keeps the samples; another spec starts over.
- Windows: `last_s`, or `from_`/`to` as datetimes, epoch seconds or RFC 3339. Node clocks decide what is in the window.
- `summary` rows are per pod and container, so nodes merge. Cumulative fields become `{delta}` over the window, counting a restart of the counter (a container restart) as from zero. `ttd.compare` turns deltas into `_per_s` rates, so windows of different lengths compare. It matches rows by container name, and also by pod when both summaries have the same pods, so two runs of a workload compare after a redeploy; `by_pod=` forces either.
- `thresholds` take a gauge as a JSON path and `above` or `below`; the status shows those crossed now as `<threshold>:<pod>/<container>`. Crossing and coming back send `threshold.crossed` and `threshold.cleared` to `tt.events()` and captures. With `for_s`, both come only after the container stays over (or back) that long, so a short spike or dip sends nothing: `threshold.cleared` of `busy` above marks work that has ended. This holds both ways: a burst shorter than `for_s` does not clear an `idle` threshold (`below`), so it does not cross again either; make `for_s` shorter than the bursts you wait for. `late` counts samples that took longer than `interval_s` to read: collect less, or raise it.

## Comparing versions of a workload

To compare the CPU cost of two versions of a program, count the instructions of a known piece of work, not the CPU time of the whole run: instructions do not change with the clock, the core type or other load.

```python
import datetime as dt
import time

def run(version: str) -> dict:
    """One run: settle, then the counters over a known workload."""
    busy = dict(name="busy", metric="cpu.usage_cores", above=0.05, for_s=5)
    with tt.set("pin", "shop/app=api", cpuset_cpus="0,2"), \
         tt.record("ab", "shop/app=api", interval_s=0.5, perf=True, thresholds=[busy]) as r:
        ev = tt.events("shop/app=api", event_names="threshold.cleared")
        deploy(version)                                  # start it; its startup is not measured
        ev.wait(event_name="threshold.cleared", timeout=300)   # idle for 5 s: settled
        start = dt.datetime.now(dt.UTC)
        time.sleep(1)                                    # a sample before the work: deltas start there
        apply_workload()                                 # the same work in every run
        ev.wait(n=2, event_name="threshold.cleared", timeout=600)
        ev.stop()
        s = r.summary(from_=start, fields=["perf", "cpu.time_s", "pressure.cpu_some_pct"])[0]
    return s

runs = {"a": [], "b": []}
for _ in range(5):
    for v in runs:                                       # interleaved: drift hits both alike
        runs[v].append(run(v))
```

- Compare the medians of `s["perf"]["instructions"]["delta"]`. Runs of the same version still differ, by 1-2% for a Go program in our tests (garbage collection, idle threads): a smaller difference between versions is noise. The window ends `for_s` after the work, and that idle time counts alike in every run.
- Discard a run whose `pressure.cpu_some_pct` max is high (it waited for a CPU) or whose `perf.running_pct` min is below 100 (the counts are incomplete).
- `cpu.time_s` of the same window shows the cost in time on this machine; it changes with the clock and the core type.
- `cpuset_cpus` keeps every run on the same core type. Pick one hyperthread per physical core (`/sys/devices/system/cpu/cpu0/topology/thread_siblings_list`).
- Set `for_s` longer than any pause inside the workload, or its end is found too early, and the threshold's `above` higher than the program's idle use. A start that never goes over `above` sends no `threshold.cleared`.
- To compare two summaries field by field, `ttd.compare(a, b)` matches the rows by container name across pods of other names.
