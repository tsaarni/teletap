---
name: teletap
description: "Fault injection, inspection, resource stats and tracing of Kubernetes pods with teletap: netem delay/loss/rate, reject, TCP-state and DNS faults, connection resets, container freeze and CPU/memory/disk limits, container CPU/memory/pressure/disk stats per container and process, lsof-style sockets, conntrack, live TCP events and drop reasons, pcap. Python driver for pysess."
---

# teletap

teletap is a privileged daemon, one pod per node (DaemonSet `teletap` in namespace `teletap`), with a REST API on the node's loopback. It tracks local pods and containers through NRI (installing injected faults before new pod containers launch) and watches Services and remote pods through the Kubernetes API, working inside pod network namespaces: tc netem and nftables for injected faults, cgroup v2 files for container faults, ptrace for syscall faults, BPF for TCP-state and DNS faults and for tracing, sock_diag, conntrack and AF_PACKET for inspection, cgroup v2 and /proc for resource stats. Faults are kept in memory and follow pod restarts, rollouts, and label changes. No auth: for test clusters only.

Source: the teletap repository (`cmd/`, `internal/`, `deploy/teletap.yaml`, `demo/`). In kind: `make cluster deploy demo` (cluster `teletap`, context `kind-teletap`).

## Start a session

Run the driver in a [pysess](https://github.com/tsaarni/pysess) session. Stdlib only.

```bash
pysess new -n tt <skill-dir>/scripts/teletap_driver.py
pysess exec tt -t 30 <<'EOF'
api()                                   # the driver API, one line per call; details: help(name)
tt = Teletap("kind-teletap")            # kubectl context; port-forwards to every node's teletap
tt.info()                               # nodes: version, kernel, which of tracing, socket owners, process events, profiling work and why not
tt.pods("demo")
tt.services("demo")                     # ClusterIPs, endpoints, ports
EOF
```

- One `Teletap` is all nodes: each node's daemon acts only on its own pods, and the driver calls every node in parallel. Faults and kills go to all nodes, so they apply wherever the selected pods run (also after they move). Results are merged: rows carry `node`, faults their status per node.
- `Teletap(context, nodes=[...])` limits to some nodes; `urls=[...]` talks to daemons directly.
- Nodes are found as the running pods with label `app=teletap` in namespace `teletap`, port 9050. For a customized deployment: `Teletap(context, namespace="tools", selector="app.kubernetes.io/name=teletap", port=9051)`.
- The port-forwards reconnect by themselves after a redeploy, and stop when the session ends. `tt.close()` stops them now.
- Tables (`pods`, `stats`, `sockets`, `conntrack`, `kill`, events, packets) print aligned as the last expression of a step, and are lists of dicts for code: `t.where(state="ESTABLISHED")`, `t[0]["tcp"]`.

## Selecting traffic

Every call selects traffic the same way, from the point of view of local pods:

- `pods`: the pods acted on (fault, kill, sockets...). Required for faults and kill; elsewhere all pods by default.
- `peers`: the other end; any peer if not given.
- `ports`: a port on either end; any port if not given.

The calls take `pods` and `peers` as their first two arguments. Each is one string or a list of selectors:

| Selector | Means |
|---|---|
| `demo/echo` | Service `echo` in `demo`: its pods; as a peer its ClusterIPs and endpoints, so traffic matches before and after kube-proxy NAT. A Pod of that name if no Service has it. |
| `demo/app=client,tier=x` | Pods with these labels |
| `echo`, `app=client` | Same, in namespace `default` |
| `10.0.0.5`, `10.0.0.0/16` | Addresses (peers only) |

For a Service, port and targetPort are both matched (`ports=80` also matches 8080).

## Injected faults

```python
f = tt.set("slow", "demo/app=client", "demo/echo", delay_ms=100, jitter_ms=20)
f                                        # spec, and per node: pods, installs with counters, errors
tt.get("slow").counters()                # {matched, connections, answered}, summed over the nodes
tt.get("slow").installs()                # table of installs with packet counts, all nodes
tt.faults(); tt.get("slow")
tt.delete("slow"); tt.clear()            # return what was removed

with tt.set("down", "demo/app=client", "demo/echo", reject=True):
    ...                                  # deleted on exit

with tt.scenario(dict(name="a", pods="demo/app=client", peers="demo/echo", loss_pct=5),
                 dict(name="b", pods="demo/app=client", peers="kube-system/kube-dns", delay_ms=500)):
    ...                                  # exactly these faults; the previous set comes back after
tt.apply([...])                          # replace all faults with an ordered list (same dicts)
```

An injected fault is `set(name, pods, peers, *, ports, direction, <match>, <action>, ttl_s, disabled)`, for a cgroup fault `set(name, pods, *, containers, <cgroup settings>, ttl_s, disabled)`, or for a syscall fault `set(name, pods, *, containers, processes, syscall=dict(...), ttl_s, disabled)`:

- `direction`: `"egress"` (default) for packets from the pods to the peers, `"ingress"` for packets from the peers to the pods, `"both"`.
- Action: exactly one of netem parameters, `reject=True`, `dns_answer=...`, `close="reset"`, `redirect=...`, cgroup settings or `syscall=` (below).
- Match: optional conditions narrowing the packets, checked by BPF; `counters()` then shows `matched`, `connections` (TCP flows that started to match, per direction) and `answered`. The REST status has them per node under `network`; a cgroup fault has `cgroups` instead.
- Each packet gets at most one netem/dns_answer/close fault, the first matching one in order. `reject` applies before them. A later fault on the same traffic gets nothing: its `matched` stays 0.
- `ttl_s=` removes the fault after that many seconds; no default lifetime. `disabled=True` keeps it without installing.
- `set()` raises if a node cannot resolve the selectors (`check=False` returns the fault with its errors). A fault matching no pods on a node is not an error there: the pods may be on another node.

| Action | Effect |
|---|---|
| `delay_ms`, `jitter_ms` | Delay, with random variation |
| `loss_pct`, `loss_burst` | Loss; `loss_burst` = mean packets per loss burst (Gilbert-Elliott) |
| `duplicate_pct`, `corrupt_pct`, `reorder_pct` | `reorder_pct` sends that share right away, the rest delayed (needs `delay_ms`) |
| `rate_kbit`, `limit` | Bandwidth limit; queue length in packets (default sized from the delay) |
| `reject=True` | Refuse: TCP with a reset, others with ICMP port unreachable. No match conditions. |
| `dns_answer=` | `nxdomain`, `servfail`, `refused`, `nodata`: answer the queries at once instead of letting them reach the server. Needs `dns_names`. |
| `redirect=` | Send the pods' new TCP connections to the peers elsewhere: `"ns/svc[:port]"` (ClusterIP, still load-balanced), a Pod, or `"ip[:port]"`. Rewrites `connect()` (cgroup BPF), so all containers, IPv4 and IPv6. Only `connections_pct` can narrow it (random per connect). |
| `close="fin"` | Close matching TCP connections cleanly, existing and new, idle ones too: teletap shuts down each socket's sending side (as `kill(fin=True)`), at once or `after_s` after it first saw the connection. Only `after_s` and `connections_pct`. |
| `close="reset"` | Reset matching TCP connections: the first matching segment of each becomes a reset, the peer answers the pods' next segments with resets. Without match conditions, every connection right after its handshake. |

| Match | Packets |
|---|---|
| `tcp_flags=` | TCP segments with any of these flags: `syn`, `synack`, `fin`, `rst` |
| `after_bytes=N` | TCP payload beyond N bytes per flow and direction |
| `after_s=T` | TCP segments once the flow is T seconds old (idle connections: at their next segment) |
| `connections_pct=P` | Only P% of TCP connections, the same ones for their whole life and in every fault with the same P on the same side (Service NAT changes the addresses) |
| `dns_names=` | DNS over UDP about these names or their subdomains |

Recipes:

```python
tt.set("nosyn",   "demo/app=client", "demo/echo", tcp_flags="syn", loss_pct=100)   # connects hang
tt.set("slowhs",  "demo/echo", tcp_flags="synack", delay_ms=300)                   # slow handshakes only
tt.set("stall",   "demo/echo", "demo/app=client", after_bytes=100_000, loss_pct=100)  # transfers stop at ~100 kB
tt.set("nxd",     "demo/app=client", "kube-system/kube-dns",
       dns_names="echo.demo.svc.cluster.local", dns_answer="nxdomain")
tt.set("slowdns", "demo/app=client", dns_names="demo.svc.cluster.local", delay_ms=700)
tt.set("slowin",  "demo/echo", "demo/app=client", direction="ingress", delay_ms=50)  # requests arrive late
tt.set("aging",   "demo/app=client", "demo/echo", after_s=30, loss_pct=20)        # old pooled connections go bad
tt.set("some",    "demo/app=client", "demo/echo", connections_pct=10, close="reset")  # 10% of connections reset
tt.set("cut",     "demo/echo", "demo/app=client", after_bytes=1_000_000, close="reset")  # downloads reset at 1 MB
tt.set("idle",    "demo/echo", "demo/app=client", after_s=30, close="fin")       # server closes connections after 30 s
tt.set("canary",  "demo/app=client", "demo/echo", connections_pct=5, redirect="demo/echo-broken")  # 5% to a bad backend
tt.set("refuse",  "demo/app=client", "demo/echo", connections_pct=50, redirect="10.244.1.2:9999")  # half refused
tt.kill("demo/app=client", "demo/echo")              # reset established connections now
tt.kill("demo/app=client", "demo/echo", fin=True)    # close them cleanly now (FIN)
```

Faults are declarative: they are kept and reconciled, so they apply to pods and connections that appear later. `kill` acts once, on the connections that exist: with `fin=True` teletap shuts down each socket's sending side through the owning process's descriptor (`pidfd_getfd`), so the peer sees a normal close after the data already sent and the local application notices at its next read or write.

- Direction matters: data of a download flows from the server, so stalling it needs `pods` = server (egress), or `pods` = client with `direction="ingress"`.
- `after_bytes` and `after_s` count connections that existed before the fault from when the fault first saw them. Neither matches the handshake.
- The install counters (`packets`, `drops`) are netem's; `close` faults have no netem, see `matched` and `connections`. For `redirect`, `matched` counts connects to the peers and `connections` those redirected.
- `redirect` acts on new connections: `kill` existing ones to move them. Redirected connections no longer go to the original peer, so faults and `kill` with that peer miss them; select them by the target (or by `ports`).
- DNS names are matched in the question, case-insensitively, at most 128 bytes in wire format. DNS over TCP is not matched. Pods resolve through search domains (`echo` is tried as `echo.demo.svc.cluster.local` first), so name the full name.
- `fault_spec(...)` builds the JSON the REST API takes (`pods`, `peers`, `ports`, `containers`, `direction`, `match`, `action`); `apply` also takes that nested form.

### Cgroup faults

A cgroup fault writes cgroup v2 files of the pods' running containers, and of containers that start later. It takes `pods` and `containers` (name patterns, default all; never the pause container), no peers, ports, direction or match. `host_network` pods are included. Settings can be combined in one fault:

| Setting | File | Effect |
|---|---|---|
| `freeze=True` | `cgroup.freeze` | Stop all processes: sockets stay open, nothing is read or answered, timers do not run. Like a long GC pause or a hung process. Add `ttl_s` for a pause of a set length. |
| `cpu_max_cores=` | `cpu.max` | CPU limit in cores, as a Kubernetes limit (period 100 ms); at least 0.01. |
| `memory_high_bytes=` | `memory.high` | Reclaim and slow allocations above it; no kill. |
| `memory_max_bytes=` | `memory.max` | Hard limit: the OOM killer runs above it. Below the current usage it kills at once. |
| `io_max=dict(...)` | `io.max` | `read_bytes_per_s`, `write_bytes_per_s`, `read_operations_per_s`, `write_operations_per_s`, on every disk of the node, or with `mountpoints=` on the disks of those paths in the container. |

teletap restores the original values when the fault goes or teletap stops, but not after a crash: then the container stays frozen or limited until it restarts (`kubectl delete pod`), or until you write the file back on the node.

```python
tt.set("hang",  "demo/app=client", freeze=True, ttl_s=10)                  # 10 s pause
tt.set("slow",  "demo/echo", containers="echo", cpu_max_cores=0.1)         # CPU starved, see cpu.throttled_pct
tt.set("tight", "demo/app=tls-client", containers="hog", memory_max_bytes=64 << 20)
tt.set("disk",  "demo/echo", io_max=dict(write_bytes_per_s=1 << 20))
tt.set("slowdb", "demo/app=postgres", io_max=dict(mountpoints="/var/lib/postgresql/data", write_bytes_per_s=1 << 20))
```

io.max limits only I/O that reaches the disk: direct I/O, writeback and page-cache misses. Cached reads are not limited, and buffered writes slow down only once dirty pages build up, so test with `fsync`, `O_DIRECT` (`dd oflag=direct`) or data larger than memory. io.max limits whole disks: every path of the container on the same disk is limited too. Check the disks first, `device` per filesystem (an overlay root is on its upperdir's disk; tmpfs and NFS have none):

```python
tt.stats("demo/app=postgres", window_s=0, mountpoints=["/", "/var/lib/postgresql/data"])
tt.stats("demo/app=postgres", window_s=0, mountpoints="*")   # every directory mount on a disk
```

`tt.wait_running(pods, containers)` waits until teletap sees the containers running, as after a restart: stats and container faults skip a container until then, which can be a moment after Kubernetes calls the pod Ready.

With `mountpoints`, `tt.stats` adds a FILESYSTEMS column: `path=device use%`, `-` for no disk.

- teletap records each file's value before the first write and restores it when the last fault on that file goes, or when teletap stops. A teletap crash leaves the values in place.
- Each file of a container, and each disk of io.max, is set by the first fault in order that sets it; later ones show `held by <fault>` in the status.
- `tt.get(name).cgroups()` is a table of each file per container with `value` and `original`, on all nodes (`.where(container="app")`). If kubelet or the runtime changes a file, teletap writes it again and marks it `overwritten`.
- A restarted container gets a new cgroup: teletap sets it again shortly after the start.

### Syscall faults

A syscall fault fails, delays or holds syscalls of the processes in the pods' containers, like `strace --inject`. It takes `pods`, `containers` and `processes` (command patterns, `comm`, 15 characters; default all), no peers, ports, direction or match. `host_network` pods are included. `syscall=dict(...)`:

| Key | Effect |
|---|---|
| `syscalls=` | Syscall names of the node's architecture (arm64 has `openat`, no `open`). Required. |
| `errno=` | The call does not run and returns this error, such as `"EIO"`, `"ENOSPC"`, `"ECONNREFUSED"`. |
| `delay_ms=` | Hold the thread this long before the call runs. With `errno` too: delay, then fail. |
| `hold=True` | Hold the thread before the call until the fault is removed, disabled or expires, then run the call. Not with `errno` or `delay_ms`. |
| `count=` | Only the first this many matching calls on the node; later ones run normally. A spec change starts again. |
| `paths=` | Only calls on files matching these patterns (`*`, `**`): the path argument (`openat`, `stat`, ...; relative to the working directory or dirfd) or the file of the fd argument (`read`, `write`, `fsync`, ...). Rejected with syscalls that take neither, such as `connect`. |
| `calls_pct=` | Only this share of the matching calls, at random per call. |

```python
tt.set("eio",   "demo/app=db", processes="postgres", syscall=dict(syscalls="openat", paths="/var/lib/postgresql/**", errno="EIO"))
tt.set("fsync", "demo/app=db", syscall=dict(syscalls=["fsync", "fdatasync"], delay_ms=200, calls_pct=10))
tt.set("conn",  "demo/app=client", syscall=dict(syscalls="connect", errno="ECONNREFUSED"))
tt.get("eio").syscalls()      # traced processes: FAILED, DELAYED, HELD, HOLDING (tids now), ENDED, ERROR, per node
```

To stop one thread at a known point and act while it waits, hold one call and remove the fault to let it go:

```python
ev = tt.events("demo/app=db", event_names=["thread.held", "thread.resumed"])
with tt.set("wal", "demo/app=db", processes="postgres",
            syscall=dict(syscalls="fdatasync", paths="/var/lib/postgresql/**/pg_wal/*", hold=True, count=1)):
    ev.wait(event_name="thread.held")   # tid, syscall, path
    ...                                 # the commit waits: kill the pod, cut the network, read state
ev.wait(event_name="thread.resumed")    # duration_ms held
```

- teletap traces the matching processes with ptrace while the fault exists. Every syscall of a traced process stops in teletap twice, matching or not: a process making many syscalls runs several times slower. Narrow with `processes`.
- Processes are found every 2 s. A process that lives shorter is traced only as a child of a traced process: children are traced from their start, including after `exec`, until they run a program `processes` does not match. To fail a short command, run it from a shell that is traced first: `kubectl exec ... -- sh -c 'sleep 3; cat /data/f'`.
- Each call gets at most one syscall fault, the first matching one in order.
- A process another tracer has (a debugger, strace) is listed with an `error`, and `set()` raises.
- Every failed call is a `syscall.error` event with `fault_name` in `tt.events(..., event_names="syscall.error")`, also without tracing on the node; the kernel's own errors come there too. Processes that ended stay in `syscalls()` with `ENDED` if the fault acted on them (the last 100).
- Delayed and held threads stop before the call. Go and Java runtimes do not wait for a thread in a syscall: garbage collection and other threads go on, and threads waiting on a lock the held thread owns wait too. Do not delay or hold the runtime's own calls (`futex`, `mmap`, `nanosleep`): pick the application's I/O and narrow with `paths`.
- A held thread handles no signals until it goes on: SIGTERM waits, SIGKILL ends it (no `thread.resumed`, the `process.exit` shows it).
- When the fault goes, or teletap stops or crashes, the processes run on untraced; a held call runs at once.

## Inspection

```python
tt.sockets("demo/app=client", states="ESTABLISHED")  # process, pid, fd, container, rtt, retransmits, cwnd, queues
tt.sockets(peers="demo/echo", ports=8080, proto="tcp")  # row["tcp"]: rtt, min_rtt, lost, bytes, delivery rate
tt.conntrack("demo/app=client")                       # Service NAT: original, reply, dnat
tt.conntrack("demo/app=client", flush=True)           # delete: next packets load-balanced again
```

## Resource stats

```python
tt.stats("demo/echo")                                   # per container, over 1 s: cpu cores, throttling, memory, pressure, pids, network
tt.stats("demo/echo", window_s=0)                       # one read, at once: no rates, pressure is the kernel's avg10
tt.stats("demo/echo", "echo", processes="*", smaps="rollup", threads="*")  # per process and thread
tt.stats("demo/db", mountpoints="/data", files="/data/**/*.db")             # filesystem use and disk, file sizes
tt.stats(fields=["cpu.usage_cores", "memory.working_set_bytes"])          # only these fields
```

- Rows are containers (the pause container never), with `pod`, `node`, `timestamp`, `window_s`, and the stats nested: `r["cpu"]["usage_cores"]`, `r["memory"]["limit_utilization_pct"]`, `r["pressure"]["memory_some_pct"]`, `r["network"]["retransmits"]`.
- Field names are OpenTelemetry's metric names with the unit as a suffix (`container.memory.working_set` is `memory.working_set_bytes`); the rest are the kernel's (PSI, smaps, cgroup files). Cumulative fields (`time_s`, `oom_kills`, `disk`, `paging`, `network`) only grow; the others are gauges.
- `cpu.usage_cores` and `throttled_pct` are over the window; `pressure.*_pct` is the share of the window in which some (`_some_`) or all (`_full_`) tasks waited for CPU, memory or I/O.
- `memory.working_set_bytes` (usage less inactive page cache) is what the limit and eviction compare to; `limit_utilization_pct` is it against `memory.max`. `oom_kills` counts processes killed in the container, which may keep running.
- `network` is the pod's TCP event totals since teletap started (connects, retransmits, resets, drops by reason), from tracing; left out without it and for `host_network` pods. Stats include `host_network` pods.
- `processes` and `threads` match `comm` (15 characters) with `*` patterns. Process times and sizes are from `/proc`, `smaps` from `smaps_rollup` or, with `smaps="mappings"`, summed per mapped path.

## CPU profiles

```python
p = tt.profile("demo/echo", duration_s=5)               # per process: CPU cores, samples, the hottest function
print(p[0]["functions"])                                 # SELF% (leaf), TOTAL% (anywhere in the stack), FUNCTION
print(p[0]["stacks"])                                    # the hottest stacks, leaf first
tt.profile("demo/app=java", "app", processes="java", frequency_hz=999, top=50)
```

- Samples the stacks of the selected processes on CPU at `frequency_hz` per CPU (default 99, max 999) for `duration_s` (default 5, max 60), on every node at once. Rows are processes with samples, the busiest first; percentages are shares of the process's samples, and `usage_cores` is estimated from them.
- Kernel frames come first and end in ` [k]`, so time in syscalls shows. vDSO code without a symbol (fast `clock_gettime`) is `[vdso]`. A frame without a name is `<file>+0x<offset>`, or its address outside a file. `unresolved_pct` is the share of samples whose leaf user frame has no name; `lost` counts samples of the pod whose stack could not be stored.
- User stacks are walked by frame pointers: full for Go and code built with frame pointers. A JVM needs `-XX:+PreserveFramePointer` and a perf map agent, Node.js `--perf-basic-prof`; teletap reads the map from `/tmp/perf-<pid>.map` in the container.
- Needs profiling on the node: `tt.info()` shows PROFILE, and why when it is missing.

## Recordings: stats over time

```python
with tt.record("r", ["demo/app=client", "demo/echo"], interval_s=1, ttl_s=600) as r:
    time.sleep(10)
    base = r.summary(last_s=10)                       # per container: gauges {min, avg, max, p95, last}, cumulative {delta}
    with tt.set("slow", "demo/app=client", "demo/echo", delay_ms=200):
        time.sleep(10)
        during = r.summary(last_s=10)
    compare(base, during)                              # fields that changed 10% or more; fields=[...] for chosen ones
r.samples(last_s=5)                                    # the samples, as stats() rows with TIME
r.summary(fields=["cpu.usage_cores", "network.retransmits"])
tt.record("m", "demo/echo", thresholds=[dict(name="mem", metric="memory.limit_utilization_pct", above=90)])
tt.recording("m"); tt.recordings(); tt.delete_recording("m"); tt.clear_recordings()
```

- A recording samples every node's matching containers every `interval_s` (default 1, minimum 0.1) and keeps the last 3600 rounds. It follows pods as they come and go, and ends at `ttl_s`, on `delete`, at the end of a `with` block, or when teletap stops. `record` with the same spec (only `ttl_s` changed) keeps the samples; another spec starts over.
- Windows: `last_s`, or `from_`/`to` as datetimes, epoch seconds or RFC 3339. Node clocks decide what is in the window.
- `summary` rows are per pod and container, so nodes merge. Cumulative fields become `{delta}` over the window, counting a restart of the counter (a container restart) as from zero. `compare` turns deltas into `_per_s` rates, so windows of different lengths compare.
- `thresholds` take a gauge as a JSON path and `above` or `below`; the status shows those crossed now as `<threshold>:<pod>/<container>`. Crossing and coming back send `threshold.crossed` and `threshold.cleared` to `tt.events()` and captures. `late` counts samples that took longer than `interval_s` to read: collect less, or raise it.

Addresses are `{"ip": ..., "port": ...}` in the rows (`None` when not connected); tables print them as `ip:port`.

## Events and packet capture (background)

Both run in the background and keep the session free; look at them in later steps.

```python
ev = tt.events("demo/app=client", event_names=["tcp.connect", "tcp.retransmit", "skb.drop"])
...                                  # cause something
ev.wait(event_name="tcp.connect", timeout=10)  # until a matching event arrives
ev                                   # <Events running: 7 {'skb.drop:QDISC_DROP': 3, 'tcp.retransmit': 2, ...}>
ev.where(event_name="skb.drop")      # rows: the fields below, as in captures, and node, destination_name
ev.stop()
tt.events("demo/app=client", containers="app", event_names=["container.exit", "container.oom_kill"])
tt.events("demo/app=client", event_names=["process.exec", "process.exit"])   # programs run and how they ended
tt.events("demo/app=client", event_names="syscall.error", syscalls=["connect", "openat"])  # opt-in, see below

cap = tt.pcap("demo/app=client", "/tmp/x.pcapng", ports=80, duration_s=0)  # one pod, whichever node; 0 = until cap.stop()
tt.pcap("demo/app=client", "/tmp/h.pcapng", snaplen=128)                 # headers only
tt.pcap("demo/app=client", "/tmp/x.pcap", format="pcap")                 # legacy pcap: packets only
tt.pcap("demo/app=tls-client", "/tmp/t.pcapng", tls_keys=True)          # with TLS keys: tshark decrypts, treat the file as secret
cap.wait(); cap.stop()
```

Read captures with tshark and the Wireshark plugin `wireshark/teletap.lua` in this skill's directory. If `tshark -G plugins` does not list it, add `-X lua_script:<skill-dir>/wireshark/teletap.lua` (both at once fail with a duplicate registration). The driver writes whole blocks only, so a running capture can be read.

The pcapng file holds:

- Packets of the pod's eth0. Egress is captured after netem, so packets an egress fault drops never show; ingress faults act on the host veth, before eth0. Names of pod and Service IPs (`tshark -N n`).
- Comments on the first packet of each TCP/UDP flow: `Service DNAT: echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080` (often on the SYN-ACK: kube-proxy's NAT entry comes after the SYN), `SNAT: peer sees source ip:port`, `socket owner: curl pid 123 (container app)`.
- Events as systemd journal entries between the packets: the pod's TCP events, container and process events, threshold events of recordings, the injected faults on the pod, and `capture.stop`. Wireshark 5 has no journal dissector, the plugin parses them.
- TLS keys (`tls_keys=True`) for handshakes in the capture: from Go programs (Go 1.18+, stripped binaries too) with no setup, taken from `crypto/tls` by a uprobe set when the capture starts or the process starts; from other programs through the `SSLKEYLOGFILE` (absolute path) of the process owning the socket. The `tls keys:` line of the stop summary counts the handshakes with keys per source and says why the others have none; Go binaries that could not be probed are listed with the reason.

Plugin fields are `teletap.` and the journal field name in lower case without `TELETAP_`. A field without a value is left out.

| Field | Value |
|---|---|
| `teletap.event_name` | `tcp.connect`, `tcp.state`, `tcp.retransmit`, `tcp.reset_sent`, `tcp.reset_received`, `skb.drop`, `container.start`, `container.exit`, `container.oom_kill`, `process.exec`, `process.exit`, `thread.held`, `thread.resumed`, `threshold.crossed`, `threshold.cleared`, `fault.active` (at start), `fault.installed`, `fault.updated`, `fault.removed`, `fault.expired`, `fault.counters` (at end), `capture.stop` |
| `teletap.message` | one-line summary, also the Info column |
| `teletap.source_address`, `.source_port`, `.destination_address`, `.destination_port`, `.network_transport` | the source of socket events is the pod's end; ports are numbers |
| `teletap.community_id` | [Community ID](https://github.com/corelight/community-id-spec) of the connection; `CLOSE -> SYN_SENT` has none (no local port yet) |
| `teletap.tcp_state`, `.tcp_old_state`, `.duration_ms`, `.drop_reason` | TCP state after and before, connect time, kernel drop reason |
| `teletap.container`, `.pid`, `.command`, `.exit_code`, `.reason` | container events; `reason` as in the Kubernetes container status (`Completed`, `Error`, `OOMKilled`) |
| `teletap.parent_pid`, `.executable`, `.args`, `.signal` | process events; `args` repeated, one per argument |
| `teletap.tid`, `.syscall`, `.path` | held thread events, with `.fault_name` and, on `thread.resumed`, `.duration_ms` held |
| `teletap.recording_name`, `.threshold_name`, `.metric`, `.metric_value`, `.threshold_value` | threshold events; values are numbers |
| `teletap.fault_name`, `.fault_spec`, `.fault_counters` | spec as JSON as in the API; counters as JSON totals since the fault was created (`matched`, `connections`, `answered` for all its pods on the node, `installs` for this pod), on `fault.active`, `fault.removed`, `fault.expired`, `fault.counters` |
| `teletap.stop_reason`, `.packets_received`, `.packets_matched`, `.packets_written`, `.packets_kernel_dropped`, `.packets_user_dropped` | on `capture.stop` |
| `teletap.stop_summary` | on `capture.stop`, repeated, one per line: counter changes during the capture (injected faults, TCP events, kernel drops, nstat), TLS keys; print with `-E aggregator='\|'` |
| `teletap.dnat`, `.snat`, `.command`, `.pid`, `.container` | from the packet comments, on the packet (`.command`, `.pid`, `.container` also on events) |

```bash
tshark -r x.pcapng -Y teletap.event_name -T fields -e frame.number -e teletap.event_name -e teletap.message
tshark -r x.pcapng -Y 'teletap.event_name == "capture.stop"' -T fields -E aggregator='|' -e teletap.stop_summary
tshark -r x.pcapng -Y 'teletap.event_name contains "fault."' -T fields -e teletap.event_name -e teletap.fault_counters
tshark -r x.pcapng --enable-protocol communityid -Y 'communityid.hash == "1:…" or teletap.community_id == "1:…"'  # event and its connection
tshark -r x.pcapng -Y 'teletap.command == "curl"'                                                                # packets of curl's flows
```

- `fault.counters` and `capture.stop` are written only when the capture ends by `duration_s`, `count` or server shutdown, not by `cap.stop()`.
- Event times come from the kernel's monotonic clock and events are written as they arrive: expect small skew and reordering against the packets.
- Without tracing on the node there are no TCP events or socket owners, and a section header comment says why.
- Packets lost in the kernel or in teletap's 16 MB queue (client too slow) are counted in `frame.drop_count` of the packet after the gap.

`tt.events()` rows and capture events have the same names and fields (`event_name`, `network_transport`, `source_address`, ...).

| Event name | Detail |
|---|---|
| `tcp.connect` | Handshake done, `duration_ms` from SYN to established |
| `tcp.state` | Other TCP state changes, `tcp_old_state` -> `tcp_state`; `CLOSE -> SYN_SENT` has no local port yet |
| `tcp.retransmit` | Retransmitted segment, with socket state (`SYN_SENT` = connect retries) |
| `tcp.reset_sent`, `tcp.reset_received` | RST, with socket state |
| `skb.drop` | Packet freed by the kernel with a reason: `QDISC_DROP` (netem loss), `NETFILTER_DROP` (reject, firewalls), `NO_SOCKET` (nothing listening, or socket gone), ... |
| `container.start` | Container started, `container` and `pid` |
| `container.exit` | Container ended, `exit_code` and `reason` (`Completed`, `Error`, `OOMKilled`) |
| `container.oom_kill` | The OOM killer killed a process of `container`. The container may keep running; if it ends, `container.exit` with `OOMKilled` follows |
| `process.exec` | A process ran a program: `pid`, `parent_pid`, `command`, `executable`, `args` (the first 4 KB). `kubectl exec` shows as `runc init` first |
| `process.exit` | A process ended (threads do not count): `exit_code`, or `signal` such as `SIGKILL` |
| `syscall.error` | A syscall failed: `syscall`, `errno`, `pid`, `command`, and `fault_name` when a syscall fault failed it. Only when in `event_names`, never in captures |
| `thread.held` | A syscall fault with `hold` stopped thread `tid` of `pid` before a call: `syscall`, `path` (the call's file, if any), `fault_name` |
| `thread.resumed` | The held thread went on into its call, `duration_ms` held. Not sent when it died while held |
| `threshold.crossed`, `threshold.cleared` | A sample of recording `recording_name` went over (or under) `threshold_name`, or came back: `metric`, `metric_value`, `threshold_value` |

For socket events the source is the pod's end. A socket that has not bound a port yet has no source port. `peers` and `ports` filter the TCP and drop events, `containers` the others. Without tracing on the node, `tt.events()` gets container, thread and threshold events only, and the `syscall.error` events of syscall faults.

A node that cannot send an event named in `event_names` (no tracing, or no process events: see `tt.info()`) refuses the stream with 501; its reason is in `ev.errors` and the other nodes stream. `syscall.error` traces the end of every syscall on the node while a stream asks for it. Narrow it with `syscalls` (names of the node's architecture: arm64 has `openat`, no `open`) and `errnos` (`ENOENT`, `ECONNREFUSED`, ...). Without `errnos`, all but `EAGAIN`, `EINTR`, `EINPROGRESS` and `ERESTART*`, except errors of syscall faults. `futex` failing with `ETIMEDOUT` (timed waits of Go, Java and C++ runtimes, many a second) only when `futex` or `ETIMEDOUT` is listed. Errors not returned by a syscall are not seen: a non-blocking `connect` returns `EINPROGRESS` and a refusal shows only in `getsockopt`.

## REST API

The driver wraps each node's REST API (`GET /` info, `/pods`, `/faults[/{name}]`, `POST /kill`, `/stats`, `/profile`, `/recordings[/{name}[/samples|/summary]]`, `/sockets`, `/conntrack`, `/events`, `/pcap`); query parameters `pods`, `containers`, `peers`, `ports`, `proto`, `states`, `event_names`, `duration_s`, `frequency_hz`, `top`, each repeatable. All responses are JSON. Reference: `internal/api/api.go`.

## Application metrics (demo)

The demo has two clients (echoclient library) of the Service `demo/echo`: `demo/app=client` sends HTTP to port 80 over keep-alive connections, `demo/app=tls-client` HTTPS to port 443 (TLS 1.3, HTTP/2) with a new connection per request. The server is `demo/app=echoserver` (`:8080` HTTP, `:8443` HTTPS). Both are Go, so `tls_keys=True` decrypts their captures with no setup. The server also writes its TLS keys to `/tmp/tls-keys.log` (`SSLKEYLOGFILE`): `kubectl -n demo exec deploy/echoserver -- cat /tmp/tls-keys.log > keys.log`, then `tshark -o tls.keylog_file:keys.log`. All serve Prometheus metrics: client `:9090/metrics` (`http_client_request_duration_seconds` histogram, `http_client_requests_total{code}`), server `:8080/metrics` (`http_request_duration_seconds`, `http_requests_total`, `http_connections_by_state`). Compare histogram buckets before and after a fault to see its effect on the application. `tls-client` resets each connection when it closes it, so RSTs alone do not show that a `close="reset"` fault acted: check its `matched` and `connections`. The demo scripts in `demo/` are worked examples of the driver: `network.py` (inspection and network faults), `cgroup.py` (process events, syscall faults and CPU profiles; freeze, CPU, disk and memory faults), `capture.py [out.pcapng]` (a 20 s capture of `tls-client` with TLS keys and every event kind, summarized with tshark). The `hog` sidecar of `tls-client` idles under a 64 MiB memory limit with an emptyDir at `/data`, for load to run in with `kubectl exec`.
