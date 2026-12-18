# Cgroup faults

`set(name, pods, *, containers, <cgroup settings>, ttl_s, disabled)`

A cgroup fault writes cgroup v2 files of the pods' running containers, and of containers that start later. It takes `pods` and `containers` (name patterns, default all; never the pause container), no peers, ports, direction or match. `host_network` pods are included. The REST status has its state per node under `cgroups`. Settings can be combined in one fault:

| Setting | File | Effect |
|---|---|---|
| `freeze=True` | `cgroup.freeze` | Stop all processes: sockets stay open, nothing is read or answered, timers do not run. Like a long GC pause or a hung process. Add `ttl_s` for a pause of a set length. |
| `cpu_max_cores=` | `cpu.max` | CPU limit in cores, as a Kubernetes limit (period 100 ms); at least 0.01. |
| `cpuset_cpus=` | `cpuset.cpus` | Run only on these CPUs, a kernel CPU list such as `"0,2"`. To keep benchmarks on one core type, or off CPUs that other work uses. |
| `memory_high_bytes=` | `memory.high` | Reclaim and slow allocations above it; no kill. |
| `memory_max_bytes=` | `memory.max` | Hard limit: the OOM killer runs above it. Below the current usage it kills at once. |
| `io_max=dict(...)` | `io.max` | `read_bytes_per_s`, `write_bytes_per_s`, `read_operations_per_s`, `write_operations_per_s`, on every disk of the node, or with `mountpoints=` on the disks of those paths in the container. |

```python
tt.set("hang",   "shop/app=web", freeze=True, ttl_s=10)                    # 10 s pause
tt.set("slow",   "shop/api", containers="api", cpu_max_cores=0.1)          # CPU starved, see cpu.throttled_pct
tt.set("pin",    "shop/api", containers="api", cpuset_cpus="0,2")          # two P-cores of an Intel hybrid CPU
tt.set("tight",  "shop/api", containers="api", memory_max_bytes=64 << 20)
tt.set("disk",   "shop/app=db", io_max=dict(write_bytes_per_s=1 << 20))
tt.set("slowdb", "shop/app=db", io_max=dict(mountpoints="/var/lib/postgresql/data", write_bytes_per_s=1 << 20))
```

io.max limits only I/O that reaches the disk: direct I/O, writeback and page-cache misses. Cached reads are not limited, and buffered writes slow down only once dirty pages build up, so test with `fsync`, `O_DIRECT` (`dd oflag=direct`) or data larger than memory. io.max limits whole disks: every path of the container on the same disk is limited too. Check the disks first, `device` per filesystem (an overlay root is on its upperdir's disk; tmpfs and NFS have none):

```python
tt.stats("shop/app=db", window_s=0, mountpoints=["/", "/var/lib/postgresql/data"])
tt.stats("shop/app=db", window_s=0, mountpoints="*")   # every directory mount on a disk
```

- teletap records each file's value before the first write and restores it when the last fault on that file goes, or when teletap stops. A teletap crash leaves the values in place: the container stays frozen or limited until it restarts (`kubectl delete pod`), or until you write the file back on the node.
- Each file of a container, and each disk of io.max, is set by the first fault in order that sets it; later ones show `held by <fault>` in the status.
- `tt.get(name).cgroups()` is a table of each file per container with `value` and `original`, on all nodes (`.where(container="api")`). If kubelet or the runtime changes a file, teletap writes it again and marks it `overwritten`.
- A restarted container gets a new cgroup: teletap sets it again shortly after the start.
- `cpuset_cpus` must be within the pod's and node's CPUs (`cpu.cpus` in stats): the kernel uses those instead of others, and the status shows an error. Hyperthread siblings share a core (`/sys/devices/system/cpu/cpu0/topology/thread_siblings_list`), so pick one per core. An empty `original` comes back as all CPUs of the node, which gives the container the same CPUs: the kernel does not let a cgroup with tasks go back to empty.
