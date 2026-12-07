# Syscall faults

`set(name, pods, *, containers, processes, syscall=dict(...), ttl_s, disabled)`

A syscall fault fails, delays or holds syscalls of the processes in the pods' containers, like `strace --inject`. It takes `pods`, `containers` and `processes` (command patterns, `comm`, 15 characters; default all), no peers, ports, direction or match. `host_network` pods are included. `syscall=dict(...)`:

| Key | Effect |
|---|---|
| `syscalls=` | Syscall names of the node's architecture (arm64 has `openat`, no `open`; on x86_64 musl and busybox call `open`). Required. |
| `errno=` | The call does not run and returns this error, such as `"EIO"`, `"ENOSPC"`, `"ECONNREFUSED"`. |
| `delay_ms=` | Hold the thread this long before the call runs. With `errno` too: delay, then fail. |
| `hold=True` | Hold the thread before the call until the fault is removed, disabled or expires, then run the call. Not with `errno` or `delay_ms`. |
| `count=` | Only the first this many matching calls on the node; later ones run normally. A spec change starts again. |
| `paths=` | Only calls on files matching these patterns (`*`, `**`): the path argument (`openat`, `stat`, ...; relative to the working directory or dirfd) or the file of the fd argument (`read`, `write`, `fsync`, ...). Rejected with syscalls that take neither, such as `connect`. |
| `calls_pct=` | Only this share of the matching calls, at random per call. |

```python
tt.set("eio",   "shop/app=db", processes="postgres", syscall=dict(syscalls="openat", paths="/var/lib/postgresql/**", errno="EIO"))
tt.set("fsync", "shop/app=db", syscall=dict(syscalls=["fsync", "fdatasync"], delay_ms=200, calls_pct=10))
tt.set("conn",  "shop/app=web", syscall=dict(syscalls="connect", errno="ECONNREFUSED"))
tt.get("eio").syscalls()      # traced processes: FAILED, DELAYED, HELD, HOLDING (tids now), ENDED, ERROR, per node
```

To stop one thread at a known point and act while it waits, hold one call and remove the fault to let it go:

```python
ev = tt.events("shop/app=db", event_names=["thread.held", "thread.resumed"])
with tt.set("wal", "shop/app=db", processes="postgres",
            syscall=dict(syscalls="fdatasync", paths="/var/lib/postgresql/**/pg_wal/*", hold=True, count=1)):
    ev.wait(event_name="thread.held")   # tid, syscall, path
    ...                                 # the commit waits: kill the pod, cut the network, read state
ev.wait(event_name="thread.resumed")    # duration_ms held
```

- teletap traces the matching processes with ptrace while the fault exists. Every syscall of a traced process stops in teletap twice, matching or not: a process making many syscalls runs several times slower. Narrow with `processes`.
- Processes are found every 2 s. A process that lives shorter is traced only as a child of a traced process: children are traced from their start, including after `exec`, until they run a program `processes` does not match. To fail a short command, run it from a shell that is traced first: `kubectl exec ... -- sh -c 'sleep 3; cat /data/f'`.
- Each call gets at most one syscall fault, the first matching one in order.
- A process another tracer has (a debugger, strace) is listed with an `error`, and `set()` raises.
- Every failed call is a `syscall.error` event with `fault_name` in `tt.events(..., event_names="syscall.error")`, also without tracing on the node; the kernel's own errors come there too (see [events.md](events.md)). Processes that ended stay in `syscalls()` with `ENDED` if the fault acted on them (the last 100).
- Delayed and held threads stop before the call. Go and Java runtimes do not wait for a thread in a syscall: garbage collection and other threads go on, and threads waiting on a lock the held thread owns wait too. Do not delay or hold the runtime's own calls (`futex`, `mmap`, `nanosleep`): pick the application's I/O and narrow with `paths`.
- A held thread handles no signals until it goes on: SIGTERM waits, SIGKILL ends it (no `thread.resumed`, the `process.exit` shows it).
- When the fault goes, or teletap stops or crashes, the processes run on untraced; a held call runs at once.
