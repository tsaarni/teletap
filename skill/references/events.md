# Events

`tt.events()` runs in the background and keeps the session free; look at the events in later steps.

```python
ev = tt.events("shop/app=web", event_names=["tcp.connect", "tcp.retransmit", "skb.drop"])
...                                  # cause something
ev.wait(event_name="tcp.connect", timeout=10)  # until a matching event arrives
ev                                   # <Events running: 7 {'skb.drop:QDISC_DROP': 3, 'tcp.retransmit': 2, ...}>
ev.where(event_name="skb.drop")      # rows: the fields below, as in captures, and node, destination_name
ev.stop()                           # or with tt.events(...) as ev: stopped at the end of the block
tt.events("shop/app=web", containers="web", event_names=["container.exit", "container.oom_kill"])
tt.events("shop/app=web", event_names=["process.exec", "process.exit"])   # programs run and how they ended
tt.events("shop/app=web", event_names="syscall.error", syscalls=["connect", "openat"])  # opt-in, see below
```

`tt.events()` rows and capture events have the same names and fields (`event_name`, `network_transport`, `source_address`, ...; see [pcap.md](pcap.md) for all fields).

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

A node that cannot send an event named in `event_names` (no tracing, or no process events: see `tt.info()`) refuses the stream with 501; its reason is in `ev.errors` and the other nodes stream.

`syscall.error` traces the end of every syscall on the node while a stream asks for it. Narrow it with `syscalls` (names of the node's architecture: arm64 has `openat`, no `open`; on x86_64 musl and busybox call `open`) and `errnos` (`ENOENT`, `ECONNREFUSED`, ...). Without `errnos`, all but `EAGAIN`, `EINTR`, `EINPROGRESS` and `ERESTART*`, except errors of syscall faults. `futex` failing with `ETIMEDOUT` (timed waits of Go, Java and C++ runtimes, many a second) only when `futex` or `ETIMEDOUT` is listed. Errors not returned by a syscall are not seen: a non-blocking `connect` returns `EINPROGRESS` and a refusal shows only in `getsockopt`.
