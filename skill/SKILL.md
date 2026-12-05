---
name: teletap
description: "Network fault injection, inspection and tracing of Kubernetes pods with teletap: netem delay/loss/rate, reject, TCP-state and DNS faults, connection resets, lsof-style sockets, conntrack, live TCP events and drop reasons, pcap. Python driver for pysess."
---

# teletap

teletap is a privileged daemon, one pod per node (DaemonSet `teletap` in namespace `teletap`), with a REST API on the node's loopback. It tracks local pods through NRI (installing injected faults before new pod containers launch) and watches Services and remote pods through the Kubernetes API, working inside pod network namespaces: tc netem and nftables for injected faults, BPF for TCP-state and DNS faults and for tracing, sock_diag, conntrack and AF_PACKET for inspection. Faults are kept in memory and follow pod restarts, rollouts, and label changes. No auth: for test clusters only.

Source: the teletap repository (`cmd/`, `internal/`, `deploy/teletap.yaml`, `demo/`). In kind: `make cluster deploy demo` (cluster `teletap`, context `kind-teletap`).

## Start a session

Run the driver in a [pysess](https://github.com/tsaarni/pysess) session. Stdlib only.

```bash
pysess new -n tt <skill-dir>/scripts/teletap_driver.py
pysess exec tt -t 30 <<'EOF'
api()                                   # the driver API, one line per call; details: help(name)
tt = Teletap("kind-teletap")            # kubectl context; port-forwards to every node's teletap
tt.info()                               # nodes: version, kernel, tracing available
tt.pods("demo")
tt.services("demo")                     # ClusterIPs, endpoints, ports
EOF
```

- One `Teletap` is all nodes: each node's daemon acts only on its own pods, and the driver calls every node in parallel. Faults and kills go to all nodes, so they apply wherever the selected pods run (also after they move). Results are merged: rows carry `node`, faults their status per node.
- `Teletap(context, nodes=[...])` limits to some nodes; `urls=[...]` talks to daemons directly.
- Nodes are found as the running pods with label `app=teletap` in namespace `teletap`, port 9050. For a customized deployment: `Teletap(context, namespace="tools", selector="app.kubernetes.io/name=teletap", port=9051)`.
- The port-forwards reconnect by themselves after a redeploy, and stop when the session ends. `tt.close()` stops them now.
- Tables (`pods`, `sockets`, `conntrack`, `counters`, `kill`, events, packets) print aligned as the last expression of a step, and are lists of dicts for code: `t.where(state="ESTABLISHED")`, `t[0]["tcp"]`.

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
tt.faults(); tt.get("slow")
tt.delete("slow"); tt.clear()            # return what was removed

with tt.set("down", "demo/app=client", "demo/echo", reject=True):
    ...                                  # deleted on exit

with tt.scenario(dict(name="a", pods="demo/app=client", peers="demo/echo", loss_pct=5),
                 dict(name="b", pods="demo/app=client", peers="kube-system/kube-dns", delay_ms=500)):
    ...                                  # exactly these faults; the previous set comes back after
tt.apply([...])                          # replace all faults with an ordered list (same dicts)
```

An injected fault is `set(name, pods, peers, *, ports, direction, <match>, <action>, ttl_s, disabled)`:

- `direction`: `"egress"` (default) for packets from the pods to the peers, `"ingress"` for packets from the peers to the pods, `"both"`.
- Action: exactly one of netem parameters, `reject=True`, `dns_answer=...`, `close="reset"`, or `redirect=...`.
- Match: optional conditions narrowing the packets, checked by BPF; the status then shows `matched`, `connections` (TCP flows that started to match, per direction) and `answered`.
- Each packet gets at most one netem/dns_answer/close fault, the first matching one in order. `reject` applies before them.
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
- Packets dropped by egress netem never reach `pcap` (captured after the qdisc); `reject` drops before the interface too.
- `fault_spec(...)` builds the JSON the REST API takes (`pods`, `peers`, `ports`, `direction`, `match`, `action`); `apply` also takes that nested form.

## Inspection

```python
tt.sockets("demo/app=client", states="ESTABLISHED")  # process, pid, fd, container, rtt, retransmits, cwnd, queues
tt.sockets(peers="demo/echo", ports=8080, proto="tcp")  # row["tcp"]: rtt, min_rtt, lost, bytes, delivery rate
tt.conntrack("demo/app=client")                       # Service NAT: original, reply, dnat
tt.conntrack("demo/app=client", flush=True)           # delete: next packets load-balanced again
tt.counters("demo/app=client")                        # connects, retransmits, resets, drops by reason
```

Addresses are `{"ip": ..., "port": ...}` in the rows (`None` when not connected); tables print them as `ip:port`.

## Events and packet capture (background)

Both run in the background and keep the session free; look at them in later steps.

```python
ev = tt.events("demo/app=client", types=["connect", "retransmit", "reset_received", "drop"])
...                                  # cause something
ev.wait(type="connect", timeout=10)  # until a matching event arrives
ev                                   # <Events running: 7 {'drop:QDISC_DROP': 3, 'retransmit': 2, ...}>
ev.where(type="drop")                # Table: time, pod, type, src, dst, detail, node
ev.stop()

cap = tt.pcap("demo/app=client", "/tmp/x.pcapng", ports=80, duration=0)  # one pod, on whichever node; 0 = until stop
cap.stop(); cap.packets().where(flags=lambda f: "S" in f)                # or open the file in wireshark
cap.packets().where(dir="out")                                           # what the pod sent
tt.pcap("demo/app=client", "/tmp/h.pcapng", snaplen=128)                 # headers only
tt.pcap("demo/app=client", "/tmp/x.pcap", format="pcap")                 # legacy pcap, no metadata
tt.pcap("demo/app=tls-client", "/tmp/t.pcapng", tls_keys=True)          # with TLS keys: Wireshark decrypts
cap.stats()  # {'received', 'kernel_drops', 'matched', 'written', 'user_drops', 'comments': [stop reason, counter changes]}
cap.packets().where(proto="event")                                       # TCP events and injected-fault changes in the capture
```

Captures are pcapng: kernel timestamps (ns), the direction of each packet (`dir` column: `in`/`out`), and the node, pod, request and filter as comments and interface details. See them with `capinfos /tmp/x.pcapng` (or Wireshark: Statistics → Capture File Properties). Names of pod and Service IPs are in the file too (`<pod>.<namespace>.pod`, `<svc>.<namespace>.svc`); `cap.packets()` shows them as `src_name`/`dst_name` (`namespace/name`, raw addresses in `src`/`dst`), Wireshark only with View → Name Resolution → Resolve Network Addresses (`tshark -N n -r /tmp/x.pcapng`). Filter by direction with `tshark -r /tmp/x.pcapng -Y 'frame.packet_flags_direction == 2'` (2 = outbound, 1 = inbound). No local Wireshark tools: `docker run --rm -v /tmp:/x nicolaka/netshoot capinfos /x/x.pcapng`.

Drops: kernel drops (socket buffer full) and user drops (client too slow, teletap's 16 MB queue full) are counted at the packet after the gap (Wireshark `frame.drop_count`) and in statistics blocks every 5 s; `cap.stats()` reads the last one, `repr(cap)` shows non-zero drops. The SHB comments list the injected faults on the pod at start and the clock sync, the interface comment MTU and offloads (offloaded TX checksums show as bad in Wireshark). The final statistics block (only when the capture ends by `duration`, `count` or server shutdown, not by `cap.stop()`) adds why it stopped and the changes of injected-fault counters (`injected fault slow: matched 188, netem egress eth0 sent 167, netem egress eth0 dropped 22`), kernel drop reasons and the pod's TCP counters (`pod network (nstat): …` `RetransSegs`, `OutRsts`, listen drops, `TCPTimeouts`, eth0 drops) in its comments: `cap.stats()["comments"]`; `capinfos` shows only the number of statistics blocks, `tshark -X read_format:"MIME Files Format" -r x.pcapng -V` shows every block.

Events in the capture: the pod's TCP events (types below) matching the capture's `peers`/`ports`/`proto`, and the injected faults on the pod are systemd journal entries between the packets: one per fault active at the start (`active`, before the first packet), its changes (`installed`, `updated`, `removed`, `expired`), and one per fault at the end (`counters`, before the final statistics block, so only when that block is written). Wireshark lists them as frames (protocol `systemd Journal`, info = the message, e.g. `TCP retransmit 10.244.1.5:40000 -> 10.244.2.7:8080 (ESTABLISHED)`, `TCP connected … in 1.2 ms`, `TCP RST received … (SYN_SENT)`, `kernel drop TCP …: QDISC_DROP (netem loss or full queue)`, `injected fault slow installed: netem delay 50ms; egress; installed egress eth0`); tcpdump skips them. Filters: `tshark -r /tmp/x.pcapng -Y systemd_journal` (events only), `-Y 'tcp or systemd_journal'`, `-Y 'systemd_journal.message contains "drop"'` or `-Y 'frame contains "TELETAP_TYPE=retransmit"'` (fields `TELETAP_TYPE`, `_PROTO`, `_SRC`, `_DST`, `_COMMUNITY_ID`, `_STATE`, `_OLD_STATE`, `_CONNECT_MS`, `_REASON`, `_FAULT`, `_CHANGE`, `_FAULT_SPEC`, `_FAULT_COUNTERS` are not dissected individually). Fault entries carry `TELETAP_FAULT_SPEC`, the fault as JSON as in the API; `active`, `removed`, `expired` and `counters` entries also `TELETAP_FAULT_COUNTERS`, JSON totals since the fault was created (`matched`, `connections`, `answered` for all pods of the fault on the node, `installs` for this pod; subtract the `active` values for the change during the capture, the `counters` message has it). TCP and UDP events with both addresses and ports carry `TELETAP_COMMUNITY_ID`, the [Community ID](https://github.com/corelight/community-id-spec) flow hash: Wireshark computes the same for packets when the `communityid` protocol is enabled (Analyze → Enabled Protocols, or `tshark --enable-protocol communityid`), so `communityid.hash == "1:…" or teletap.community_id == "1:…"` shows an event with its connection's packets. `CLOSE -> SYN_SENT` has none: the kernel reports it before it picks the local port. Wireshark 5.0.0 has no systemd journal dissector (`systemd_journal` matches nothing): use `frame contains "__REALTIME_TIMESTAMP="` or the Lua plugin below. `cap.packets()` shows them as rows with proto `event` and the message in `info`. Event times are the kernel's monotonic clock and events are written as they arrive: expect small skew and reordering against packets; Wireshark keeps file order (sort by Time to interleave strictly). Without tracing on the node only injected-fault changes are there, and an SHB comment says why.

Per-flow comments: the first packet of each TCP/UDP flow (5-tuple, either direction, first seen in the capture) carries packet comments: `Service DNAT: echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080` (and `SNAT: peer sees source ip:port` if the source was rewritten) when one end is a Service ClusterIP (kube-proxy's NAT from a conntrack lookup on the node; matches a client capture to the server's), and `socket owner: curl pid 123 (container app)` (node PID) owning the pod's socket (for a connection not yet accepted: the listener's), recorded by BPF tracing when the connection started or the socket was bound, so short-lived sockets (e.g. nslookup's DNS query) are covered; sockets still open when teletap started are found by a scan at startup (a shared socket names one of its processes). The client's SYN is captured before kube-proxy creates the NAT entry, so the DNAT comment is often on the second packet (SYN-ACK); one retry, then none. No comment on a miss (socket opened and closed while teletap wasn't running, no tracing on the node, NAT not by conntrack, e.g. eBPF kube-proxy replacement). `cap.packets()` shows them in `info` (joined by `; `); Wireshark: packet comments (Expert Info / packet details), `tshark -r /tmp/x.pcapng -Y frame.comment -T fields -e frame.number -e frame.comment`, `-Y 'frame.comment contains "DNAT"'`.

TLS keys (`tls_keys=True`, pcapng only): the capture gets Decryption Secrets Blocks with the TLS key log lines of the handshakes in it, so Wireshark/tshark decrypt without `tls.keylog_file`. Keys come only for handshakes (ClientHello) in the capture, from the `SSLKEYLOGFILE` of the pod's process owning the socket (needs the app to set it, absolute path, and tracing for the socket owner); the demo's `tls-client` and `echoserver` have it. The file then holds session secrets: treat it as secret. The final statistics comment tells `tls keys: N handshakes seen, M with keys` and why not (owner unknown, no `SSLKEYLOGFILE`); without tracing an SHB comment says no keys and why.

Wireshark plugin `wireshark/teletap.lua` (Wireshark 4.0+): copy it to the personal Lua plugins folder (e.g. `~/.local/lib/wireshark/plugins`) or run `tshark -X lua_script:wireshark/teletap.lua`. It makes the events and flow comments filterable fields, and sets the Protocol (`teletap`) and Info columns of events. Comment fields are hidden in the packet tree (the comments show there already) but work in filters and columns.

| Field | Value | Example filter |
|---|---|---|
| `teletap.message` | event message; present on every event | `teletap.message contains "refuse"` |
| `teletap.type` | `connect`, `state`, `retransmit`, `reset_sent`, `reset_received`, `drop`, `fault` | `teletap.type == "retransmit"` |
| `teletap.src`, `teletap.dst`, `teletap.proto` | connection, `ip:port` | `teletap.dst contains ":80"` |
| `teletap.community_id` | Community ID of the connection | `teletap.community_id == "1:Kp5pzE17H0P5Gyz8IPUchZf1KAU="` |
| `teletap.state`, `teletap.old_state` | TCP state (`state`: after and before) | `teletap.state == "SYN_SENT"` |
| `teletap.connect_ms` | connect time, number | `teletap.connect_ms > 100` |
| `teletap.reason` | kernel drop reason | `teletap.reason == "NETFILTER_DROP"` |
| `teletap.fault`, `teletap.change` | injected fault and `active`/`installed`/`updated`/`removed`/`expired`/`counters` | `teletap.change == "active"` |
| `teletap.fault_spec`, `teletap.fault_counters` | fault as JSON, counters as JSON | `teletap.fault_spec contains "netem"` |
| `teletap.dnat`, `teletap.snat` | Service NAT comment, `svc:port -> pod ip:port` | `teletap.dnat contains "coredns"` |
| `teletap.process`, `teletap.pid`, `teletap.container` | socket owner: command, node PID, container | `teletap.process == "nslookup"` |

With tshark, print fields with `-T fields -e teletap.process -e teletap.dnat`.

| Event type | Detail |
|---|---|
| `connect` | Handshake done, `connect_ms` from SYN to established |
| `state` | Other TCP state changes, `old_state` -> `state`; `CLOSE -> SYN_SENT` has no local port yet |
| `retransmit` | Retransmitted segment, with socket state (`SYN_SENT` = connect retries) |
| `reset_sent`, `reset_received` | RST, with socket state |
| `drop` | Packet freed by the kernel with a reason: `QDISC_DROP` (netem loss), `NETFILTER_DROP` (reject, firewalls), `NO_SOCKET` (nothing listening, or socket gone), ... |

For socket events `src` is the pod's end. A socket that has not bound a port yet shows its address without port.

## REST API

The driver wraps each node's REST API (`GET /` info, `/pods`, `/faults[/{name}]`, `POST /kill`, `/sockets`, `/conntrack`, `/events`, `/counters`, `/pcap`); query parameters `pods`, `peers`, `ports`, `proto`, `states`, `types`, `duration`, each repeatable. All responses are JSON. Reference: `internal/api/api.go`.

## Application metrics (demo)

The demo has two clients (echoclient library) of the Service `demo/echo`: `demo/app=client` sends HTTP to port 80 over keep-alive connections, `demo/app=tls-client` HTTPS to port 443 (TLS 1.3, HTTP/2) with a new connection per request. The server is `demo/app=echoserver` (`:8080` HTTP, `:8443` HTTPS). The TLS client and the server write their TLS session keys to `/tmp/tls-keys.log` (`SSLKEYLOGFILE`): `kubectl -n demo exec deploy/tls-client -- cat /tmp/tls-keys.log > keys.log`, then `tshark -o tls.keylog_file:keys.log`. All serve Prometheus metrics: client `:9090/metrics` (`http_client_request_duration_seconds` histogram, `http_client_requests_total{code}`), server `:8080/metrics` (`http_request_duration_seconds`, `http_requests_total`, `http_connections_by_state`). Compare histogram buckets before and after a fault to see its effect on the application. For a ready-made sample capture (`python3 demo/sample.py [out.pcapng]`): 15 s of `tls-client` with TLS keys, half of its connections reset from 5 s to 10 s by the fault `sample-reset`.
