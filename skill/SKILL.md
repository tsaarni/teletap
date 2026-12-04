---
name: teletap
description: "Network fault injection, inspection and tracing of Kubernetes pods with teletap: netem delay/loss/rate, reject, TCP-state and DNS faults, connection resets, lsof-style sockets, conntrack, live TCP events and drop reasons, pcap. Python driver for pysess."
---

# teletap

teletap is a privileged daemon, one pod per node (DaemonSet `teletap` in namespace `teletap`), with a REST API on the node's loopback. It tracks local pods through NRI (installing faults before new pod containers launch) and watches Services and remote pods through the Kubernetes API, working inside pod network namespaces: tc netem and nftables for faults, BPF for TCP-state and DNS faults and for tracing, sock_diag, conntrack and AF_PACKET for inspection. Faults are kept in memory and follow pod restarts, rollouts, and label changes. No auth: for test clusters only.

Source: the teletap repository (`cmd/`, `internal/`, `deploy/teletap.yaml`, `demo/`). In kind: `make cluster deploy demo` (cluster `teletap`, context `kind-teletap`).

## Start a session

Run the driver in a pysess session (see the [pysess skill](../pysess/SKILL.md)). Stdlib only.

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

## Faults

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

A fault is `set(name, pods, peers, *, ports, direction, <match>, <action>, ttl_s, disabled)`:

- `direction`: `"egress"` (default) for packets from the pods to the peers, `"ingress"` for packets from the peers to the pods, `"both"`.
- Action: exactly one of netem parameters, `reject=True`, or `dns_answer=...`.
- Match: optional conditions narrowing the packets, checked by BPF; the status then shows `matched` (and `answered`).
- Each packet gets at most one netem/dns_answer fault, the first matching one in order. `reject` applies before them.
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

| Match | Packets |
|---|---|
| `tcp_flags=` | TCP segments with any of these flags: `syn`, `synack`, `fin`, `rst` |
| `after_bytes=N` | TCP payload beyond N bytes per flow and direction |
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
tt.kill("demo/app=client", "demo/echo")              # reset established connections now
```

- Direction matters: data of a download flows from the server, so stalling it needs `pods` = server (egress), or `pods` = client with `direction="ingress"`.
- `after_bytes` counts connections that existed before the fault from when the fault was set.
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

cap = tt.pcap("demo/app=client", "/tmp/x.pcap", ports=80, duration=0)  # one pod, on whichever node; 0 = until stop
cap.stop(); cap.packets().where(flags=lambda f: "S" in f)              # or open the file in wireshark
```

| Event type | Detail |
|---|---|
| `connect` | Handshake done, `connect_ms` from SYN to established |
| `state` | Other TCP state changes, `old_state` -> `state` |
| `retransmit` | Retransmitted segment, with socket state (`SYN_SENT` = connect retries) |
| `reset_sent`, `reset_received` | RST, with socket state |
| `drop` | Packet freed by the kernel with a reason: `QDISC_DROP` (netem loss), `NETFILTER_DROP` (reject, firewalls), `NO_SOCKET` (nothing listening, or socket gone), ... |

For socket events `src` is the pod's end. A socket that has not bound a port yet shows its address without port.

## REST API

The driver wraps each node's REST API (`GET /` info, `/pods`, `/faults[/{name}]`, `POST /kill`, `/sockets`, `/conntrack`, `/events`, `/counters`, `/pcap`); query parameters `pods`, `peers`, `ports`, `proto`, `states`, `types`, `duration`, each repeatable. All responses are JSON. Reference: `internal/api/api.go`.

## Application metrics (demo)

The demo's client (`demo/app=client`, echoclient library) and server (`demo/app=echo`, echoserver) serve Prometheus metrics: client `:9090/metrics` (`http_client_request_duration_seconds` histogram, `http_client_requests_total{code}`), server `:8080/metrics` (`http_request_duration_seconds`, `http_requests_total`, `http_connections_by_state`). Compare histogram buckets before and after a fault to see its effect on the application.
