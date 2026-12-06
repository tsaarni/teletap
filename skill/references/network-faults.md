# Network faults

`set(name, pods, peers, *, ports, direction, <match>, <action>, ttl_s, disabled)`

- `direction`: `"egress"` (default) for packets from the pods to the peers, `"ingress"` for packets from the peers to the pods, `"both"`.
- Action: exactly one of netem parameters, `reject=True`, `dns_answer=...`, `close="fin"` or `"reset"`, `redirect=...`.
- Match: optional conditions narrowing the packets, checked by BPF; `counters()` then shows `matched`, `connections` (TCP flows that started to match, per direction) and `answered`. The REST status has them per node under `network`.
- Each packet gets at most one netem/dns_answer/close fault, the first matching one in order. `reject` applies before them. A later fault on the same traffic gets nothing: its `matched` stays 0.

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
tt.set("nosyn",   "shop/app=web", "shop/api", tcp_flags="syn", loss_pct=100)       # connects hang
tt.set("slowhs",  "shop/api", tcp_flags="synack", delay_ms=300)                    # slow handshakes only
tt.set("stall",   "shop/api", "shop/app=web", after_bytes=100_000, loss_pct=100)   # transfers stop at ~100 kB
tt.set("nxd",     "shop/app=web", "kube-system/kube-dns",
       dns_names="api.shop.svc.cluster.local", dns_answer="nxdomain")
tt.set("slowdns", "shop/app=web", dns_names="shop.svc.cluster.local", delay_ms=700)
tt.set("slowin",  "shop/api", "shop/app=web", direction="ingress", delay_ms=50)    # requests arrive late
tt.set("aging",   "shop/app=web", "shop/api", after_s=30, loss_pct=20)             # old pooled connections go bad
tt.set("some",    "shop/app=web", "shop/api", connections_pct=10, close="reset")   # 10% of connections reset
tt.set("cut",     "shop/api", "shop/app=web", after_bytes=1_000_000, close="reset")  # downloads reset at 1 MB
tt.set("idle",    "shop/api", "shop/app=web", after_s=30, close="fin")             # server closes connections after 30 s
tt.set("canary",  "shop/app=web", "shop/api", connections_pct=5, redirect="shop/api-canary")  # 5% to another backend
tt.set("refuse",  "shop/app=web", "shop/api", connections_pct=50, redirect="10.244.1.2:9999")  # half refused
tt.kill("shop/app=web", "shop/api")              # reset established connections now
tt.kill("shop/app=web", "shop/api", fin=True)    # close them cleanly now (FIN)
```

`kill` acts once, on the connections that exist: with `fin=True` teletap shuts down each socket's sending side through the owning process's descriptor (`pidfd_getfd`), so the peer sees a normal close after the data already sent and the local application notices at its next read or write.

- Direction matters: data of a download flows from the server, so stalling it needs `pods` = server (egress), or `pods` = client with `direction="ingress"`.
- `after_bytes` and `after_s` count connections that existed before the fault from when the fault first saw them. Neither matches the handshake.
- The install counters (`packets`, `drops`) are netem's; `close` faults have no netem, see `matched` and `connections`. For `redirect`, `matched` counts connects to the peers and `connections` those redirected.
- `redirect` acts on new connections: `kill` existing ones to move them. Redirected connections no longer go to the original peer, so faults and `kill` with that peer miss them; select them by the target (or by `ports`).
- DNS names are matched in the question, case-insensitively, at most 128 bytes in wire format. DNS over TCP is not matched. Pods resolve through search domains (`api` is tried as `api.shop.svc.cluster.local` first), so name the full name.
- Applications that reset their own connections when closing them send RSTs anyway: to see whether a `close="reset"` fault acted, check its `matched` and `connections`.
