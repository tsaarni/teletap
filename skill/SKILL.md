---
name: teletap
description: "Observe Kubernetes pods to find out why they misbehave: connections, resource use, CPU profiles, events, packet captures, files in containers without a shell. Inject faults into network, DNS, CPU, memory, disk and syscalls to test how applications handle failures. Uses teletap."
---

# teletap

teletap is a privileged daemon, one pod per node (DaemonSet `teletap` in namespace `teletap`), with a REST API on the node's loopback. It tracks local pods and containers through NRI (installing injected faults before new pod containers launch) and watches Services and remote pods through the Kubernetes API, working inside pod network namespaces: tc netem and nftables for injected faults, cgroup v2 files for container faults, ptrace for syscall faults, BPF for TCP-state and DNS faults and for tracing, sock_diag, conntrack and AF_PACKET for inspection, cgroup v2 and /proc for resource stats. Faults are kept in memory and follow pod restarts, rollouts, and label changes. No auth: for test clusters only.

## References

This file covers the session, selectors, the fault API and inspection. Read the reference for a feature before using it:

| Read | Before |
|---|---|
| [references/network-faults.md](references/network-faults.md) | delay, loss, rate, reject, DNS answers, redirect, closing or resetting connections, `kill`, match conditions (`tcp_flags`, `after_bytes`, `after_s`, `connections_pct`, `dns_names`) |
| [references/cgroup-faults.md](references/cgroup-faults.md) | freezing containers, CPU, memory and disk I/O limits |
| [references/syscall-faults.md](references/syscall-faults.md) | failing, delaying or holding syscalls |
| [references/stats.md](references/stats.md) | `stats()`, recordings of stats over time, `ttd.compare`, thresholds, comparing versions of a workload (A/B runs, hardware counters) |
| [references/profiles.md](references/profiles.md) | CPU profiles |
| [references/events.md](references/events.md) | `events()`: TCP, drop, container, process, syscall and threshold events |
| [references/pcap.md](references/pcap.md) | packet captures, TLS keys, reading them with tshark (also read events.md) |
| [references/files.md](references/files.md) | listing, reading, writing, copying, moving and removing files in containers, also those without a shell |

## Start a session

Run the driver in a [pysess](https://github.com/tsaarni/pysess) session. Stdlib only.
The driver is imported as module `ttd`; use its names as `ttd.Name` (e.g. `ttd.Teletap`); `help(ttd.Name)` shows the details.

```bash
pysess new -n tt -c 'pysess.import_file("<skill-dir>/scripts/teletap_driver.py", name="ttd")'
pysess exec tt -t 30 <<'EOF'
tt = ttd.Teletap("<context>")           # kubectl context; port-forwards to every node's teletap
tt.info()                               # nodes: version, kernel, which of tracing, socket owners, process events, profiling work and why not
tt.pods("shop")                         # selectors, as for every call: "shop/app=web", ["shop/api", "shop/app=db"]
tt.services("shop")                     # ClusterIPs, endpoints, ports
EOF
```

- One `Teletap` is all nodes: each node's daemon acts only on its own pods, and the driver calls every node in parallel. Faults and kills go to all nodes, so they apply wherever the selected pods run (also after they move). Results are merged: rows carry `node`, faults their status per node.
- `ttd.Teletap(context, nodes=[...])` limits to some nodes; `urls=[...]` talks to daemons directly.
- Nodes are found as the running pods with label `app=teletap` in namespace `teletap`, port 9050. For a customized deployment: `ttd.Teletap(context, namespace="tools", selector="app.kubernetes.io/name=teletap", port=9051)`.
- When a node fails, the others still answer. Calls that read keep their rows and list the failed nodes in `.errors` (`ERROR node: ...` when printed): check it before concluding that something is missing. Calls that change faults or recordings (`set`, `apply`, `delete`, `clear`, `record`, ...) try every node and then raise if one failed, so the change is in place on the others; `set` and `apply` with `check=False` return it with the errors in the node's status. A call raises when no node answers.
- A `Teletap` keeps the nodes it found at the start. Make a new one after adding or removing nodes, and set the faults again: a new node or a restarted daemon has none.
- The port-forward of a node reconnects by itself when lost, as after a redeploy, without disturbing the other nodes. Event streams and captures on the lost node end. All port-forwards stop when the session ends. `tt.close()` stops them now, with the event streams and captures of `tt`.
- A pysess session exits after an hour without use: start it again with the same commands. Faults and recordings stay on the nodes.
- Tables (`pods`, `stats`, `sockets`, `conntrack`, `kill`, events, packets) print aligned as the last expression of a step, and are lists of dicts for code: `t.where(state="ESTABLISHED")`, `t[0]["tcp"]`.
- Addresses are `{"ip": ..., "port": ...}` in the rows (`None` when not connected); tables print them as `ip:port`.
- `tt.wait_running(pods, containers)` waits until teletap sees the containers running, as after a restart: stats and container faults skip a container until then, which can be a moment after Kubernetes calls the pod Ready.

## Selecting traffic

Every call selects traffic the same way, from the point of view of local pods:

- `pods`: the pods acted on (fault, kill, sockets...). Required for faults and kill; elsewhere all pods by default.
- `peers`: the other end; any peer if not given.
- `ports`: a port on either end; any port if not given.

`pods`, `peers` and the first argument of `tt.pods()` and `tt.services()` are one selector or a list of them. The namespace is always given:

| Selector | Means |
|---|---|
| `shop` | All pods in namespace `shop` |
| `shop/api` | Service `api` in `shop`: its pods; as a peer its ClusterIPs and endpoints, so traffic matches before and after kube-proxy NAT. A Pod of that name if no Service has it. |
| `shop/app=web,tier!=x` | Pods in `shop` matching a label selector, kubectl syntax: `=`, `==`, `!=`, `in (a,b)`, `notin (a,b)`, `key`, `!key` |
| `*/app=web` | Pods in all namespaces matching a label selector |
| `10.0.0.5`, `10.0.0.0/16` | Addresses (peers only) |

- `shop/canary` is the Service or Pod `canary`, not the label key `canary`. Write a label selector with an operator, as `shop/canary=true`.
- A namespace that does not exist, or a name that is neither a Service nor a Pod, is an error. A label selector matching no pods is not: the pods may come later.
- In `tt.services()`, a namespace selects its Services, a name one Service, labels the Service labels.
- `files`, `pcap` and the other calls taking `pod` take one selector that matches exactly one pod.

For a Service, port and targetPort are both matched (`ports=80` also matches 8080).

The examples use an imaginary app in namespace `shop`: Service `shop/api` (port 80 to 8080, container `api`), its clients `shop/app=web`, and a postgres database `shop/app=db` with data in `/var/lib/postgresql/data`.

## Injected faults

```python
f = tt.set("slow", "shop/app=web", "shop/api", delay_ms=100, jitter_ms=20)
f                                        # spec, and per node: pods, installs with counters, errors
tt.get("slow").counters()                # {matched, connections, answered}, summed over the nodes
tt.get("slow").installs()                # table of installs with packet counts, all nodes
tt.faults(); tt.get("slow")
tt.delete("slow"); tt.clear()            # return what was removed

with tt.set("down", "shop/app=web", "shop/api", reject=True):
    ...                                  # deleted on exit

with tt.scenario(dict(name="a", pods="shop/app=web", peers="shop/api", loss_pct=5),
                 dict(name="b", pods="shop/app=web", peers="kube-system/kube-dns", delay_ms=500)):
    ...                                  # exactly these faults; the previous set comes back after
tt.apply([...])                          # replace all faults with an ordered list (same dicts)
```

There are three kinds of fault, each with its own reference:

- Network: `set(name, pods, peers, *, ports, direction, <match>, <action>, ttl_s, disabled)`, see [network-faults.md](references/network-faults.md).
- Cgroup: `set(name, pods, *, containers, <cgroup settings>, ttl_s, disabled)`, see [cgroup-faults.md](references/cgroup-faults.md).
- Syscall: `set(name, pods, *, containers, processes, syscall=dict(...), ttl_s, disabled)`, see [syscall-faults.md](references/syscall-faults.md).

For all of them:

- Faults are declarative: they are kept and reconciled, so they apply to pods, containers, processes and connections that appear later. `kill` acts once, on the connections that exist.
- Faults are ordered: where two faults act on the same packet, file or syscall, the first one in order acts and the later one does not. Each reference says how that shows.
- `ttl_s=` removes the fault after that many seconds; no default lifetime. `disabled=True` keeps it without installing.
- `set()` raises if a node cannot be reached or cannot resolve the selectors (`check=False` returns the fault with its errors). A fault matching no pods on a node is not an error there: the pods may be on another node.
- `ttd.fault_spec(...)` builds the JSON the REST API takes (`pods`, `peers`, `ports`, `containers`, `direction`, `match`, `action`); `apply` also takes that nested form.

## Inspection

```python
tt.sockets("shop/app=web", states="ESTABLISHED")     # process, pid, fd, container, rtt, retransmits, cwnd, queues
tt.sockets(peers="shop/api", ports=8080, proto="tcp")  # row["tcp"]: rtt, min_rtt, lost, bytes, delivery rate
tt.conntrack("shop/app=web")                         # Service NAT: original, reply, dnat
tt.conntrack("shop/app=web", flush=True)             # delete: next packets load-balanced again
```

## REST API

The driver wraps each node's REST API (`GET /` info, `/pods`, `/faults[/{name}]`, `POST /kill`, `/stats`, `/profile`, `/recordings[/{name}[/samples|/summary]]`, `/sockets`, `/conntrack`, `/events`, `/pcap`, `/pods/{namespace}/{pod}/containers/{container}/files?path=`); query parameters `pods`, `services`, `containers`, `peers`, `ports`, `proto`, `states`, `event_names`, `duration_s`, `frequency_hz`, `top`, each repeatable. Responses are JSON except the streams of `/events` and `/pcap` and file content. Each daemon serves its OpenAPI spec at `GET /openapi.yaml`.
