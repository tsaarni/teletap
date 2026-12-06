# teletap

teletap breaks and watches the network of Kubernetes pods. Use it to test how your application handles network problems.

teletap can:

- slow down traffic, drop packets and limit bandwidth (tc netem)
- refuse connections (nftables reject)
- drop TCP handshakes, or stop a download after some bytes (eBPF program on tc, with netem)
- send DNS errors (eBPF program on tc that answers the queries)
- reset connections after some bytes or seconds, or only some of them (eBPF program on tc), or close them cleanly after some seconds
- send some of the new connections to another Service or address (eBPF program on the pod's cgroup, `connect()`)
- freeze containers, or limit their CPU, memory and disk I/O (cgroup v2 files, restored afterwards)
- make syscalls of processes fail or wait, such as `fsync` on a database's files (ptrace, like `strace --inject`)
- close open connections, with a reset (sock_diag socket destroy, like `ss -K`) or cleanly (`shutdown()` through `pidfd_getfd`)
- show sockets and the processes that own them (sock_diag and `/proc`)
- show connection tracking entries (netfilter conntrack)
- report TCP events and dropped packets, with the reason the kernel gives (eBPF tracepoints)
- capture packets to a pcap file (AF_PACKET socket)

You choose pods and peers by Service name, by labels or by IP address. teletap tracks local pods through NRI (Node Resource Interface) and watches Services and remote pods through the Kubernetes API. An injected fault stays on a pod when the pod restarts or moves, and is installed before new pod containers launch.

teletap listens on localhost by default and does not implement authentication. It is meant for test clusters: for example, `GET /stats` with `files` or `mountpoints` follows an absolute symlink in a container on the node, so it can report sizes of the node's files.

## Install

Run this command:

```bash
kubectl apply -f https://raw.githubusercontent.com/tsaarni/teletap/main/deploy/teletap.yaml
```

The command creates the namespace `teletap`. It runs one teletap pod on each node. The pods are privileged. teletap can read pods, Services and EndpointSlices.

teletap needs Linux 6.6 or later (TCX) and a container runtime with NRI enabled (containerd 2.x or CRI-O). It connects to `/var/run/nri/nri.sock`. If your nodes use another path, see [Configuration](#configuration) and change the `hostPath` in the manifest to match.

To remove teletap, run `kubectl delete -f` with the same URL. teletap removes all injected faults when it stops.

## Configuration

teletap reads these environment variables:

| Variable | Default | Description |
|---|---|---|
| `TELETAP_LISTEN` | `127.0.0.1:9050` | Listen address |
| `TELETAP_NRI_SOCKET` | `/var/run/nri/nri.sock` | NRI socket path |
| `TELETAP_LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn` or `error` |
| `NODE_NAME` | Hostname | Node name in responses |

## Use

Each node has its own teletap. It changes only the pods on its own node. Connect to one of them:

```bash
kubectl -n teletap port-forward ds/teletap 9050
```

List the pods on that node:

```bash
curl localhost:9050/pods
```

Add 100 ms delay to traffic from the client pods to the Service `echo`:

```bash
curl -X PUT localhost:9050/faults/slow \
  -d '{"pods": "demo/app=client", "peers": "demo/echo", "action": {"netem": {"delay_ms": 100}}}'
```

Remove the delay:

```bash
curl -X DELETE localhost:9050/faults/slow
```

The [API reference](https://editor.swagger.io/?url=https://raw.githubusercontent.com/tsaarni/teletap/main/internal/api/openapi.yaml) describes all endpoints. teletap also serves it at `/openapi.yaml`. The source is in [internal/api/openapi.yaml](internal/api/openapi.yaml).

To use all nodes at the same time, use the Python driver in [skill/](skill/SKILL.md).

## Packet captures

`/pcap` streams a pod's eth0 as pcapng:

```bash
curl -o client.pcapng 'localhost:9050/pcap?pod=demo/app=client&duration_s=10'
```

Besides the packets, the file records:

| Where | What | Example |
|---|---|---|
| File header | pod, node, injected faults at start, clock sync | `injected fault slow: netem delay 100ms; egress; …` |
| First packet of each flow | Service NAT (from conntrack) | `Service DNAT: echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080` |
| | process that owns the socket (eBPF) | `socket owner: curl pid 123 (container app)` |
| Between packets | TCP events (eBPF) | `TCP retransmit 10.244.1.5:40000 -> 10.96.0.20:80 (ESTABLISHED)` |
| | kernel drops, with reason | `kernel drop TCP …: QDISC_DROP (netem loss or full queue)` |
| | injected faults: active at start, changes, counters at the end, with the fault and its counters as JSON | `injected fault slow installed: …` |
| Before the packets needing them (`tls_keys=true`) | TLS session keys of the handshakes in the capture, from Go programs' `crypto/tls` (no setup) or the app's `SSLKEYLOGFILE`: Wireshark decrypts without setup | `SERVER_HANDSHAKE_TRAFFIC_SECRET …` |
| Final statistics, also as the `capture.stop` event | stop reason, packet counts and counter changes | `injected fault slow: matched 188, …, netem egress eth0 dropped 22` |

Events are pcapng systemd journal entries; Wireshark shows them as rows in the packet list. The Wireshark plugin [skill/wireshark/teletap.lua](skill/wireshark/teletap.lua) turns the events and comments into `teletap.*` fields you can filter on; copy it to your Lua plugins folder (Help → About Wireshark → Folders). TCP events carry the connection's [Community ID](https://github.com/corelight/community-id-spec). Enable the `communityid` protocol in Wireshark (Analyze → Enabled Protocols) and filter with `communityid.hash == "1:…" or teletap.community_id == "1:…"` to see an event with its packets.

## Try it in kind

This command creates a kind cluster, installs teletap and starts a demo application in namespace `demo`: `client` (HTTP) and `tls-client` (HTTPS) send requests to `echoserver`, and `hog`, an idle sidecar of `tls-client`, is where the scripts run CPU, memory and disk load. The HTTPS ends, `tls-client` and `echoserver`, are Go programs, so teletap takes their TLS keys from `crypto/tls` and decrypts their captures. The certificates are generated with [certyaml](https://github.com/tsaarni/certyaml) (`go tool`, so only Go is needed):

```bash
make cluster deploy demo
```

The demo scripts in [demo/](demo/) show teletap's features as a sequence of steps, and check each result (PASS/FAIL, exit code). Run one with `python3 demo/<script>.py`, or all with `make demo-test`:

- [network.py](demo/network.py): sockets, conntrack and kill on `client`, then reject, `dns_answer`, SYN loss, redirect and `close="fin"` faults tried with curl, and its TCP events.
- [cgroup.py](demo/cgroup.py): process events and failed syscalls of a command in `hog`, and syscall faults on its `/data`; freeze `client`; limit CPU, disk writes to `/data` and memory of the `hog` sidecar.
- [capture.py](demo/capture.py): 20 s pcapng of `tls-client` with its TLS keys (from Go's `crypto/tls`, no `SSLKEYLOGFILE`), its DNS delayed for the whole capture, half of its connections reset from 5 s to 10 s, and `hog` crossing a memory threshold, OOM-killed and restarted. It writes `sample.pcapng`, or the file given as its argument, to open in Wireshark, and prints the events with tshark and the plugin [skill/wireshark/teletap.lua](skill/wireshark/teletap.lua).
