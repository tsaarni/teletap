# Packet capture

`tt.pcap()` runs in the background and keeps the session free; look at the file in later steps.

```python
cap = tt.pcap("shop/app=web", "/tmp/x.pcapng", ports=80, duration_s=0)  # one pod, whichever node; 0 = until cap.stop()
tt.pcap("shop/app=web", "/tmp/h.pcapng", snaplen=128)                 # headers only
tt.pcap("shop/app=web", "/tmp/x.pcap", format="pcap")                 # legacy pcap: packets only
tt.pcap("shop/app=web", "/tmp/t.pcapng", tls_keys=True)               # with TLS keys: tshark decrypts, treat the file as secret
cap.wait(); cap.stop()
with tt.pcap("shop/app=web", "/tmp/x.pcapng", duration_s=0) as cap:   # stopped at the end of the block, also on an exception
    ...
cap.tshark("-Y", "teletap.event_name", "-T", "fields", "-e", "teletap.message")  # tshark's output, with the plugin
# A timeline per connection: owner and DNAT comments, teletap events and decrypted requests, joined by Community ID
cap.tshark("-Y", "frame.comment or teletap or http2.headers", "-T", "fields",
           "-E", "occurrence=a", "-e", "frame.time_relative", "-e", "communityid.hash", "-e", "teletap.community_id",
           "-e", "frame.comment", "-e", "teletap.message", "-e", "http2.headers.method", "-e", "http2.headers.path",
           "-e", "http2.headers.status")
```

- `pod` selects one pod: `tt.pcap()` raises if it matches none, or several on any nodes. For all replicas, start a capture per pod, each to its own file.
- A new capture to the file of a running capture stops the running one, as two would mix their blocks. `tt.close()` stops the captures and event streams of `tt`.
- Read captures with `cap.tshark(*args)`: it reads the file, turns on Community ID (`communityid.hash`) and adds the Wireshark plugin `wireshark/teletap.lua` in the skill's directory when `tshark -G plugins` does not list it (both at once fail with a duplicate registration). Without the plugin, tshark rejects `teletap.*` fields. In Wireshark, copy the plugin to its plugins folder. The driver writes whole blocks only, so a running capture can be read.

The pcapng file holds:

- Packets of the pod's eth0. Egress is captured after netem, so packets an egress fault drops never show; ingress faults act on the host veth, before eth0. Names of pod and Service IPs (`tshark -N n`).
- Comments on the first packet of each TCP/UDP flow: `Service DNAT: api.shop.svc:80 -> api-x.shop.pod 10.244.1.7:8080` (often on the SYN-ACK: kube-proxy's NAT entry comes after the SYN), `SNAT: peer sees source ip:port`, `socket owner: curl pid 123 (container web)`.
- Events as systemd journal entries between the packets: the pod's TCP events except `tcp.state` (the TCP flags of the packets show state changes; stream them with `tt.events()`), container and process events, threshold events of recordings (see [events.md](events.md)), the injected faults on the pod, and `capture.stop`. Wireshark 5 has no journal dissector, the plugin parses them.
- TLS keys (`tls_keys=True`) for handshakes in the capture: from Go programs (Go 1.18+, stripped binaries too) with no setup, taken from `crypto/tls` by a uprobe set when the capture starts or the process starts; from other programs through the `SSLKEYLOGFILE` (absolute path) of the process owning the socket. Java (JSSE) writes no key log: start the JVM with the agent [extract-tls-secrets](https://github.com/neykov/extract-tls-secrets) (tested with 4.0.0), `-javaagent:/path/extract-tls-secrets-4.0.0.jar=/tmp/keys.log`, and set `SSLKEYLOGFILE=/tmp/keys.log` to the same path for teletap; with the agent attached to a running JVM there is no `SSLKEYLOGFILE`. The `tls keys:` line of the stop summary counts the handshakes with keys per source and says why the others have none; Go binaries that could not be probed are listed with the reason.
- tshark and Wireshark automatically decrypt TLS on any port with the keys in the file.
- Start the capture before the clients connect; keep one capture across test steps.
- Client on the host: write a key log (`SSLKEYLOGFILE`, Python `SSLContext.keylog_filename`) and add it with `editcap`.

Plugin fields are `teletap.` and the journal field name in lower case without `TELETAP_`. A field without a value is left out.

| Field | Value |
|---|---|
| `teletap.event_name` | the names in [events.md](events.md) except `syscall.error`, and `fault.active` (at start), `fault.installed`, `fault.updated`, `fault.removed`, `fault.expired`, `fault.counters` (at end), `capture.stop` |
| `teletap.message` | one-line summary, also the Info column |
| `teletap.source_address`, `.source_port`, `.destination_address`, `.destination_port`, `.network_transport` | the source of socket events is the pod's end; ports are numbers |
| `teletap.community_id` | [Community ID](https://github.com/corelight/community-id-spec) of the connection |
| `teletap.tcp_state`, `.duration_ms`, `.drop_reason` | TCP state after the event, connect time, kernel drop reason |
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
