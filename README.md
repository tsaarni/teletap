# teletap

teletap lets an AI agent look inside Kubernetes pods and break them on purpose. The agent uses teletap through the skill in [skill/](skill/).

teletap has two separate uses.

**Observe.** Find out what pods do and why they misbehave. teletap lists connections and the processes that own them. It reports CPU, memory, I/O and network stats per container and process, and profiles CPU use. It streams TCP events, kernel packet drops with the reason, container exits and OOM kills, and started programs. It captures packets for Wireshark, with TLS keys to decrypt them. It lists, copies and changes files in containers, also those without a shell or `tar`. Ask for example: "Why do the web pods get connection resets from the API?"

**Inject faults.** Test how applications handle failures. teletap adds latency and packet loss, refuses or resets connections, and fails DNS lookups. It freezes containers, limits their CPU, memory and disk I/O, and makes system calls fail or hang. Injected faults follow pods through restarts and rollouts until they are removed. Ask for example: "Add 300 ms latency from the web pods to the API and show how request times change."

teletap runs as a privileged DaemonSet. It uses eBPF, netem, nftables, cgroups and ptrace.

teletap has no authentication and is reached with `kubectl port-forward` (the driver does this). Whoever can port-forward to it can inject faults, capture traffic, read and write any file in the containers, and see file sizes on the node, outside the containers. Use it only in test clusters.

## Install

```bash
kubectl apply -f https://raw.githubusercontent.com/tsaarni/teletap/main/deploy/teletap.yaml
```

The nodes need Linux 6.6 or later and containerd 2.x or CRI-O with NRI enabled. To remove teletap and its injected faults, run `kubectl delete -f` with the same URL.

The skill includes a [Python driver](skill/scripts/teletap_driver.py) that the agent runs (more effective in a [pysess](https://github.com/tsaarni/pysess) session). It needs Python 3 and `kubectl` access to the cluster. To read captures in Wireshark, copy [skill/wireshark/teletap.lua](skill/wireshark/teletap.lua) to the Wireshark plugins folder.

teletap has a REST API on each node ([API reference](https://editor.swagger.io/?url=https://raw.githubusercontent.com/tsaarni/teletap/main/internal/api/openapi.yaml)). The Python driver calls it on all nodes at once.

## Try it

```bash
make cluster deploy demo
```

This creates a kind cluster with teletap and a small demo application. The scripts in [demo/](demo/) show the features step by step: run `python3 demo/network.py`, `demo/nodes.py`, `demo/cgroup.py`, `demo/files.py` or `demo/capture.py`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development.
