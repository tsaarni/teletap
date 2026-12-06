# Contributing

Requirements: Go, Docker, kind, kubectl, Python 3, Wireshark or tshark, and [uv](https://docs.astral.sh/uv/). teletap is Linux-only. `make build` cross-compiles on any OS; `make test` runs the tests in Docker on macOS.

## Build and test

```bash
make build                  # bin/teletap
make test                   # narrow with PKGS=./internal/inspect/ TESTFLAGS='-run Stream'
make bpf                    # after changing internal/*/*.c: regenerate the committed eBPF objects
make lint                   # gofmt, go vet, revive, govibekill, and ruff on the Python code
make lint-diff              # govibekill on changes since main, with hints; BASE=rev for another base
make fmt                    # gofmt and ruff format
```

## Run in kind

```bash
make cluster deploy demo    # first time: kind cluster `teletap`, deploys teletap and the demo app
make deploy                 # after changes: image from bin/teletap, load into kind, restart
make logs                   # follow the teletap logs of all nodes
make clean                  # delete the cluster
```

The demo in namespace `demo`: `client` (HTTP to Service `echo`, keep-alive), `tls-client` (HTTPS, a connection per request) and `echoserver`. Certificates are generated into `demo/certs/` with [certyaml](https://github.com/tsaarni/certyaml).

Use teletap through the API (`internal/api/openapi.yaml`) or the Python driver for all nodes (`skill/SKILL.md`), from a script or a [pysess](https://github.com/tsaarni/pysess) session:

```bash
kubectl --context kind-teletap -n teletap port-forward ds/teletap 9050   # then: curl localhost:9050/pods
PYTHONPATH=skill/scripts python3 -c 'from teletap_driver import Teletap; print(Teletap("kind-teletap").pods())'
```

The demo scripts in `demo/` show teletap's features as a sequence of steps, and check each result (PASS/FAIL, exit code). Run one, or all with `make demo-test`:

- `python3 demo/network.py`: sockets, conntrack and kill on `client`, then reject, `dns_answer`, SYN loss, redirect and `close="fin"` faults tried with curl, and its TCP events.
- `python3 demo/cgroup.py`: process events and failed syscalls of a command in `hog`, and syscall faults on its `/data`; freeze `client`; limit CPU, disk writes to `/data` and memory of the `hog` sidecar.
- `python3 demo/capture.py [out.pcapng]`: 20 s pcapng of `tls-client` with its TLS keys (from Go's `crypto/tls`, no `SSLKEYLOGFILE`), its DNS delayed for the whole capture, half of its connections reset from 5 s to 10 s, and `hog` crossing a memory threshold, OOM-killed and restarted. It prints the events with tshark and the plugin `skill/wireshark/teletap.lua`.
