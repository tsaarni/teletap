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

The demo in namespace `demo`: `client` (HTTP to Service `echo`, keep-alive, a pod on each worker), `tls-client` (HTTPS, a connection per request) and `echoserver`. Certificates are generated into `demo/certs/` with [certyaml](https://github.com/tsaarni/certyaml).

Use teletap through the API (`internal/api/openapi.yaml`) or the Python driver for all nodes (`skill/SKILL.md`), from a script or a [pysess](https://github.com/tsaarni/pysess) session:

```bash
kubectl --context kind-teletap -n teletap port-forward ds/teletap 9050   # then: curl localhost:9050/pods
PYTHONPATH=skill/scripts python3 -c 'from teletap_driver import Teletap; print(Teletap("kind-teletap").pods())'
```

After a change, `make demo-test` runs the demo scripts (see [README](README.md#try-it-in-kind)) and stops at the first that fails.

Notes:

- `make bpf` regenerates every package's eBPF objects, and those of unchanged `.c` files can differ in bytes. Commit only the objects of the programs you changed.
- After `make deploy`, wait a few seconds before using the driver: a port-forward opened at once can reach the old pod.
- The teletap image has no shell. Look at a node from outside: `docker exec teletap-worker sh -c '...'`.
- To debug BPF programs, run bpftool from the `make bpf` image against the kernel shared by the kind nodes: `docker run --rm --privileged --pid=host teletap-bpf bpftool prog show`. With `sysctl -w kernel.bpf_stats_enabled=1` it shows each program's run count. `bpf_printk` output is in `/sys/kernel/tracing/trace_pipe` there, after `mount -t tracefs nodev /sys/kernel/tracing`.
