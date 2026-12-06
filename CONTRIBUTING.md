# Contributing

Requirements: Go, Docker, kind, kubectl, Python 3, Wireshark or tshark, and [uv](https://docs.astral.sh/uv/). teletap is Linux-only. `make build` cross-compiles on any OS; `make test` runs the tests in Docker on macOS.

## Build and test

```bash
make build                  # bin/teletap
make test                   # narrow with PKGS=./internal/inspect/ TESTFLAGS='-run Stream'
make bpf                    # after changing internal/*/*.c: regenerate the committed eBPF objects
make lint                   # gofmt, go vet, revive and govibekill
make lint-diff              # govibekill on changes since main, with hints; BASE=rev for another base
uvx ruff format --line-length 100 skill/scripts/teletap_driver.py demo/sample.py
uvx ruff check --line-length 100 --select E,W,F,I,UP,B,SIM skill/scripts/teletap_driver.py demo/sample.py
```

## Run in kind

```bash
make cluster deploy demo    # first time: kind cluster `teletap`, deploys teletap and the demo app
make deploy                 # after changes: image from bin/teletap, load into kind, restart
make logs                   # follow the teletap logs of all nodes
make clean                  # delete the cluster
```

The demo in namespace `demo`: `client` (HTTP to Service `echo`, keep-alive), `tls-client` (HTTPS, a connection per request, logs its TLS keys) and `echoserver`. Certificates are generated into `demo/certs/` with [certyaml](https://github.com/tsaarni/certyaml).

Use teletap through the API (`internal/api/openapi.yaml`) or the Python driver for all nodes (`skill/SKILL.md`), from a script or a [pysess](https://github.com/tsaarni/pysess) session:

```bash
kubectl --context kind-teletap -n teletap port-forward ds/teletap 9050   # then: curl localhost:9050/pods
PYTHONPATH=skill/scripts python3 -c 'from teletap_driver import Teletap; print(Teletap("kind-teletap").pods())'
```

`python3 demo/sample.py [out.pcapng]` checks captures end to end: 20 s of `tls-client` with its TLS keys, its DNS delayed for the whole capture, half of its connections reset from 5 s to 10 s, and its `hog` sidecar crossing a memory threshold, OOM-killed and restarted. It prints a summary with tshark and the plugin `skill/wireshark/teletap.lua`.
