# teletap

## Build & deploy to kind

Cluster name: `teletap` (kubectl context `kind-teletap`).

```bash
make build                 # cross-compile Linux binary (bin/teletap)
make cluster deploy demo   # first time: 2-node cluster + teletap + demo app
make deploy                # after changes: rebuild, load into kind, restart ds/teletap
make logs                  # stream teletap daemon logs from all nodes
make clean                 # delete the kind cluster
```

## Test against the cluster

- **Python driver**: use `skill/scripts/teletap_driver.py` with `Teletap("kind-teletap")` (via `pysess` or `PYTHONPATH=skill/scripts python3`). See `skill/SKILL.md`.
- **REST API directly**: `kubectl --context kind-teletap -n teletap port-forward ds/teletap 9050` (see `internal/api/openapi.yaml`).

## Python driver lint

```bash
uvx ruff format --line-length 100 skill/scripts/teletap_driver.py
uvx ruff check --line-length 100 --select E,W,F,I,UP,B,SIM skill/scripts/teletap_driver.py
```
