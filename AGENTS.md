# teletap

## Writing

Write simple, direct technical English. No filler words, punchy marketing tone, em dashes in prose, or dramatic contrasts such as "not X, but Y". This covers code comments, commit messages and READMEs.

## Commits

After finishing a complete change, offer to commit it and suggest a commit message: a title only, no description.

## Build & deploy to kind

Cluster name: `teletap` (kubectl context `kind-teletap`).

```bash
make build                 # cross-compile Linux binary (bin/teletap)
make cluster deploy demo   # first time: 2-node cluster + teletap + demo app
make deploy                # after changes: rebuild, load into kind, restart ds/teletap
make logs                  # stream teletap daemon logs from all nodes
make clean                 # delete the kind cluster
python3 demo/sample.py     # sample capture: tls-client with TLS keys and an injected reset fault
```

## Test against the cluster

- **Python driver**: use `skill/scripts/teletap_driver.py` with `Teletap("kind-teletap")` (via [pysess](https://github.com/tsaarni/pysess) or `PYTHONPATH=skill/scripts python3`). See `skill/SKILL.md`.
- **REST API directly**: `kubectl --context kind-teletap -n teletap port-forward ds/teletap 9050` (see `internal/api/openapi.yaml`).
- **Demo script**: `python3 demo/sample.py [out.pcapng]` captures the demo's HTTPS client for 15 s with its TLS keys while the fault `sample-reset` resets half of its connections from 5 s to 10 s. Use it to check captures end to end: decryption, events, ordering.

## Python lint

```bash
uvx ruff format --line-length 100 skill/scripts/teletap_driver.py demo/sample.py
uvx ruff check --line-length 100 --select E,W,F,I,UP,B,SIM skill/scripts/teletap_driver.py demo/sample.py
```
