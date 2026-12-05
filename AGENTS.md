# teletap

Commands and setup: [CONTRIBUTING.md](CONTRIBUTING.md).

## Build and test

- Build and test only with make: `make build`, `make test`, `make bpf`.
- On macOS: the code is Linux-only, so use `GOOS=linux` for `go build`/`go vet`.

## Try changes in the kind cluster

- Use the Python driver (`skill/SKILL.md`), in a [pysess](https://github.com/tsaarni/pysess) session or with `PYTHONPATH=skill/scripts python3`.
- When working on pcaps, check captures with `python3 demo/sample.py`.

## Writing

Write simple, direct technical English. No filler words, punchy marketing tone, em dashes in prose, or dramatic contrasts such as "not X, but Y". This covers code comments, commit messages and READMEs.

## Commits

Commit messages are a short title with no description. When a change is complete, offer to commit it and suggest the title.
