# teletap

Commands and setup: [CONTRIBUTING.md](CONTRIBUTING.md).

## No backward compatibility

Prefer clean design over compatibility: break the API freely. Keep no aliases, dual fields, deprecation notes or old-to-new mappings. Use one name for one thing everywhere.

## Build and test

- Build and test only with make: `make build`, `make test`, `make lint`, `make fmt`, `make bpf`.
- After a change, run `make lint-diff`. Fix its errors. Lines marked `hint:` may be false positives: judge each and change the code only where it makes it better.
- On macOS: the code is Linux-only, so use `GOOS=linux` for `go build`/`go vet`.
- Give every new feature a step in a demo script in `demo/`, with a `check()` of its result. Add it to an existing script that covers the same area, or start a new script when none does and add it to `demo-test` in `demo/demo.mk`. `demo/common.py` holds only helpers unrelated to teletap. If a driver call is clumsy, improve the driver, not a demo helper.

## Try changes in the kind cluster

- Use the Python driver (`skill/SKILL.md`), in a [pysess](https://github.com/tsaarni/pysess) session or with `PYTHONPATH=skill/scripts python3`.
- When working on pcaps, check captures with `python3 demo/capture.py`. After a change, `make demo-test` runs all the demo scripts.

## Demo scripts


## Writing

Write simple, direct technical English. No filler words, punchy marketing tone, em dashes in prose, or dramatic contrasts such as "not X, but Y". This covers code comments, commit messages and READMEs.

## Code comments

Write a comment only when it tells the reader something the code does not. Leave it out when a reader would miss nothing.

- Give every package a package comment in one file: what the package is for.
- Give exported types and long functions (8 lines or more) a doc comment of one or two short sentences, from the caller's view. Start with the name. Say what it is used for and what the caller must know: side effects, failure modes, defaults, units, what an empty or zero value means. Leave out how it works and the parameter list. For a long or complex function, explain what is not obvious.
- Leave short exported functions and methods without a doc comment when name and signature say it all. A comment that rephrases the name (`// Close closes the client`) or an interface's documentation adds nothing.
- Inside functions, comment the why, a kernel or protocol quirk, an invariant, or a required order, in one or two lines. Let the code and its names describe the steps.

## Commits

Commit messages are a short title with no description. When a change is complete, offer to commit it and suggest the title.
