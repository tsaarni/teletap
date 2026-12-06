CLUSTER ?= teletap
IMAGE   ?= ghcr.io/tsaarni/teletap:latest

.PHONY: bpf build test lint lint-diff fmt image cluster deploy logs clean

GO_IMAGE := $(shell sed -n 's/^ARG GO_IMAGE=//p' Dockerfile)

# Go in a Linux container, with module and build cache volumes, so a run
# downloads and compiles only what changed. Volumes, not the host's caches:
# they stay in the Docker VM, without slow file sharing on macOS.
DOCKER_GO = docker run --rm -v $(CURDIR):/src -w /src \
	-v teletap-gomod:/go/pkg/mod -v teletap-gocache:/root/.cache/go-build

# Regenerate the BPF objects (committed, so plain go build needs no clang).
# In Docker on every OS, so the committed objects come from the same clang.
bpf:
	docker build -q --target bpf -t teletap-bpf .
	$(DOCKER_GO) teletap-bpf sh -c \
	  'mkdir -p /tmp/bpf && bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/bpf/vmlinux.h && go generate ./internal/...'

build:
	CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o bin/teletap ./cmd/teletap

# The tests need Linux: on other OSes they run in a container.
PKGS ?= ./...
test:
ifeq ($(shell uname -s),Linux)
	go test -race $(TESTFLAGS) $(PKGS)
else
	$(DOCKER_GO) $(GO_IMAGE) go test -race $(TESTFLAGS) $(PKGS)
endif

# Tools have their own module in tools/, so their dependencies stay out of
# go.mod. Revive and govibekill parse the code and need no Linux.
PY := skill/scripts/teletap_driver.py demo/sample.py
lint:
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; exit 1; }
	GOOS=linux go vet ./...
	go tool -modfile=tools/go.mod revive -config tools/revive.toml ./...
	go tool -modfile=tools/go.mod govibekill ./...
	uvx ruff format --line-length 100 --check $(PY)
	uvx ruff check --line-length 100 --select E,W,F,I,UP,B,SIM $(PY)

# Formats the Go and Python code; lint only checks it.
fmt:
	gofmt -w cmd internal
	uvx ruff format --line-length 100 $(PY)

# Checks only what changed since BASE, and also shows hints.
BASE ?= main
lint-diff:
	go tool -modfile=tools/go.mod govibekill -diff $(BASE) ./...

# The image for kind, from bin/teletap. CI builds its images with the
# Dockerfile, which compiles inside.
image: build
	printf 'FROM scratch\nCOPY teletap /teletap\nENTRYPOINT ["/teletap"]\n' | docker build -q -t $(IMAGE) -f - bin

cluster:
	kind get clusters | grep -qx $(CLUSTER) || kind create cluster --name $(CLUSTER) --config deploy/kind.yaml

deploy: image
	kind load docker-image $(IMAGE) --name $(CLUSTER)
	kubectl --context kind-$(CLUSTER) apply -f deploy/teletap.yaml
	kubectl --context kind-$(CLUSTER) -n teletap rollout restart ds/teletap
	kubectl --context kind-$(CLUSTER) -n teletap rollout status ds/teletap

logs:
	kubectl --context kind-$(CLUSTER) -n teletap logs -l app=teletap --prefix -f

clean:
	kind delete cluster --name $(CLUSTER)

include demo/demo.mk
