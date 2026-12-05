# The Go image of all builds: the stages below, and make test. The Debian
# release in the tag fixes the clang version of make bpf.
ARG GO_IMAGE=golang:1.27.4-trixie

# BPF code generator: make bpf. The generated files are committed, so the
# teletap build below needs no clang.
FROM ${GO_IMAGE} AS bpf
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev bpftool && rm -rf /var/lib/apt/lists/*

# Runs on the build machine's architecture and cross-compiles for the target.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -ldflags="-s -w" -o /teletap ./cmd/teletap

FROM scratch
COPY --from=build /teletap /teletap
ENTRYPOINT ["/teletap"]
