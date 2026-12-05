ARG GO_IMAGE
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY main.go ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /demo-client .

# Alpine with curl, for ad-hoc requests with kubectl exec.
FROM alpine:3.22
RUN apk add --no-cache curl
COPY --from=build /demo-client /usr/local/bin/demo-client
ENTRYPOINT ["/usr/local/bin/demo-client"]
