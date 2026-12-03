CLUSTER ?= teletap
IMAGE   ?= ghcr.io/tsaarni/teletap:latest

.PHONY: bpf build image cluster deploy redeploy demo logs clean

# Regenerate the BPF objects (committed, so plain go build needs no clang).
bpf:
	docker build -q --target bpf -t teletap-bpf .
	docker run --rm -v $(CURDIR):/src -w /src teletap-bpf sh -c \
	  'mkdir -p /tmp/bpf && bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/bpf/vmlinux.h && go generate ./internal/...'

build:
	CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o bin/teletap ./cmd/teletap

image:
	docker build -t $(IMAGE) .

cluster:
	kind get clusters | grep -qx $(CLUSTER) || printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n- role: control-plane\n- role: worker\n' | kind create cluster --name $(CLUSTER) --config -

deploy: image
	kind load docker-image $(IMAGE) --name $(CLUSTER)
	kubectl --context kind-$(CLUSTER) apply -f deploy/teletap.yaml
	kubectl --context kind-$(CLUSTER) -n teletap rollout restart ds/teletap
	kubectl --context kind-$(CLUSTER) -n teletap rollout status ds/teletap

demo:
	docker build -t teletap-demo-client:latest demo/client
	kind load docker-image teletap-demo-client:latest --name $(CLUSTER)
	kubectl --context kind-$(CLUSTER) apply -f demo/demo.yaml
	kubectl --context kind-$(CLUSTER) -n demo rollout restart deploy/client
	kubectl --context kind-$(CLUSTER) -n demo rollout status deploy/echo deploy/client

logs:
	kubectl --context kind-$(CLUSTER) -n teletap logs -l app=teletap --prefix -f

clean:
	kind delete cluster --name $(CLUSTER)
