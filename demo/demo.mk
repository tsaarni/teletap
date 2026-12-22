# The demo app, included by the top Makefile: run from the repo root.

.PHONY: demo demo-test

demo:
	mkdir -p demo/certs
	go tool -modfile=tools/go.mod certyaml -d demo/certs demo/certs.yaml
	kubectl --context kind-$(CLUSTER) create namespace demo --dry-run=client -o yaml | kubectl --context kind-$(CLUSTER) apply -f -
	kubectl --context kind-$(CLUSTER) -n demo create secret tls echo-cert --cert=demo/certs/echo.pem \
	  --key=demo/certs/echo-key.pem --dry-run=client -o yaml | kubectl --context kind-$(CLUSTER) apply -f -
	docker build --build-arg GO_IMAGE=$(GO_IMAGE) -t teletap-demo-client:latest demo/client
	kind load docker-image teletap-demo-client:latest --name $(CLUSTER)
	docker build -t teletap-demo-java-client:latest demo/java-client
	kind load docker-image teletap-demo-java-client:latest --name $(CLUSTER)
	kubectl --context kind-$(CLUSTER) apply -f demo/demo.yaml
	kubectl --context kind-$(CLUSTER) -n demo rollout restart deploy/client deploy/tls-client deploy/java-client
	kubectl --context kind-$(CLUSTER) -n demo rollout status deploy/echoserver deploy/client deploy/tls-client deploy/java-client

# Runs the demo scripts, each checking what it shows. Stops at the first that fails.
demo-test:
	for s in network nodes cgroup files capture; do python3 demo/$$s.py || exit 1; done
