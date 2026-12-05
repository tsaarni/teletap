# The demo app, included by the top Makefile: run from the repo root.

.PHONY: demo

demo:
	mkdir -p demo/certs
	go run github.com/tsaarni/certyaml/cmd/certyaml@v0.13.0 -d demo/certs demo/certs.yaml
	kubectl --context kind-$(CLUSTER) create namespace demo --dry-run=client -o yaml | kubectl --context kind-$(CLUSTER) apply -f -
	kubectl --context kind-$(CLUSTER) -n demo create secret tls echo-cert --cert=demo/certs/echo.pem \
	  --key=demo/certs/echo-key.pem --dry-run=client -o yaml | kubectl --context kind-$(CLUSTER) apply -f -
	docker build --build-arg GO_IMAGE=$(GO_IMAGE) -t teletap-demo-client:latest demo/client
	kind load docker-image teletap-demo-client:latest --name $(CLUSTER)
	kubectl --context kind-$(CLUSTER) apply -f demo/demo.yaml
	kubectl --context kind-$(CLUSTER) -n demo rollout restart deploy/client deploy/tls-client
	kubectl --context kind-$(CLUSTER) -n demo rollout status deploy/echoserver deploy/client deploy/tls-client
