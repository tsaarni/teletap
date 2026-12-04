package fault

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel classify classify.c -- -I/tmp/bpf -O2 -g -Wall
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel connect connect.c -- -I/tmp/bpf -O2 -g -Wall
