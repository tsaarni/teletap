package fault

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel filter filter.c -- -I/tmp/bpf -O2 -g -Wall
