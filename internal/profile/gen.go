// Package profile samples the stacks of container processes on CPU with BPF and names their frames.
package profile

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type sample_key profile profile.c -- -I/tmp/bpf -O2 -g -Wall
