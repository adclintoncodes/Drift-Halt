package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel,bpfeb Probe ../../bpf/probe.c -- -I../../bpf/headers -I/usr/include
