package monitor

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I../../bpf -I/usr/include/x86_64-linux-gnu" monitor ../../bpf/system_monitor.bpf.c -- -I../../bpf -I/usr/include/x86_64-linux-gnu
