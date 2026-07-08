package enforcer

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I../../bpf -I/usr/include/x86_64-linux-gnu" enforcer ../../bpf/enforcer.bpf.c -- -I../../bpf -I/usr/include/x86_64-linux-gnu
