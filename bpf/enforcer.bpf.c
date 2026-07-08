// SPDX-License-Identifier: GPL-2.0
// KubeGuard - BPF LSM enforcement.
//
// Uses LSM hooks with ring buffer alerts for block + audit events.

#include "common.h"

// Force BTF emission for inner map types (required for Hash-of-Maps)
volatile struct rule_key __used_dummy_rule_key;
volatile struct rule_value __used_dummy_rule_value;

// Enforcer: container -> inner rules (Hash-of-Maps)
struct {
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
    __uint(max_entries, 65535);
    __type(key, struct outer_key);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_HASH);
        __uint(max_entries, 1024);
        __type(key, struct rule_key);
        __type(value, struct rule_value);
    });
} kubeguard_rules SEC(".maps");

// ============================================================
// Rule matching + alert submission
// ============================================================

static __always_inline int check_rule(void *ctx, u8 rule_type, const char *path,
                                       u32 port, int *result) {
    struct outer_key okey;
    get_outer_key(&okey);

    void *inner_map = bpf_map_lookup_elem(&kubeguard_rules, &okey);
    if (!inner_map)
        return 0;

    struct rule_key key = {};
    key.rule_type = rule_type;
    key.port = port;
    if (path) {
        bpf_probe_read_kernel_str(&key.path, sizeof(key.path), path);
    }

    struct rule_value *val = bpf_map_lookup_elem(inner_map, &key);
    if (!val)
        return 0;

    u8 action = val->action;

    if (action == ACTION_BLOCK || action == ACTION_AUDIT) {
        submit_alert(ctx, path, rule_type, action);
    }

    if (action == ACTION_BLOCK) {
        *result = BLOCK_RETURN;
        return 1;
    }

    *result = 0;
    return (action == ACTION_AUDIT) ? 2 : 0;
}

// ============================================================
// LSM: Process Execution - bprm_check_security
// ============================================================

SEC("lsm/bprm_check_security")
int BPF_PROG(enforce_process, struct linux_binprm *bprm, int ret) {
    if (ret != 0)
        return ret;

    // bprm->filename gives the full executable path (kernel copy)
    const char *filename = BPF_CORE_READ(bprm, filename);
    if (!filename)
        return 0;

    int result = 0;
    check_rule(ctx, EVENT_PROCESS, filename, 0, &result);
    return result;
}

// ============================================================
// LSM: File Permission - file_permission
// ============================================================

SEC("lsm/file_permission")
int BPF_PROG(enforce_file_open, struct file *file, int mask, int ret) {
    if (ret != 0)
        return ret;

    // d_name.name gives the dentry name (works for both short/long names)
    const unsigned char *dname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (!dname)
        return 0;

    int result = 0;
    check_rule(ctx, EVENT_FILE, (const char *)dname, 0, &result);
    return result;
}

// ============================================================
// LSM: Socket Connect - socket_connect
// ============================================================

SEC("lsm/socket_connect")
int BPF_PROG(enforce_connect, struct socket *sock, struct sockaddr *address,
              int addrlen, int ret) {
    if (ret != 0)
        return ret;

    if (address->sa_family != AF_INET)
        return 0;

    struct sockaddr_in *addr = (struct sockaddr_in *)address;
    u16 port = __builtin_bswap16(addr->sin_port);

    int result = 0;
    check_rule(ctx, EVENT_NETWORK, NULL, port, &result);
    return result;
}

// ============================================================
// LSM: Socket Bind - socket_bind
// ============================================================

SEC("lsm/socket_bind")
int BPF_PROG(enforce_bind, struct socket *sock, struct sockaddr *address,
              int addrlen, int ret) {
    if (ret != 0)
        return ret;

    if (address->sa_family != AF_INET)
        return 0;

    struct sockaddr_in *addr = (struct sockaddr_in *)address;
    u16 port = __builtin_bswap16(addr->sin_port);

    int result = 0;
    check_rule(ctx, EVENT_NETWORK, NULL, port, &result);
    return result;
}

// ============================================================
// LSM: Socket Accept - socket_listen (inbound connections)
// ============================================================

SEC("lsm/socket_listen")
int BPF_PROG(enforce_accept, struct socket *sock, struct socket *newsock) {
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;

    u16 port = BPF_CORE_READ(sk, __sk_common.skc_num);
    port = __builtin_bswap16(port);

    int result = 0;
    check_rule(ctx, EVENT_NETWORK, NULL, port, &result);
    return result;
}
