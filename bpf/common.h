// SPDX-License-Identifier: GPL-2.0
// KubeGuard - Shared BPF definitions for monitor and enforcer.

#ifndef __KUBEGUARD_COMMON_H__
#define __KUBEGUARD_COMMON_H__

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// ============================================================
// Constants
// ============================================================

#define TASK_COMM_LEN     16
#define MAX_PATH_LEN      128
#define CONTAINER_ID_LEN  32

#define EVENT_UNKNOWN     0
#define EVENT_PROCESS     1
#define EVENT_FILE        2
#define EVENT_NETWORK     3
#define EVENT_CAPABILITY  4

#define ACTION_BLOCK      1
#define ACTION_AUDIT      2

// LSM return: -1 for EPERM-style block
#define BLOCK_RETURN      -1
#define AF_INET           2

// Syscall IDs (x86_64)
#define SYSCALL_EXECVE    59
#define SYSCALL_EXECVEAT  322
#define SYSCALL_OPENAT    257
#define SYSCALL_CONNECT   42
#define SYSCALL_ACCEPT    43
#define SYSCALL_BIND      49
#define SYSCALL_UNLINKAT  263

// ============================================================
// Data Structures
// ============================================================

// ns_key: used as key for kubeguard_nsmap (monitor path).
// Maps (pidns, mntns) -> container_id for syscall event enrichment.
struct ns_key {
    u32 pidns;
    u32 mntns;
};

// outer_key: used as outer key for hash-of-maps (enforcer path).
// Maps (pidns, mntns) -> inner policy map for rule lookups.
struct outer_key {
    u32 pidns;
    u32 mntns;
};

// Monitor: syscall event sent via per-CPU cache → ring buffer (monitor_cache.h).
// Layout: 8+4*7+8+16+128+32 = 220 bytes.
struct syscall_event {
    u64 timestamp;                       // ns since boot (bpf_ktime_get_ns)
    u32 pid;                             // TGID in host pidns
    u32 ppid;                            // parent TGID
    u32 uid;                             // effective UID
    u32 pidns;                           // PID namespace inode
    u32 mntns;                           // mount namespace inode
    u32 event_type;                      // EVENT_PROCESS|FILE|NETWORK|CAPABILITY
    u32 syscall_id;                      // e.g. SYSCALL_EXECVE, SYSCALL_OPENAT
    s64 retval;                          // syscall return value (only in exit probe)
    char comm[TASK_COMM_LEN];            // process name (bpf_get_current_comm)
    char path[MAX_PATH_LEN];             // PROCESS=executable, FILE=file path, NETWORK=IP:port
    char container_id[CONTAINER_ID_LEN]; // from kubeguard_nsmap lookup
};

// Enforcer: rule key/value for inner maps
struct rule_key {
    u8 path[MAX_PATH_LEN];               // file/executable path
    u8 rule_type;                        // 1=Process, 2=File, 3=Network
    u32 port;                            // network port (0 if N/A)
};

struct rule_value {
    u8 action;                           // 0=allow, 1=block, 2=audit
    u8 flags;                            // bit0=readOnly, bit1=recursive dir match
    u8 _pad[2];
};

// Enforcer: alert event sent via ring buffer
struct alert_event {
    u64 timestamp;
    u32 pidns;
    u32 mntns;
    u32 pid;
    u32 event_type;
    u32 action;
    u8 comm[TASK_COMM_LEN];
    u8 path[MAX_PATH_LEN];
};

// ============================================================
// BPF Maps
// ============================================================

// Monitor: ns -> container_id
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65535);
    __type(key, struct ns_key);
    __type(value, u8[CONTAINER_ID_LEN]);
} kubeguard_nsmap SEC(".maps");

// Monitor: per-CPU batch cache + ring buffer (see monitor_cache.h)
//   kubeguard_monitor_cache  — PERCPU_ARRAY, 16KB per CPU
//   kubeguard_monitor_events — RINGBUF, 16MB, batch-flushed
//   Replaces the old kubeguard_events (PERF_EVENT_ARRAY).

// Enforcer: ring buffer for alert events (block + audit)
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1MB
} kubeguard_alert_events SEC(".maps");

// ============================================================
// Inline Helpers
// ============================================================

static __always_inline void get_ns_key(struct ns_key *key) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    key->pidns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
    key->mntns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
}

static __always_inline u8 *lookup_container_id(void) {
    struct ns_key key;
    get_ns_key(&key);
    return bpf_map_lookup_elem(&kubeguard_nsmap, &key);
}

static __always_inline void get_outer_key(struct outer_key *okey) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    okey->pidns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
    okey->mntns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
}

// submit_alert sends an alert event to the ring buffer.
static __always_inline void submit_alert(void *ctx, const char *path,
                                          u32 event_type, u32 action) {
    struct alert_event *e = bpf_ringbuf_reserve(&kubeguard_alert_events,
                                                 sizeof(struct alert_event), 0);
    if (!e)
        return;

    e->timestamp = bpf_ktime_get_ns();
    e->event_type = event_type;
    e->action = action;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->pidns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
    e->mntns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    e->pid = BPF_CORE_READ(task, pid);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (path) {
        bpf_probe_read_kernel_str(&e->path, sizeof(e->path), path);
    } else {
        e->path[0] = '\0';
    }

    bpf_ringbuf_submit(e, 0);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#endif /* __KUBEGUARD_COMMON_H__ */
