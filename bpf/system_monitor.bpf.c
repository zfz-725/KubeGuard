// SPDX-License-Identifier: GPL-2.0
// KubeGuard - System call monitoring via tracepoints.
//
// Captures process exec, file open, and network connect events
// and sends them to userspace via perf buffer.

#include "common.h"

// ============================================================
// Process Execution: tracepoint/syscalls/sys_enter_execve
// ============================================================

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve_enter(struct trace_event_raw_sys_enter *ctx) {
    struct syscall_event evt = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    evt.timestamp   = bpf_ktime_get_ns();
    evt.pid         = (u32)bpf_get_current_pid_tgid();
    evt.ppid        = BPF_CORE_READ(task, real_parent, tgid);
    evt.uid         = (u32)bpf_get_current_uid_gid();
    evt.event_type  = EVENT_PROCESS;
    evt.syscall_id  = SYSCALL_EXECVE;

    get_ns_key((struct ns_key *)&evt.pidns);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    // Read executable path from first argument
    const char *filename = (const char *)ctx->args[0];
    bpf_core_read_user_str(&evt.path, sizeof(evt.path), filename);

    // Lookup and copy container ID
    u8 *cid = lookup_container_id();
    if (cid)
        __builtin_memcpy(evt.container_id, cid, CONTAINER_ID_LEN);

    bpf_perf_event_output(ctx, &kubeguard_events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}

// ============================================================
// Process Execution: tracepoint/syscalls/sys_exit_execve
// ============================================================

SEC("tracepoint/syscalls/sys_exit_execve")
int trace_execve_exit(struct trace_event_raw_sys_exit *ctx) {
    struct syscall_event evt = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    evt.timestamp   = bpf_ktime_get_ns();
    evt.pid         = (u32)bpf_get_current_pid_tgid();
    evt.ppid        = BPF_CORE_READ(task, real_parent, tgid);
    evt.uid         = (u32)bpf_get_current_uid_gid();
    evt.event_type  = EVENT_PROCESS;
    evt.syscall_id  = SYSCALL_EXECVE;
    evt.retval      = ctx->ret;

    get_ns_key((struct ns_key *)&evt.pidns);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    u8 *cid = lookup_container_id();
    if (cid)
        __builtin_memcpy(evt.container_id, cid, CONTAINER_ID_LEN);

    bpf_perf_event_output(ctx, &kubeguard_events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}

// ============================================================
// File Access: tracepoint/syscalls/sys_enter_openat
// ============================================================

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat_enter(struct trace_event_raw_sys_enter *ctx) {
    struct syscall_event evt = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    evt.timestamp   = bpf_ktime_get_ns();
    evt.pid         = (u32)bpf_get_current_pid_tgid();
    evt.ppid        = BPF_CORE_READ(task, real_parent, tgid);
    evt.uid         = (u32)bpf_get_current_uid_gid();
    evt.event_type  = EVENT_FILE;
    evt.syscall_id  = SYSCALL_OPENAT;

    get_ns_key((struct ns_key *)&evt.pidns);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    // args[1] is the filename for openat (args[0] is dirfd)
    const char *filename = (const char *)ctx->args[1];
    bpf_core_read_user_str(&evt.path, sizeof(evt.path), filename);

    u8 *cid = lookup_container_id();
    if (cid)
        __builtin_memcpy(evt.container_id, cid, CONTAINER_ID_LEN);

    bpf_perf_event_output(ctx, &kubeguard_events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}

// ============================================================
// File Access: tracepoint/syscalls/sys_exit_openat
// ============================================================

SEC("tracepoint/syscalls/sys_exit_openat")
int trace_openat_exit(struct trace_event_raw_sys_exit *ctx) {
    struct syscall_event evt = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    evt.timestamp   = bpf_ktime_get_ns();
    evt.pid         = (u32)bpf_get_current_pid_tgid();
    evt.ppid        = BPF_CORE_READ(task, real_parent, tgid);
    evt.uid         = (u32)bpf_get_current_uid_gid();
    evt.event_type  = EVENT_FILE;
    evt.syscall_id  = SYSCALL_OPENAT;
    evt.retval      = ctx->ret;

    get_ns_key((struct ns_key *)&evt.pidns);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    u8 *cid = lookup_container_id();
    if (cid)
        __builtin_memcpy(evt.container_id, cid, CONTAINER_ID_LEN);

    bpf_perf_event_output(ctx, &kubeguard_events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}

// ============================================================
// Network Connect: tracepoint/syscalls/sys_enter_connect
// ============================================================

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect_enter(struct trace_event_raw_sys_enter *ctx) {
    struct syscall_event evt = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    evt.timestamp   = bpf_ktime_get_ns();
    evt.pid         = (u32)bpf_get_current_pid_tgid();
    evt.ppid        = BPF_CORE_READ(task, real_parent, tgid);
    evt.uid         = (u32)bpf_get_current_uid_gid();
    evt.event_type  = EVENT_NETWORK;
    evt.syscall_id  = SYSCALL_CONNECT;

    get_ns_key((struct ns_key *)&evt.pidns);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    // Read sockaddr (args[1]) to get destination info
    struct sockaddr_in addr = {};
    bpf_core_read_user(&addr, sizeof(addr), (void *)ctx->args[1]);
    u16 port = __builtin_bswap16(addr.sin_port);
    u32 ip = addr.sin_addr.s_addr;
    // Store IP:port as hex string in path
    __builtin_memcpy(&evt.path[0], &ip, 4);
    __builtin_memcpy(&evt.path[4], &port, 2);

    u8 *cid = lookup_container_id();
    if (cid)
        __builtin_memcpy(evt.container_id, cid, CONTAINER_ID_LEN);

    bpf_perf_event_output(ctx, &kubeguard_events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}

// ============================================================
// Network Connect: tracepoint/syscalls/sys_exit_connect
// ============================================================

SEC("tracepoint/syscalls/sys_exit_connect")
int trace_connect_exit(struct trace_event_raw_sys_exit *ctx) {
    struct syscall_event evt = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    evt.timestamp   = bpf_ktime_get_ns();
    evt.pid         = (u32)bpf_get_current_pid_tgid();
    evt.ppid        = BPF_CORE_READ(task, real_parent, tgid);
    evt.uid         = (u32)bpf_get_current_uid_gid();
    evt.event_type  = EVENT_NETWORK;
    evt.syscall_id  = SYSCALL_CONNECT;
    evt.retval      = ctx->ret;

    get_ns_key((struct ns_key *)&evt.pidns);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    u8 *cid = lookup_container_id();
    if (cid)
        __builtin_memcpy(evt.container_id, cid, CONTAINER_ID_LEN);

    bpf_perf_event_output(ctx, &kubeguard_events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}
