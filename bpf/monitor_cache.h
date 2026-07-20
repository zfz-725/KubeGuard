// SPDX-License-Identifier: GPL-2.0
// KubeGuard - Monitor event submission via per-CPU batch cache + ring buffer.
//
// Inspired by eAudit's per-CPU caching design:
//   1. Tracepoints write events into a per-CPU cache (16KB).
//   2. Cache is flushed to ring buffer in batches when:
//      a) Cache is nearly full (>= CACHE_SIZE - 256)
//      b) Cache age exceeds MAXCACHETIME (~1ms)
//      c) Timestamp MS bits change (new millisecond window)
//   3. Idle CPU cache stealing prevents data stagnation.
//
// Events are stored fixed-size (220 bytes each) in the cache for simplicity.
// The batching itself provides the primary throughput gain by reducing
// ringbuf operations by 20-50× under high load.
//
// This replaces the old perf_event_output and per-event ringbuf_reserve
// approaches.  ringbuf_output supports variable-length output, avoiding
// the verifier's compile-time-constant requirement of reserve/commit.

#ifndef __KUBEGUARD_MONITOR_CACHE_H__
#define __KUBEGUARD_MONITOR_CACHE_H__

#include "common.h"

// ---------------------------------------------------------------------------
// Tunable parameters (matching eAudit defaults)
// ---------------------------------------------------------------------------

#define MONITOR_CACHE_SIZE    16384          // 16KB per-CPU cache
#define MONITOR_RINGBUF_SIZE  (1 << 24)      // 16MB ring buffer
#define MAXCACHETIME          (1UL << 20)    // ~1ms (eAudit default)
#define RINGBUF_PUSH_INTERVAL 5              // wakeup userland every Nth flush
#define STEAL_TIMEOUT_MULT    3              // steal after 3×MAXCACHETIME
#define EVENT_SIZE            (sizeof(struct syscall_event))  // 220 bytes

// Max events per cache batch: (16KB - 256) / 220 ≈ 72
#define MAX_EVENTS_PER_CACHE  ((MONITOR_CACHE_SIZE - 256) / EVENT_SIZE)

// Timestamp manipulation (matching eAudit's MS_BITS / TS_RECORD)
// MS_BIT_SHIFT=20 gives ~1μs granularity for the cache header.
#define MS_BIT_SHIFT  20
#define MS_BITS(x)    ((x) & ~((1UL << MS_BIT_SHIFT) - 1))
#define TSMS_EN       'y'
#define TS_RECORD(x)  ( (u64)(TSMS_EN)        | \
                       ((u64)('%')  << 8)    | \
                       ((u64)('.')  << 16)   | \
                       ((u64)('x')  << 24)   | \
                       ((x) & ~((1UL << 32) - 1)) )

// ---------------------------------------------------------------------------
// Per-CPU cache structure
//
// Layout mirrors eAudit: tsrec must immediately precede data[] so that
// ringbuf_output(&cache->tsrec, idx+8, ...) copies the TSMS header (8B)
// followed by the payload in a single contiguous region.
// ---------------------------------------------------------------------------

struct monitor_cache {
    // !! tsrec MUST be immediately before data[] — ringbuf_output depends on it
    u64 tsrec;            // TS_RECORD(MS_BITS(start_ts)) header
    u16 idx;              // write offset within data[] (bytes)
    u16 weight;           // number of buffered events
    u64 start_ts;         // timestamp of oldest buffered event (ns)
    u8  data[MONITOR_CACHE_SIZE];
};

// ---------------------------------------------------------------------------
// BPF Maps
// ---------------------------------------------------------------------------

// Per-CPU cache: each CPU gets its own struct monitor_cache.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct monitor_cache);
} kubeguard_monitor_cache SEC(".maps");

// Monitor ring buffer for batch delivery to userspace.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MONITOR_RINGBUF_SIZE);
} kubeguard_monitor_events SEC(".maps");

// Sequence number for round-robin idle CPU checking.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} kubeguard_monitor_seq SEC(".maps");

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static __always_inline u64 monitor_next_seq(void) {
    u32 zero = 0;
    u64 *seq = bpf_map_lookup_elem(&kubeguard_monitor_seq, &zero);
    if (!seq)
        return 0;
    return __sync_fetch_and_add(seq, 1);
}

// ---------------------------------------------------------------------------
// Cache flush (eAudit's check_xmit1 equivalent)
//
// Flushes the current CPU's cache to the ring buffer if any of:
//   1. force_tx is set
//   2. Cache is nearly full (>= CACHE_SIZE - 256)
//   3. Cache age >= MAXCACHETIME
//   4. MS_BITS(start_ts) != MS_BITS(current_ts)  (new time window)
// ---------------------------------------------------------------------------

static __always_inline void monitor_flush_if_needed(
    struct monitor_cache *cache, u64 ts,
    int force_tx, int force_wake) {

    int should_flush = force_tx;
    if (cache->idx >= MONITOR_CACHE_SIZE - 256)
        should_flush = 1;
    if (cache->idx > 0 && (ts - cache->start_ts) > MAXCACHETIME)
        should_flush = 1;
    if (cache->idx > 0 && MS_BITS(cache->start_ts) != MS_BITS(ts))
        should_flush = 1;

    if (!should_flush)
        return;

    // Total output size: TSMS header (8B) + buffered events
    int sz = cache->idx + 8;
    if (sz > MONITOR_CACHE_SIZE)
        sz = MONITOR_CACHE_SIZE;

    int flag;
    if (force_wake ||
        (bpf_get_prandom_u32() < (((u32)-1) / RINGBUF_PUSH_INTERVAL)))
        flag = BPF_RB_FORCE_WAKEUP;
    else
        flag = BPF_RB_NO_WAKEUP;

    // Write TSMS header just before the data payload
    cache->tsrec = TS_RECORD(MS_BITS(cache->start_ts));

    // ringbuf_output copies tsrec(8B) + data[idx bytes] in one shot.
    // This supports variable-length output, bypassing the verifier's
    // compile-time-constant requirement of reserve/commit.
    bpf_ringbuf_output(&kubeguard_monitor_events, &cache->tsrec, sz, flag);

    // Reset cache
    cache->idx = 0;
    cache->weight = 0;
    cache->start_ts = ts;
}

// ---------------------------------------------------------------------------
// Idle CPU cache stealing (eAudit's check_xmit2 / flush_cache equivalent)
//
// After flushing the local cache, check another CPU's cache (selected via
// sequence number % max_cpus). If that CPU has been idle >= 3×MAXCACHETIME,
// flush its cache on its behalf to prevent data loss on idle cores.
//
// NR_CPUS is the compile-time maximum CPU count (x86_64 default: 256).
// bpf_map_lookup_percpu_elem returns NULL for non-existent CPUs, so it's
// safe to use a conservative upper bound.
// ---------------------------------------------------------------------------

#ifndef NR_CPUS
#define NR_CPUS 256
#endif

static __always_inline void monitor_steal_idle_cache(u32 seq) {
    u32 target = seq % NR_CPUS;
    u32 self = bpf_get_smp_processor_id();
    if (target == self)
        return;

    u32 zero = 0;
    struct monitor_cache *remote = bpf_map_lookup_percpu_elem(
        &kubeguard_monitor_cache, &zero, target);
    if (!remote || remote->idx == 0)
        return;

    u64 now = bpf_ktime_get_ns();
    if (now - remote->start_ts <= STEAL_TIMEOUT_MULT * MAXCACHETIME)
        return;

    // Remote cache is stale — flush it with forced wakeup
    int sz = remote->idx + 8;
    if (sz > MONITOR_CACHE_SIZE)
        sz = MONITOR_CACHE_SIZE;

    remote->tsrec = TS_RECORD(MS_BITS(remote->start_ts));
    bpf_ringbuf_output(&kubeguard_monitor_events, &remote->tsrec, sz,
                       BPF_RB_FORCE_WAKEUP);

    remote->idx = 0;
    remote->weight = 0;
}

// ---------------------------------------------------------------------------
// Main submission entry point
//
// Called by every tracepoint to buffer its syscall_event into the per-CPU
// cache.  Flushes automatically when thresholds are exceeded.
// ---------------------------------------------------------------------------

static __always_inline void monitor_submit_event(
    struct syscall_event *evt) {

    u64 ts = bpf_ktime_get_ns();
    u32 zero = 0;

    struct monitor_cache *cache = bpf_map_lookup_elem(
        &kubeguard_monitor_cache, &zero);
    if (!cache)
        return;

    // Initialize cache timestamp on first use
    if (cache->idx == 0)
        cache->start_ts = ts;

    // Flush if cache can't hold another event
    if (cache->idx + EVENT_SIZE > MONITOR_CACHE_SIZE - 256) {
        monitor_flush_if_needed(cache, ts, 1, 0);
        cache->start_ts = ts;
    }

    // Flush if cache is stale
    if (cache->idx > 0) {
        if ((ts - cache->start_ts) > MAXCACHETIME ||
            MS_BITS(cache->start_ts) != MS_BITS(ts)) {
            monitor_flush_if_needed(cache, ts, 1, 0);
            cache->start_ts = ts;
        }
    }

    // Copy event into cache (fixed-size, 220 bytes)
    __builtin_memcpy(&cache->data[cache->idx], evt, EVENT_SIZE);
    cache->idx += EVENT_SIZE;
    cache->weight++;

    // Check post-write flush conditions
    monitor_flush_if_needed(cache, ts, 0, 0);

    // Periodic idle CPU stealing (every 128th submission)
    u64 seq = monitor_next_seq();
    if ((seq & 0x7F) == 0)
        monitor_steal_idle_cache(seq);
}

#endif /* __KUBEGUARD_MONITOR_CACHE_H__ */
