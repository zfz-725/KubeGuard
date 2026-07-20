# KubeGuard × eAudit 整合执行计划

> **目标**: 将 eAudit 的每 CPU 缓存 + 批量刷新机制整合到 KubeGuard 的监控侧（Monitor），
> 显著提升高负载场景下 syscall 事件采集的吞吐量。

---

## 1. 现状分析

### KubeGuard Monitor 当前架构

```
Tracepoint (内核)                    Go 用户态
┌──────────────┐    perf_event     ┌──────────────┐
│ sys_enter_X  │ ────────────────▶ │ perf.Reader   │
│ sys_exit_X   │    (逐条推送)      │ (逐条读取)     │
└──────────────┘                   └──────────────┘
```

**问题**：每条 syscall 事件都单独推送 perf event，高负载下 context switch
和数据拷贝开销大。eAudit 论文指出此模式下吞吐受限于 ring buffer 竞争。

### eAudit 解决思路

```
Tracepoint (内核)                                      Go 用户态
┌──────────────┐   写每CPU缓存    ┌───────────────┐    ringbuf    ┌──────────┐
│ sys_enter_X  │ ───────────────▶ │ Per-CPU Cache  │ ───────────▶ │ Reader   │
│ sys_exit_X   │                  │ (16KB batch)   │   (批量刷新)  │          │
└──────────────┘                  └───────────────┘              └──────────┘
                                       ▲
                                  ┌────┴────┐
                                  │ 空闲 CPU │  ← 其他 CPU 可"窃取"空闲缓存
                                  │ 的缓存    │     防止数据积压
                                  └─────────┘
```

---

## 2. 整合方案

### 2.1 整体设计

| 模块 | 当前 | 整合后 |
|------|------|--------|
| **Monitor 输出** | `kubeguard_events` (PERF) | `kubeguard_monitor_events` (RINGBUF) |
| **事件推送** | 逐条 `perf_event_output` | 先写 per-CPU 缓存，再批量 `ringbuf_output` |
| **Enforcer 输出** | `kubeguard_alert_events` (RINGBUF, 逐条) | **不变**（告警量低，无需批量） |
| **缓存结构** | 无 | `struct monitor_buf`（参考 eAudit 的 `struct buf`） |
| **刷新策略** | — | 超时 / 缓存满 / 时间戳毫秒变化 |

### 2.2 数据流对比

```
整合前:
  tracepoint → perf_event_output → perf.Reader → Go channel → daemon

整合后:
  tracepoint → 写 per-CPU 缓存 → (批量触发) → ringbuf_output → ringbuf.Reader → Go channel → daemon
```

---

## 3. 实施计划

### 阶段 1: BPF 侧 — Per-CPU 缓存 + 批量刷新

**文件**: `bpf/monitor_cache.h`（新建）、`bpf/system_monitor.bpf.c`（修改）

#### 3.1.1 每 CPU 缓存结构

```c
// bpf/monitor_cache.h

#define MONITOR_CACHE_SIZE  16384  // 16KB, 与 eAudit 一致
#define MONITOR_RINGBUF_SIZE (1 << 24)  // 16MB

// 每 CPU 缓存
struct monitor_cache {
    u64 start_ts;         // 缓存第一条记录的时间戳
    u16 idx;              // 当前写入偏移
    u16 weight;           // 缓存内记录数（用于窃取决策）
    u8  data[MONITOR_CACHE_SIZE];
};

// 每 CPU 缓存 Map
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct monitor_cache);
} kubeguard_monitor_cache SEC(".maps");

// Monitor 专用 Ring Buffer（替代原来的 perf event array）
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MONITOR_RINGBUF_SIZE);
} kubeguard_monitor_events SEC(".maps");
```

#### 3.1.2 刷新策略（参考 eAudit `check_xmit`）

```c
// 刷新条件（三者满足其一即触发）:
//   1. 缓存写入量 >= 阈值 (如 BUFSIZE - 256)
//   2. 缓存停留时间 >= MAXCACHETIME (如 50ms)
//   3. 新记录的时间戳毫秒位 != 缓存首条记录的毫秒位

#define MAXCACHETIME  50  // ms，超时强制刷新
#define RINGBUF_PUSH_INTERVAL 16  // 每 16 次刷新才 wakeup 一次用户态

static __always_inline void monitor_flush_if_needed(
    struct monitor_cache *cache, u64 ts) {

    int force = 0;
    if (cache->idx >= MONITOR_CACHE_SIZE - 256) force = 1;
    if (ts - cache->start_ts > MAXCACHETIME * 1000000) force = 1;
    if (MS_BITS(ts) != MS_BITS(cache->start_ts)) force = 1;

    if (!force) return;

    // 批量推送到 ring buffer
    int sz = cache->idx + 8;  // +8 放 TSMS 记录头
    int flag = (bpf_get_prandom_u32() < (((u32)-1)/RINGBUF_PUSH_INTERVAL))
               ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;

    // ringbuf_output 支持变长（不需要编译时常量）
    events.ringbuf_output(&cache->tsrec, sz, flag);

    // 重置缓存
    cache->idx = 0;
    cache->weight = 0;
    cache->start_ts = ts;
}
```

#### 3.1.3 空闲 CPU 缓存窃取

```c
// 当前 CPU 刷新完自己的缓存后，检查另一个 CPU 是否空闲且有待刷数据
// 如果该 CPU 的缓存已超时 3×MAXCACHETIME，代为刷新
//
// 选择目标 CPU 的算法：用当前序列号 % num_cpus，轮转检查

static __always_inline void monitor_steal_idle_cache(u32 seq) {
    u32 nr_cpus = bpf_num_possible_cpus();
    u32 target = seq % nr_cpus;
    if (target == bpf_get_smp_processor_id()) return;

    struct monitor_cache *remote = bpf_map_lookup_percpu_elem(
        &kubeguard_monitor_cache, &zero, target);
    if (!remote || remote->idx == 0) return;

    u64 now = bpf_ktime_get_ns();
    if (now - remote->start_ts <= 3 * MAXCACHETIME * 1000000) return;

    // 强制刷新远程缓存
    int sz = remote->idx + 8;
    events.ringbuf_output(&remote->tsrec, sz, BPF_RB_FORCE_WAKEUP);
    remote->idx = 0;
    remote->weight = 0;
}
```

#### 3.1.4 变长记录编码

```c
// 紧凑编码：每个 syscall 事件不预留最大空间，按实际长度写入
// 格式: [1B len_low][1B len_high?][variable data...]
//
// syscall_event 本身已经是固定结构 (221 bytes)，变长编码主要
// 体现在路径缓冲区：短路径不占满 128 字节

static __always_inline u16 monitor_encode_event(
    struct monitor_cache *cache,
    struct syscall_event *evt) {

    u16 start = cache->idx;
    u16 evt_size = sizeof(*evt);

    // 路径裁剪：只写实际长度
    u16 path_len = 0;
    for (int i = 0; i < sizeof(evt->path); i++) {
        if (evt->path[i] == '\0') { path_len = i; break; }
    }
    u16 actual_size = evt_size - sizeof(evt->path) + path_len + 1;

    // 写入长度前缀 + 紧凑数据
    cache->data[cache->idx++] = actual_size & 0xFF;
    if (actual_size > 255) {
        cache->data[cache->idx++] = (actual_size >> 8) & 0xFF;
    }
    // 拷贝数据（不含尾部未使用的 path 空间）
    bpf_probe_read_kernel(&cache->data[cache->idx], actual_size, evt);
    cache->idx += actual_size;
    cache->weight++;

    return cache->idx - start;
}
```

#### 3.1.5 修改现有 tracepoint 函数

```c
// 原来:
//   struct syscall_event evt = {};
//   fill_event(&evt, ...);
//   bpf_perf_event_output(ctx, &kubeguard_events, ...);

// 改为:
//   struct syscall_event evt = {};
//   fill_event(&evt, ...);
//   u32 zero = 0;
//   struct monitor_cache *cache = bpf_map_lookup_elem(
//       &kubeguard_monitor_cache, &zero);
//   if (cache) {
//       monitor_encode_event(cache, &evt);
//       monitor_flush_if_needed(cache, bpf_ktime_get_ns());
//   }
```

### 阶段 2: BPF 侧 — 移除 Perf Buffer

**文件**: `bpf/common.h`

| 操作 | 说明 |
|------|------|
| 删除 `kubeguard_events` (PERF) | 不再需要 perf event array |
| 保留 `kubeguard_nsmap` | 不变 |
| 新增 `kubeguard_monitor_cache` (PERCPU_ARRAY) | 每 CPU 缓存 |
| 新增 `kubeguard_monitor_events` (RINGBUF) | Monitor 输出通道 |

**与 Enforcer ring buffer 区分**:
| Map | 用途 | 刷新方式 |
|-----|------|---------|
| `kubeguard_alert_events` | Enforcer 告警 | 逐条 `ringbuf_reserve/submit` |
| `kubeguard_monitor_events` | Monitor 事件 | 批量 `ringbuf_output` |

### 阶段 3: Go 侧 — Ring Buffer Reader 替换 Perf Reader

**文件**: `pkg/monitor/monitor.go`

```go
// 原来:
//   perfReader *perf.Reader

// 改为:
//   ringbufReader *ringbuf.Reader   // 从 kubeguard_monitor_events 读取

func (m *SystemMonitor) Init() error {
    // ... 加载 BPF ...
    
    // 替换: perf.NewReader → ringbuf.NewReader
    rdr, err := ringbuf.NewReader(objs.KubeguardMonitorEvents)
    if err != nil {
        return fmt.Errorf("creating ringbuf reader: %w", err)
    }
    m.ringbufReader = rdr
    go m.readMonitorEvents()  // 批量解析变长记录
}

func (m *SystemMonitor) readMonitorEvents() {
    for {
        record, err := m.ringbufReader.Read()
        if err != nil { return }
        // 解析批量缓存中的多条变长记录
        m.parseBatch(record.RawSample)
    }
}
```

### 阶段 4: Go 侧 — 批量解析

**文件**: `pkg/monitor/event_parser.go`（修改）

```go
// parseBatch 解析从 ring buffer 读取的一个批次（含多条变长记录）
func (m *SystemMonitor) parseBatch(data []byte) {
    offset := 8  // 跳过 TSMS 记录头 (8 bytes)
    for offset < len(data) {
        // 读取长度前缀
        recLen := int(data[offset])
        offset++
        if recLen == 0 {
            recLen = int(data[offset-1]) | (int(data[offset]) << 8)
            offset++
        }
        if offset + recLen > len(data) { break }

        // 解析 syscall_event
        evt := m.parseEvent(data[offset : offset+recLen])
        if evt != nil {
            m.eventCh <- evt
        }
        offset += recLen
    }
}
```

### 阶段 5: 配置与调优

**文件**: `pkg/monitor/config.go`（新建）

```go
type MonitorConfig struct {
    CacheSize       int    // 每 CPU 缓存大小 (默认 16384)
    MaxCacheTimeMs  int    // 最大缓存时间 ms (默认 50)
    WakeupInterval  int    // ringbuf wakeup 间隔 (默认 16)
    EnableStealing  bool   // 启用空闲 CPU 窃取 (默认 true)
    StealTimeoutMs  int    // 窃取超时 ms (默认 150)
}
```

### 阶段 6: eBPF 编译兼容性

| 注意事项 | 说明 |
|---------|------|
| `ringbuf_output` vs `reserve/commit` | `ringbuf_output` 绕过编译时常量限制，支持变长 |
| 验证器兼容 | 缓存大小 16KB 以内已验证器友好；`ringbuf_output` 大小上限需 < 缓存大小 - 128 |
| `bpf_map_lookup_percpu_elem` | 用于空闲 CPU 窃取，需内核 >= 5.4 |
| BCC → cilium/ebpf | eAudit 使用 BCC，KubeGuard 使用 cilium/ebpf；助记符和 API 略有不同，需适配 |

---

## 4. 文件变更清单

| 文件 | 操作 | 说明 |
|------|------|------|
| `bpf/monitor_cache.h` | **新建** | Per-CPU 缓存结构、刷新逻辑、窃取逻辑、变长编码 |
| `bpf/common.h` | 修改 | 删除 `kubeguard_events` (PERF)，新增 `kubeguard_monitor_events` (RINGBUF) + `kubeguard_monitor_cache` (PERCPU_ARRAY) |
| `bpf/system_monitor.bpf.c` | 修改 | 所有 tracepoint 函数改为写缓存 + 批量刷新 |
| `pkg/monitor/monitor.go` | 修改 | `perf.Reader` → `ringbuf.Reader`，`Init()` 和 `Close()` 调整 |
| `pkg/monitor/event_parser.go` | 修改 | 新增 `parseBatch()` 批量解析变长记录 |
| `pkg/monitor/config.go` | **新建** | 缓存相关可调参数 |
| `pkg/monitor/gen.go` | 不变 | `//go:generate bpf2go` 自动适配新 Map |

---

## 5. 预期收益

| 指标 | 当前 | 整合后 |
|------|------|--------|
| 每 syscall 推送次数 | 1 次 perf event | ~1/20~1/50 次 ringbuf 推送 |
| Ring buffer 竞争 | 每核每次 syscall 竞争 | 仅批量刷新时竞争 |
| 数据丢失风险 | 低（perf 有 watermark） | 更低（缓存满才丢，概率更小） |
| 吞吐量（rdwr benchmark） | 基准 | 预期 **2~5× 提升** |
| CPU 开销 | 每秒数万次 `perf_event_output` | 大幅降低 syscall → 内核态切换 |

---

## 6. 不整合的部分

| eAudit 特性 | 整合？ | 理由 |
|------------|--------|------|
| Per-CPU 缓存 + 批量刷新 | ✅ 是 | 核心创新，直接提升 Monitor 吞吐 |
| 空闲 CPU 窃取 | ✅ 是 | 防止数据积压，eAudit 论文验证有效 |
| 变长记录编码 | ✅ 是 | 减少内存浪费，提高缓存利用率 |
| 密码学签名 (WinSeal) | ❌ 否 | KubeGuard 面向 K8s，日志由外部采集 |
| Gap-filling (Improv) | ❌ 否 | KubeGuard 已有 container_id 映射，不需要 /proc 查询 |
| BCC 框架 | ❌ 否 | KubeGuard 已选用 cilium/ebpf |

---

## 7. 里程碑

| 里程碑 | 验收标准 |
|--------|----------|
| M1: BPF 缓存 | `system_monitor.bpf.c` 编译通过，验证器不报错 |
| M2: 批量刷新 | 在内核中看到缓存满触发 ringbuf 刷新 |
| M3: Go Reader | `ringbuf.Reader` 成功读取批量数据并解析 |
| M4: E2E | kind 集群上 DaemonSet 正常工作，事件不丢失 |
| M5: 性能对比 | rdwr/shbm benchmark 对比整合前后的吞吐量 |

---

## 8. 时间估算

| 阶段 | 内容 | 预估 |
|------|------|------|
| 阶段 1 | BPF 缓存 + 批量刷新 + 变长编码 | 2 天 |
| 阶段 2 | BPF 清理 perf buffer | 0.5 天 |
| 阶段 3 | Go ringbuf reader | 0.5 天 |
| 阶段 4 | Go 批量解析 | 0.5 天 |
| 阶段 5 | 配置与调优 | 0.5 天 |
| 阶段 6 | 验证器兼容调试 | 1 天 |
| **合计** | | **5 天** |
