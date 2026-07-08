# KubeGuard — 精简版 KubeArmor 执行计划

> **目标**: 从零实现一个精简的 Kubernetes 运行时安全工具，仅保留 **K8s Pod 发现 + eBPF 监控 + BPF LSM 拦截** 核心链路。

---

## 1. 原始 KubeArmor 架构分析

KubeArmor 完整架构包含以下核心组件：

```
┌──────────────────────────────────────────────────────────────────┐
│                       KubeArmor Daemon                            │
│                                                                    │
│  ┌─────────┐  ┌────────────────┐  ┌──────────┐  ┌─────────────┐ │
│  │  Core   │──│ SystemMonitor  │──│  Feeder  │──│  gRPC       │ │
│  │ (编排)  │  │ (eBPF 监控)    │  │ (日志流) │  │  Server     │ │
│  └────┬────┘  └───────┬────────┘  └──────────┘  └─────────────┘ │
│       │               │                                           │
│  ┌────┴────────┐  ┌───┴──────────┐  ┌─────────────────┐         │
│  │ K8s Pod     │  │ tracepoints  │  │ BPF LSM         │         │
│  │ Watcher     │  │ + kprobes    │  │ (enforcer.bpf)  │         │
│  │ + Policy    │  │ (system_     │  │ 拦截系统调用    │         │
│  │ CRD Watch   │  │  monitor.bpf)│  │                 │         │
│  └─────────────┘  └──────────────┘  └─────────────────┘         │
│                                                                    │
│  ┌─────────────┐  ┌──────────────────┐  ┌────────────────────┐  │
│  │ AppArmor    │  │ SELinux          │  │ NetworkPolicy      │  │
│  │ Enforcer    │  │ Enforcer         │  │ Enforcer           │  │
│  └─────────────┘  └──────────────────┘  └────────────────────┘  │
│                                                                    │
│  ┌─────────────┐  ┌──────────────────┐  ┌────────────────────┐  │
│  │ USB Device  │  │ KVM Agent        │  │ State Agent        │  │
│  │ Handler     │  │ (VM 支持)        │  │ (状态上报)         │  │
│  └─────────────┘  └──────────────────┘  └────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
```

### 核心数据流（更新：环形缓冲区审计）

```mermaid
flowchart LR
    A[K8s API Server] -->|Watch Pod/Policy| B[Core Daemon]
    B -->|mergeRules → ApplyRules| C[eBPF Maps]
    D[Container Syscall] -->|Tracepoints| E[system_monitor.bpf]
    E -->|perf_event| F[Monitor Go 模块]
    F -->|解析事件| G[Feeder/Logger]
    D -->|LSM Hooks| H[enforcer.bpf]
    H -->|查询规则 Map| C
    H -->|允许/拒绝| D
    H -->|ringbuf 告警| I[Enforcer Go 模块]
    I -->|Alert 事件| G
```

> **关键变更**：Enforcer 使用 `BPF_MAP_TYPE_RINGBUF` 独立输出告警（Block + Audit），
> Monitor 使用 `BPF_MAP_TYPE_PERF_EVENT_ARRAY` 输出 syscall 监控事件。
> 两条通道分离，架构与 KubeArmor 一致。

---

## 2. 精简版目标架构

保留核心链路：**K8s Pod 发现 → Policy 下发到 eBPF Map → eBPF 监控 + 拦截 → 日志输出**

```
┌──────────────────────────────────────────────────────────┐
│                   KubeGuard Daemon                        │
│                                                           │
│  ┌──────────────┐   ┌──────────────────────────────────┐ │
│  │  K8s Client  │   │       SystemMonitor               │ │
│  │              │   │                                    │ │
│  │ • Pod Watch  │──▶│  ┌──────────────────────────────┐ │ │
│  │ • Policy     │   │  │ system_monitor.bpf.c         │ │ │
│  │   CRD Watch  │   │  │                              │ │ │
│  └──────────────┘   │  │ tracepoints:                 │ │ │
│                      │  │  • sched_process_exec        │─│─│─▶ stdout
│  ┌──────────────┐   │  │  • sys_enter_openat          │ │ │  (JSON)
│  │ Policy Mgr   │   │  │  • sys_enter_connect          │ │ │
│  │              │   │  │  • sys_exit_*                 │ │ │
│  │ • 规则解析   │──▶│  │  → perf_event 上报到用户态   │ │ │
│  │ • Map 写入   │   │  └──────────────────────────────┘ │ │
│  └──────────────┘   │                                    │ │
│                      │  ┌──────────────────────────────┐ │ │
│                      │  │ enforcer.bpf.c               │ │ │
│                      │  │                              │ │ │
│                      │  │ LSM hooks:                   │ │ │
│                      │  │  • bprm_check_security       │ │ │
│                      │  │  • file_open                 │ │ │
│                      │  │  • socket_connect            │ │ │
│                      │  │  → 查询 BPF Map 决定拦截     │ │ │
│                      │  └──────────────────────────────┘ │ │
│                      └──────────────────────────────────┘ │
└──────────────────────────────────────────────────────────┘
```

---

## 3. 实施计划

### 阶段 1: 项目骨架搭建

**目标**: 创建项目结构、基础模块、构建系统

| # | 任务 | 文件 | 说明 |
|---|------|------|------|
| 1.1 | 初始化项目 | `go.mod`, `Makefile`, `Dockerfile` | Go module: `github.com/kubeguard/kubeguard`；Makefile 支持 `make build`, `make bpf`, `make docker` |
| 1.2 | 核心类型定义 | `pkg/types/types.go` | `Container`, `Pod`, `NsKey`, `SecurityPolicy`, `SyscallEvent`, `MatchRule` 等 |
| 1.3 | 日志模块 | `pkg/log/log.go` | 结构化 JSON 日志输出到 stdout |
| 1.4 | 入口文件 | `cmd/kubeguard/main.go` | 命令行入口，参数解析，信号处理 |

**目录布局**:

```
KubeGuard/
├── Makefile
├── go.mod / go.sum
├── Dockerfile
├── README.md
├── cmd/
│   └── kubeguard/
│       └── main.go
├── bpf/
│   ├── common.h
│   ├── system_monitor.bpf.c
│   └── enforcer.bpf.c
├── pkg/
│   ├── api/
│   │   └── v1alpha1/
│   │       ├── groupversion_info.go                  # kubebuilder: scheme 注册
│   │       ├── kubeguardpolicy_types.go              # kubebuilder: KubeGuardPolicy CRD 类型
│   │       ├── kubeguardclusterpolicy_types.go       # kubebuilder: KubeGuardClusterPolicy CRD 类型
│   │       └── zz_generated.deepcopy.go              # kubebuilder 生成
│   ├── types/
│   │   └── types.go
│   ├── log/
│   │   └── log.go
│   ├── monitor/
│   │   ├── monitor.go           # SystemMonitor
│   │   ├── bpf_loader.go        # BPF 加载
│   │   └── event_parser.go      # 事件解析
│   ├── enforcer/
│   │   ├── enforcer.go          # BPF LSM 执行器
│   │   └── rules.go             # 规则处理
│   ├── k8s/
│   │   ├── client.go            # K8s client
│   │   ├── pod_watcher.go       # Pod 监听
│   │   └── policy_watcher.go    # Policy CRD 监听
│   └── core/
│       ├── daemon.go            # 主守护进程
│       └── policy.go            # 策略解析 & 下发
└── deploy/
    ├── crd/
    │   ├── kubeguardpolicy.yaml         # kubebuilder 生成
    │   └── kubeguardclusterpolicy.yaml  # kubebuilder 生成
    ├── daemonset.yaml
    ├── rbac.yaml
    └── example-policy.yaml
```

---

### 阶段 2: eBPF 程序开发（最核心）

**目标**: 编写两个 eBPF 程序：系统调用监控 + BPF LSM 拦截

| # | 任务 | 文件 | 说明 |
|---|------|------|------|
| 2.1 | BPF 公共头文件 | `bpf/common.h` | 数据结构定义、Map 定义、辅助宏 |
| 2.2 | 系统监控 BPF 程序 | `bpf/system_monitor.bpf.c` | 挂载 tracepoints 捕获进程/文件/网络事件 |
| 2.3 | BPF LSM 拦截程序 | `bpf/enforcer.bpf.c` | LSM hooks 查询规则 Map 决定 allow/deny |
| 2.4 | bpf2go 代码生成 | `pkg/monitor/bpf_bindings.go` | `//go:generate bpf2go` 自动生成 Go binding |

#### BPF Map 设计（更新：环形缓冲区告警）

```c
// ====== Monitor Maps ======

// 容器 namespace → container_id 映射
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65535);
    __type(key, struct ns_key);
    __type(value, u8[32]);           // container_id (精简为 32 字节)
} kubeguard_nsmap SEC(".maps");

// 事件 perf buffer (Monitor 侧专属)
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} kubeguard_events SEC(".maps");

// 系统调用事件结构 (221 bytes)
struct syscall_event {
    u64 timestamp;
    u32 pid, ppid, uid;
    u32 pidns, mntns;
    u32 event_type, syscall_id;
    s64 retval;
    char comm[16];
    char path[128];         // 精简以适应 BPF 栈限制
    char container_id[32];
    u8  audit;
};

// ====== Enforcer Maps ======

// 容器 → 规则映射: Hash-of-Maps
// outer_key {pidns, mntns} → inner_map → rule_key → rule_value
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

struct rule_key {
    u8  path[128];
    u8  rule_type;   // 1=Process, 2=File, 3=Network
    u8  _pad[3];
    u32 port;
};

struct rule_value {
    u8 action;   // 0=Allow, 1=Block, 2=Audit
    u8 flags;    // bit0=readOnly, bit1=recursive
    u8 _pad[2];
};

// ====== Enforcer: 环形缓冲区告警 ======

// 环形缓冲区: Enforcer 独立告警通道 (与 KubeArmor 一致)
// 优点: 不需要 CPU 上下文 (perf 需要), 可从 LSM 钩子直接提交
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1MB
} kubeguard_alert_events SEC(".maps");

// 告警事件结构 (~144 bytes, 紧凑)
struct alert_event {
    u64 timestamp;
    u32 pidns, mntns;
    u32 pid;
    u32 event_type;   // 1=Process, 2=File, 3=Network
    u32 action;        // 1=Block, 2=Audit
    u8  comm[16];
    u8  path[128];     // 被拦截/审计的路径
};

// submit_alert(): 从任意 LSM 钩子向 ringbuf 提交告警
static __always_inline void submit_alert(void *ctx, const char *path,
                                          u32 event_type, u32 action) {
    struct alert_event *e = bpf_ringbuf_reserve(
        &kubeguard_alert_events, sizeof(struct alert_event), 0);
    if (!e) return;
    e->timestamp = bpf_ktime_get_ns();
    e->event_type = event_type;
    e->action = action;
    // 从 task_struct 填充 pidns/mntns/pid/comm
    if (path) bpf_probe_read_kernel_str(&e->path, sizeof(e->path), path);
    bpf_ringbuf_submit(e, 0);
}
```

#### eBPF 监控点覆盖

| 类别 | Tracepoint / Kprobe | 捕获信息 |
|------|-------------------|----------|
| 进程 | `tracepoint/syscalls/sys_enter_execve` / `sys_exit_execve` | 可执行文件路径、参数 |
| 进程 | `tracepoint/sched/sched_process_exit` | 进程退出 |
| 文件 | `tracepoint/syscalls/sys_enter_openat` / `sys_exit_openat` | 文件路径、fd |
| 文件 | `tracepoint/syscalls/sys_enter_unlink` | 删除的文件路径 |
| 网络 | `tracepoint/syscalls/sys_enter_connect` / `sys_exit_connect` | 目标地址、端口 |
| 网络 | `tracepoint/syscalls/sys_enter_accept` | 接受连接 |

#### LSM Hooks 覆盖

| LSM Hook | 拦截目标 | 路径解析 | 备注 |
|----------|---------|---------|------|
| `lsm/bprm_check_security` | 进程执行 | `bprm->filename` (完整路径) ✅ | 内核直接提供 |
| `lsm/file_permission` | 文件读写 | `d_name.name` 指针 (短名称) | 替换 `file_open`，更可靠触发 |
| `lsm/socket_connect` | 网络连接 | 端口号 | — |
| `lsm/socket_bind` | 端口绑定 | 端口号 | — |
| `lsm/socket_listen` | 入站监听 | 端口号 | — |

> **技术说明**：
> - `file_permission` 替换 `file_open`：部分内核上 `file_open` 未被正确调用
> - `d_name.name` 替换 `d_iname`：`d_iname` 是内联数组，`BPF_CORE_READ` 返回的指针不可直接传递给 `bpf_probe_read_kernel_str`
> - `prepend_path` 全路径解析被移除：需要 4KB 每 CPU 缓冲区，BPF 验证器拒绝动态偏移访问

---

### 阶段 3: Go 用户态 — Monitor 模块

**目标**: 加载 eBPF 程序，接收并解析告警事件

| # | 任务 | 文件 | 说明 |
|---|------|------|------|
| 3.1 | 定义 SystemMonitor 结构体 | `pkg/monitor/monitor.go` | 持有 BPF objects、perf reader、容器映射等 |
| 3.2 | BPF 程序加载 | `pkg/monitor/bpf_loader.go` | `bpf2go` 编译的 Go struct 直接加载；附加 tracepoints |
| 3.3 | Perf 事件读取 | `pkg/monitor/monitor.go` → `runEventLoop()` | 从 perf buffer 读取 `syscall_event`，放入 channel |
| 3.4 | 事件解析 | `pkg/monitor/event_parser.go` | 二进制 → `SyscallEvent` 结构体，填充容器信息 |
| 3.5 | Namespace 映射更新 | `pkg/monitor/monitor.go` → `RegisterContainer()` | 容器创建/销毁时更新 `kubeguard_nsmap` BPF Map |
| 3.6 | 日志输出 | `pkg/monitor/monitor.go` | JSON 格式输出到 stdout |

**核心数据结构**:

```go
// SystemMonitor 结构
type SystemMonitor struct {
    objs        systemMonitorObjects  // bpf2go 生成
    links       []link.Link           // tracepoint links
    perfReader  *perf.Reader          // perf event reader
    nsMap       *ebpf.Map             // ns → container_id

    containers  map[string]*Container // containerID → Container
    mu          sync.RWMutex

    eventCh     chan *SyscallEvent
    stopCh      chan struct{}
}
```

---

### 阶段 4: K8s 集成 + Policy 引擎

**目标**: 连接 K8s API，监听 Pod 和 Policy，解析规则并注入 eBPF Map

| # | 任务 | 文件 | 说明 |
|---|------|------|------|
| 4.1 | kubebuilder 初始化 | 见下方命令 | 生成 PROJECT、Makefile、config/crd 等 scaffold |
| 4.2 | 生成 NS 级 CRD | 见下方命令 | 生成 `api/v1alpha1/kubeguardpolicy_types.go` |
| 4.3 | 生成 Cluster 级 CRD | 见下方命令 | 生成 `api/v1alpha1/kubeguardclusterpolicy_types.go` |
| 4.4 | 填充 CRD Spec 字段 | 手动编辑 `*_types.go` | ProcessType、FileType、NetworkType、ActionType |
| 4.5 | 生成 CRD YAML | `make manifests` | 输出到 `config/crd/bases/` |
| 4.6 | 删除 Controller 代码 | 删除 `internal/controller/` | 不需要 Reconciler，用现有 informer 替代 |
| 4.7 | K8s Watcher 改造 | `pkg/k8s/client.go` | 将 ConfigMap Watcher 改为 CRD Watcher（用 kubebuilder 生成的类型） |
| 4.8 | 策略解析 & 下发 | `pkg/core/policy.go` | 将 CRD 对象转为内部规则 → 写入 BPF Map |

**kubebuilder 命令（精确版）**：

```bash
# 1. 初始化（覆盖 go.mod，稍后恢复自定义部分）
kubebuilder init --domain kubeguard.io --repo github.com/kubeguard/kubeguard \
                 --project-name kubeguard --skip-go-version-check

# 2. 生成 NS 级 CRD: KubeGuardPolicy
kubebuilder create api --group security --version v1alpha1 \
                       --kind KubeGuardPolicy --namespaced true \
                       --resource true --controller false

# 3. 生成 Cluster 级 CRD: KubeGuardClusterPolicy
kubebuilder create api --group security --version v1alpha1 \
                       --kind KubeGuardClusterPolicy --namespaced false \
                       --resource true --controller false

# 4. 生成 CRD YAML
make manifests
# 输出: config/crd/bases/security.kubeguard.io_kubeguardpolicies.yaml
#       config/crd/bases/security.kubeguard.io_kubeguardclusterpolicies.yaml

# 5. 移动到 deploy/
cp config/crd/bases/*.yaml deploy/crd/
```

> **注意**：`--controller false` 跳过生成 Reconciler（不需要 controller-runtime manager）。
> 策略 Watcher 沿用现有的 `client-go` Informer，只需将目标从 ConfigMap 换为 CRD 类型。

**CRD 设计** (双 CRD 模式，参考 KubeArmorController):

**KubeGuardPolicy** (namespace 级):
```yaml
apiVersion: security.kubeguard.io/v1alpha1
kind: KubeGuardPolicy
metadata:
  name: block-untrusted-exec
  namespace: production
spec:
  selector:
    matchLabels:
      app: payment
  process:
    matchPaths:
      - path: /usr/bin/curl
        action: Block
      - path: /usr/bin/wget
        action: Block
  file:
    matchPaths:
      - path: /etc/shadow
        readOnly: true
      - path: /etc/passwd
        action: Audit
    matchDirectories:
      - path: /etc/
        recursive: true
        action: Block
  network:
    matchProtocols:
      - protocol: TCP
        port: 443
        action: Allow
      - protocol: TCP
        port: 80
        action: Audit
```

**KubeGuardClusterPolicy** (集群级, non-namespaced):
```yaml
apiVersion: security.kubeguard.io/v1alpha1
kind: KubeGuardClusterPolicy
metadata:
  name: baseline-block-shells
spec:
  selector:
    matchExpressions:
      - key: namespace
        operator: In
        values: [production, staging]
  process:
    matchPaths:
      - path: /bin/bash
        action: Block
      - path: /bin/sh
        action: Block
```

**对应 Go 类型** (`pkg/api/v1alpha1/kubeguardpolicy_types.go` — kubebuilder 生成):

```go
// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=kgp
// +kubebuilder:subresource:status
type KubeGuardPolicy struct {
    metav1.TypeMeta   `json:",inline"`
    metav1.ObjectMeta `json:"metadata,omitempty"`
    Spec   KubeGuardPolicySpec   `json:"spec,omitempty"`
    Status KubeGuardPolicyStatus `json:"status,omitempty"`
}

type KubeGuardPolicySpec struct {
    Selector SelectorType `json:"selector,omitempty"`
    Process  ProcessType  `json:"process,omitempty"`
    File     FileType     `json:"file,omitempty"`
    Network  NetworkType  `json:"network,omitempty"`
    // +kubebuilder:validation:Enum=Allow;Audit;Block
    Action   ActionType   `json:"action,omitempty"`
    // +kubebuilder:validation:Minimum=1;Maximum=10
    Severity int          `json:"severity,omitempty"`
    Tags     []string     `json:"tags,omitempty"`
    Message  string       `json:"message,omitempty"`
}

// KubeGuardClusterPolicy — kubebuilder flags:
// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=kgcp,scope="Cluster"
type KubeGuardClusterPolicy struct { ... }
```

**K8s 集成方式**：不使用 controller-runtime Manager。Daemon 启动后：
1. `k8s.Client` 持有 typed `kubernetes.Clientset`（Pod Watch）+ Scheme 注册（CRD 反序列化）
2. Pod Watcher 用 `SharedInformerFactory.Core().V1().Pods().Informer()`
3. CRD Watcher 用 `SharedInformerFactory` 扩展：注册 CRD AddToScheme 后，使用 `cache.NewInformer` 或 `unstructured` list/watch
   - 或者：直接用 `k8s.io/apimachinery` 的 `unstructured.Unstructured` 结合 GVR（适用于不生成 typed client 的情况）

```go
// cmd/kubeguard/main.go — 启动流程
d, _ := core.NewDaemon(cfg)
d.Start()  // 内部: Monitor.Init() + K8s.Init() + 启动 Watcher goroutines
```

#### 策略作用域设计：Namespace 级 + 集群级

策略分为两种 CRD：

| CRD | 作用域 | 说明 |
|-----|--------|------|
| `KubeGuardPolicy` | **Namespace 级** | 只在当前 namespace 内的 Pod 上生效 |
| `KubeGuardClusterPolicy` | **集群级** | 对所有 namespace 的 Pod 生效（全局安全基线） |

**优先级规则**：
1. Namespace 级策略优先级高于集群级策略（更精细的控制覆盖全局规则）
2. 同一级别内，最后更新的策略生效
3. 当有多个 Namespace 级策略匹配同一个 Pod 时，**规则并集**生效（所有 policy 的规则合并）

**策略合并流程**（关键设计变更）：

多个策略的规则必须在一次 `ApplyRules` 调用中合并写入，因为 Hash-of-Maps 的 `Put` 会**替换**而非追加 inner map。

```go
func (d *Daemon) applyPolicies(c *types.Container) {
    var process, file, network types.RuleSet
    // 1. 收集所有集群级 + NS 级策略
    for _, rec := range allMatchingPolicies {
        mergeRules(&process, &file, &network, rec.spec)
    }
    // 2. 一次性写入 BPF Map (避免覆盖)
    d.enforcer.ApplyRules(c.ContainerID, &process, &file, &network)
}
```

> **注意**：如果对同一容器调用多次 `ApplyRules`，后一次会覆盖前一次的 inner map。

**策略匹配流程**：

```mermaid
flowchart TD
    A[Pod 创建/更新] --> B{匹配 KubeGuardClusterPolicy?}
    B -->|是| C[收集集群级规则]
    B -->|否| D[无集群规则]
    C --> E{匹配 KubeGuardPolicy?<br/>同 namespace}
    D --> E
    E -->|是| F[合并集群级 + NS级规则]
    E -->|否| G[仅集群级规则/无规则]
    F --> H[写入 BPF Map]
    G --> H
    H --> I[eBPF 开始对该 Pod 生效]
```

**一个 Pod 的生效策略示例**：

```
Pod: default/nginx-abc123
  ├── KubeGuardClusterPolicy: "baseline-block-shells"     ← 全局规则
  │     deny /bin/bash, /bin/sh
  │
  └── KubeGuardPolicy (default): "nginx-file-protect"     ← NS 级规则
        readOnly /etc/nginx/nginx.conf
        audit    /etc/passwd

最终生效规则:
  deny    /bin/bash, /bin/sh        (来自 cluster policy)
  readOnly /etc/nginx/nginx.conf    (来自 ns policy)
  audit   /etc/passwd               (来自 ns policy)
```

**主守护进程初始化流程**:

```go
func (d *Daemon) Run() error {
    // 1. 初始化 K8s client
    d.k8sClient = k8s.NewClient()
    
    // 2. 初始化 SystemMonitor (加载 BPF 程序)
    d.monitor = monitor.NewSystemMonitor()
    if err := d.monitor.Init(); err != nil {
        return err
    }
    
    // 3. 初始化 BPF Enforcer
    d.enforcer = enforcer.NewEnforcer(d.monitor)
    if err := d.enforcer.Init(); err != nil {
        return err
    }
    
    // 4. 启动 K8s Pod Watcher
    d.k8sClient.WatchPods(d.onPodUpdate)
    
    // 5. 启动 Policy Watcher
    d.k8sClient.WatchPolicies(d.onPolicyUpdate)
    
    // 6. 启动事件处理循环
    go d.monitor.RunEventLoop(d.onEvent)
    
    // 7. 等待信号
    <-d.stopCh
    return d.shutdown()
}
```

---

### 阶段 5: 部署与测试

**目标**: 容器化部署到 K8s 集群，验证端到端功能

| # | 任务 | 文件 | 说明 |
|---|------|------|------|
| 5.1 | Dockerfile | `Dockerfile` | 多阶段构建：编译 BPF + Go，生成最小镜像 |
| 5.2 | DaemonSet | `deploy/daemonset.yaml` | privileged、hostPID、hostNetwork、挂载 bpffs 和 /proc |
| 5.3 | CRD 部署 | `deploy/crd/` (从 `config/crd/bases/` 拷贝) | kubebuilder `make manifests` 生成，包含完整 OpenAPI schema validation |
| 5.4 | RBAC | `deploy/rbac.yaml` | ServiceAccount + ClusterRole (pod/get/list/watch + CRD 操作) |
| 5.5 | 示例策略 | `deploy/example-policy.yaml` | 多种场景的示例策略 |
| 5.6 | E2E 测试 | `test/e2e/` | 在 minikube/kind 上验证：进程拦截、文件保护、网络限制 |

**Dockerfile 关键**:

```dockerfile
FROM golang:1.22 AS builder
RUN apt-get update && apt-get install -y clang llvm libbpf-dev
COPY . /src
WORKDIR /src
RUN go generate ./...
RUN make build

FROM ubuntu:22.04
COPY --from=builder /src/bin/kubeguard /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/kubeguard"]
```

**DaemonSet 关键**:

```yaml
spec:
  template:
    spec:
      hostPID: true
      hostNetwork: true
      containers:
      - name: kubeguard
        image: kubeguard:latest
        securityContext:
          privileged: true
        volumeMounts:
        - name: bpffs
          mountPath: /sys/fs/bpf
        - name: proc
          mountPath: /host-proc
          readOnly: true
      volumes:
      - name: bpffs
        hostPath:
          path: /sys/fs/bpf
      - name: proc
        hostPath:
          path: /proc
```

---

## 4. 关键技术决策

| 决策项 | 选择 | 理由 |
|--------|------|------|
| eBPF 框架 | `cilium/ebpf` + `bpf2go` | Go 原生，无需 libbpf C 编译，CO-RE 支持 |
| Kernel 要求 | >= 5.4 (BTF 必须) | 使用 CO-RE 实现一次编译到处运行 |
| BPF 编译方式 | `go generate` 嵌入 | BPF `.o` 嵌入 Go 二进制，简化部署 |
| K8s 客户端 | `client-go` + `dynamic.Interface` | dynamicinformer 监听 CRD，无需 typed client |
| 策略存储 | **K8s CRD**（kubebuilder 生成类型，`--controller false`） | kubebuilder 生成 CRD YAML + Go 类型，不生成 Reconciler |
| Enforcer 告警通道 | **Ring Buffer** (`BPF_MAP_TYPE_RINGBUF`) | 与 KubeArmor 一致；不需 CPU 上下文，LSM 钩子可直接提交 |
| Monitor 事件通道 | **Perf Buffer** (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`) | 从 tracepoint 输出 syscall 事件 |
| 告警结构 | `alert_event` (紧凑，~144 bytes) | 含 pidns/mntns/pid/comm/path/action |
| 文件匹配 | `d_name.name` 指针（短名称） | `prepend_path` 全路径因 BPF 栈限制被移除 |
| 策略合并 | 多策略一次 `ApplyRules` 合并写入 | 防止 Hash-of-Maps `Put` 覆盖 |

---

## 5. 精简掉的功能

| 原始 KubeArmor 功能 | 精简原因 |
|---------------------|----------|
| AppArmor Enforcer | 仅保留 BPF LSM，一种拦截机制足够 |
| SELinux Enforcer | 同上 |
| Docker/containerd/CRI-O 直接监听 | 通过 K8s API Watch Pod 替代 |
| NetworkPolicyEnforcer (eBPF xdp/tc) | 先完成 LSM 层拦截 |
| USB Device Handler | 非容器安全核心 |
| KVM Agent (VM 安全) | 专注 K8s 场景 |
| StateAgent (外部状态同步) | 外部依赖，精简掉 |
| gRPC 事件流 | stdout JSON 替代 |
| Host Security Policy | 仅容器策略 |
| NRI (Node Resource Interface) | 高级功能，不需要 |
| Presets (预设策略模板) | 用户自行编写 CRD |
| Process Argument Matching | 一期不实现参数匹配 |

---

## 6. 依赖清单

```
Go dependencies:
  - github.com/cilium/ebpf          (eBPF 核心)
  - k8s.io/client-go                (K8s 客户端)
  - k8s.io/apimachinery              (K8s API 类型)
  - k8s.io/code-generator            (CRD 代码生成)

Build tools:
  - clang >= 12                      (BPF C 编译)
  - llvm-strip                       (BPF ELF 处理)
  - go >= 1.22                       (Go 编译)

Runtime:
  - Linux Kernel >= 5.4 (BTF enabled)
  - CONFIG_BPF=y
  - CONFIG_BPF_SYSCALL=y
  - CONFIG_BPF_LSM=y
  - CONFIG_DEBUG_INFO_BTF=y
```

---

## 7. 里程碑 & 验收标准

| 里程碑 | 验收标准 | 状态 |
|--------|----------|------|
| M1: 项目骨架 | `make build` 成功编译空 daemon | ✅ 完成 |
| M2: eBPF 监控 | 在测试机上能看到进程/文件/网络事件 JSON 输出 | ✅ 完成 |
| M3: eBPF 拦截 | 编写策略后能阻止指定进程执行/文件访问 | ✅ 完成（进程+文件+网络 Block） |
| M3.5: 环形缓冲区审计 | Block/Audit 告警通过 ringbuf 独立通道输出 | ✅ 完成（与 KubeArmor 架构一致） |
| M4: K8s 集成 | DaemonSet 部署后自动发现 Pod 并应用策略 | ✅ 完成（CRD + kind 集群） |
| M5: E2E | 在 kind 集群上通过所有测试用例 | ✅ 完成 |

---

## 8. 时间估算

| 阶段 | 内容 | 预估 |
|------|------|------|
| 阶段 1 | 项目骨架 | 1 天 |
| 阶段 2 | eBPF 程序开发 | 3 天 |
| 阶段 3 | Monitor 模块 | 2 天 |
| 阶段 4 | K8s + Policy | 2 天 |
| 阶段 5 | 部署 & 测试 | 1 天 |
| **合计** | | **9 天** |
