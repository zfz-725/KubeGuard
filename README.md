# KubeGuard

> 精简版 KubeArmor — Kubernetes + eBPF 运行时安全工具

KubeGuard 使用 eBPF 技术为 Kubernetes 容器提供系统调用监控和策略拦截能力。

## 架构

```
┌─────────────────────────────────────────────┐
│              KubeGuard Daemon                │
│                                              │
│  ┌──────────┐  ┌──────────────────────────┐ │
│  │ K8s Pod  │  │     SystemMonitor         │ │
│  │ Watcher  │  │  ┌──────────────────────┐ │ │
│  │ + Policy │──▶│  │ system_monitor.bpf  │─│─│─▶ stdout
│  │ Watcher  │  │  │ (tracepoints)        │ │ │  (JSON)
│  └──────────┘  │  └──────────────────────┘ │ │
│                │  ┌──────────────────────┐ │ │
│  ┌──────────┐  │  │ enforcer.bpf         │ │ │
│  │ Policy   │──▶│  │ (BPF LSM)           │ │ │
│  │ Manager  │  │  └──────────────────────┘ │ │
│  └──────────┘  └──────────────────────────┘ │
└─────────────────────────────────────────────┘
```

## 功能

- ✅ **系统调用监控**: 使用 tracepoints 捕获进程执行、文件访问、网络连接事件
- ✅ **策略拦截**: 通过 BPF LSM hooks 在运行时拦截违规行为
- ✅ **Namespace 隔离**: 通过 pidns+mntns 将事件映射到具体容器
- ✅ **Pod 自动发现**: 通过 K8s API Watch 自动发现 Pod
- ✅ **灵活策略**: 支持进程白名单/黑名单、文件保护、网络限制
- ✅ **集群级 + Namespace 级**: 支持全局基线和 namespace 内精细策略

## 前置条件

- Kubernetes 集群 (v1.24+)
- Linux Kernel >= 5.4 (需 BTF 支持)
- 内核配置:
  - `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`
  - `CONFIG_BPF_LSM=y`
  - `CONFIG_DEBUG_INFO_BTF=y`

## 快速开始

### 1. 编译 BPF 程序

```bash
# 生成 vmlinux.h (需要 BTF)
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

# 生成 Go 绑定并编译
go generate ./...
go build -o bin/kubeguard ./cmd/kubeguard/
```

### 2. 部署到 K8s

```bash
# 创建 RBAC
kubectl apply -f deploy/rbac.yaml

# 部署 DaemonSet
kubectl apply -f deploy/daemonset.yaml

# 验证
kubectl -n kube-system logs -l app=kubeguard --tail=50
```

### 3. 创建策略

```bash
# 应用示例策略
kubectl apply -f deploy/example-policy.yaml
```

## 策略格式

策略以 ConfigMap 形式存储（带有 `kubeguard.io/policy=true` 标签）：

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: my-policy
  labels:
    kubeguard.io/policy: "true"
data:
  policy: |
    {
      "selector": {
        "matchLabels": {"app": "myapp"}
      },
      "process": {
        "matchPaths": [
          {"path": "/bin/bash", "action": "Block"}
        ]
      },
      "file": {
        "matchPaths": [
          {"path": "/etc/shadow", "action": "Block"}
        ]
      },
      "network": {
        "matchProtocols": [
          {"protocol": "TCP", "port": 22, "action": "Block"}
        ]
      }
    }
```

### 策略动作

| Action | 说明 |
|--------|------|
| `Allow` | 明确允许 |
| `Block` | 阻止（eBPF 返回 -EPERM） |
| `Audit` | 只记录日志，不阻止 |

## 项目结构

```
KubeGuard/
├── cmd/kubeguard/main.go      # 入口
├── bpf/                       # eBPF C 程序
│   ├── common.h               # 共享定义
│   ├── system_monitor.bpf.c   # 监控
│   └── enforcer.bpf.c         # 拦截
├── pkg/
│   ├── core/                  # 守护进程 + 策略引擎
│   ├── monitor/               # eBPF 监控模块
│   ├── enforcer/              # BPF LSM 执行器
│   ├── k8s/                   # K8s 客户端
│   ├── types/                 # 数据类型
│   └── log/                   # 日志
└── deploy/                    # K8s 部署文件
```

## License

Apache 2.0
