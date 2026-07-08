// Package types defines core data structures for KubeGuard.
package types

// ============================================================
// Container & Pod
// ============================================================

// Container represents a running container in a pod.
type Container struct {
	ContainerID   string `json:"containerID"`
	ContainerName string `json:"containerName"`
	PodName       string `json:"podName"`
	Namespace     string `json:"namespace"`

	// Linux namespace identifiers for eBPF mapping
	PidNS uint32 `json:"pidns"`
	MntNS uint32 `json:"mntns"`
	PID   uint32 `json:"pid"`

	// Labels from the pod, used for policy matching
	Labels map[string]string `json:"labels,omitempty"`

	// Whether policy is currently active for this container
	PolicyEnabled bool `json:"policyEnabled"`
}

// NsKey uniquely identifies a Linux namespace pair (used as BPF map key).
type NsKey struct {
	PidNS uint32
	MntNS uint32
}

// ============================================================
// Events
// ============================================================

// EventType categorizes syscall events.
type EventType uint32

const (
	EventTypeUnknown EventType = iota
	EventTypeProcess
	EventTypeFile
	EventTypeNetwork
	EventTypeCapability
)

// String returns the string representation of EventType.
func (e EventType) String() string {
	switch e {
	case EventTypeProcess:
		return "Process"
	case EventTypeFile:
		return "File"
	case EventTypeNetwork:
		return "Network"
	case EventTypeCapability:
		return "Capability"
	default:
		return "Unknown"
	}
}

// SyscallEvent represents a captured syscall event from eBPF.
type SyscallEvent struct {
	Timestamp   uint64 `json:"timestamp"`
	PID         uint32 `json:"pid"`
	PPID        uint32 `json:"ppid"`
	UID         uint32 `json:"uid"`
	PidNS       uint32 `json:"pidns"`
	MntNS       uint32 `json:"mntns"`
	EventType   uint32 `json:"eventType"`
	SyscallID   int32  `json:"syscallId"`
	Retval      int64  `json:"retval"`
	ContainerID string `json:"containerID"`
	Namespace   string `json:"namespace"`
	PodName     string `json:"podName"`
	Container   string `json:"container"`
	Comm        string `json:"comm"`
	Path        string `json:"path"`
	Data        string `json:"data,omitempty"`
	Audit       uint8  `json:"audit,omitempty"` // 1 = audit event from enforcer
}

// Alert is generated when an event matches a block/audit rule.
type Alert struct {
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"eventType"`
	Action      string `json:"action"`
	ContainerID string `json:"containerID"`
	Namespace   string `json:"namespace"`
	PodName     string `json:"podName"`
	Container   string `json:"container"`
	PID         uint32 `json:"pid"`
	Comm        string `json:"comm"`
	Path        string `json:"path"`
	Syscall     string `json:"syscall"`
	Message     string `json:"message"`
}

// ============================================================
// Policy
// ============================================================

// PolicyAction defines what happens when a rule matches.
type PolicyAction string

const (
	ActionAllow PolicyAction = "Allow"
	ActionBlock PolicyAction = "Block"
	ActionAudit PolicyAction = "Audit"
)

// MatchRule defines a single match rule for a path or pattern.
type MatchRule struct {
	Path      string       `json:"path"`
	Action    PolicyAction `json:"action"`
	Recursive bool         `json:"recursive,omitempty"`
	ReadOnly  bool         `json:"readOnly,omitempty"`
}

// SecurityPolicySpec is the spec for KubeGuardPolicy / KubeGuardClusterPolicy.
type SecurityPolicySpec struct {
	Selector Selector    `json:"selector"`
	Process  ProcessRule `json:"process,omitempty"`
	File     FileRule    `json:"file,omitempty"`
	Network  NetworkRule `json:"network,omitempty"`
}

// Selector defines which pods the policy applies to.
type Selector struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

// ProcessRule defines process execution rules.
type ProcessRule struct {
	MatchPaths       []MatchRule `json:"matchPaths,omitempty"`
	MatchDirectories []MatchRule `json:"matchDirectories,omitempty"`
}

// FileRule defines file access rules.
type FileRule struct {
	MatchPaths       []MatchRule `json:"matchPaths,omitempty"`
	MatchDirectories []MatchRule `json:"matchDirectories,omitempty"`
}

// NetworkRule defines network access rules.
type NetworkRule struct {
	MatchProtocols []NetworkMatchRule `json:"matchProtocols,omitempty"`
}

// NetworkMatchRule defines a single network rule.
type NetworkMatchRule struct {
	Protocol string       `json:"protocol"`
	Port     int          `json:"port,omitempty"`
	Action   PolicyAction `json:"action"`
}
