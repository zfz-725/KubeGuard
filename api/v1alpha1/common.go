// Copyright 2026. Licensed under Apache 2.0.
// Shared types for KubeGuard CRDs.

package v1alpha1

// ============================================================
// Selector
// ============================================================

// SelectorType selects pods by labels.
type SelectorType struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

// ClusterSelectorType selects namespaces (for cluster policies).
type ClusterSelectorType struct {
	MatchLabels      map[string]string     `json:"matchLabels,omitempty"`
	MatchExpressions []MatchExpressionType `json:"matchExpressions,omitempty"`
}

// +kubebuilder:validation:Enum=namespace;label
type MatchExpressionType struct {
	Key string `json:"key"`
	// +kubebuilder:validation:Enum=In;NotIn
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

// ============================================================
// Action
// ============================================================

// +kubebuilder:validation:Enum=Allow;Audit;Block
type ActionType string

// ============================================================
// Process
// ============================================================

type ProcessPathType struct {
	Path   MatchPathType `json:"path"`
	Action ActionType    `json:"action,omitempty"`
}

type ProcessDirectoryType struct {
	Directory MatchDirectoryType `json:"dir"`
	Recursive bool               `json:"recursive,omitempty"`
	Action    ActionType         `json:"action,omitempty"`
}

type ProcessType struct {
	MatchPaths       []ProcessPathType      `json:"matchPaths,omitempty"`
	MatchDirectories []ProcessDirectoryType `json:"matchDirectories,omitempty"`
	Action           ActionType             `json:"action,omitempty"`
}

// ============================================================
// File
// ============================================================

type FilePathType struct {
	Path     MatchPathType `json:"path"`
	ReadOnly bool          `json:"readOnly,omitempty"`
	Action   ActionType    `json:"action,omitempty"`
}

type FileDirectoryType struct {
	Directory MatchDirectoryType `json:"dir"`
	Recursive bool               `json:"recursive,omitempty"`
	ReadOnly  bool               `json:"readOnly,omitempty"`
	Action    ActionType         `json:"action,omitempty"`
}

type FileType struct {
	MatchPaths       []FilePathType      `json:"matchPaths,omitempty"`
	MatchDirectories []FileDirectoryType `json:"matchDirectories,omitempty"`
	Action           ActionType          `json:"action,omitempty"`
}

// ============================================================
// Network
// ============================================================

// +kubebuilder:validation:Pattern=(tcp|TCP|udp|UDP|icmp|ICMP|all|ALL)$
type MatchNetworkProtocolType string

type NetworkProtocolType struct {
	Protocol MatchNetworkProtocolType `json:"protocol"`
	Port     int                      `json:"port,omitempty"`
	Action   ActionType               `json:"action,omitempty"`
}

type NetworkType struct {
	MatchProtocols []NetworkProtocolType `json:"matchProtocols,omitempty"`
	Action         ActionType            `json:"action,omitempty"`
}

// ============================================================
// Validation types (used for kubebuilder markers)
// ============================================================

// +kubebuilder:validation:MaxLength=256
type MatchPathType string

// +kubebuilder:validation:MaxLength=256
type MatchDirectoryType string
