/*
Copyright 2026. Licensed under the Apache License, Version 2.0.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// KubeGuardClusterPolicySpec defines the desired state of KubeGuardClusterPolicy.
type KubeGuardClusterPolicySpec struct {
	Selector ClusterSelectorType `json:"selector,omitempty"`
	Process  ProcessType         `json:"process,omitempty"`
	File     FileType            `json:"file,omitempty"`
	Network  NetworkType         `json:"network,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	Severity int      `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Message  string   `json:"message,omitempty"`
	// +kubebuilder:validation:Optional
	Action ActionType `json:"action,omitempty"`
}

// KubeGuardClusterPolicyStatus defines the observed state of KubeGuardClusterPolicy.
type KubeGuardClusterPolicyStatus struct {
	Status string `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=kgcp,scope="Cluster"
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Action",type=string,JSONPath=`.spec.action`,priority=10
// +kubebuilder:printcolumn:name="Severity",type=integer,JSONPath=`.spec.severity`,priority=10

// KubeGuardClusterPolicy is the Schema for the kubeguardclusterpolicies API.
type KubeGuardClusterPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              KubeGuardClusterPolicySpec   `json:"spec,omitempty"`
	Status            KubeGuardClusterPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type KubeGuardClusterPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []KubeGuardClusterPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&KubeGuardClusterPolicy{}, &KubeGuardClusterPolicyList{})
}
