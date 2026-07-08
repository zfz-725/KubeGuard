/*
Copyright 2026. Licensed under the Apache License, Version 2.0.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// KubeGuardPolicySpec defines the desired state of KubeGuardPolicy.
type KubeGuardPolicySpec struct {
	Selector SelectorType `json:"selector,omitempty"`
	Process  ProcessType  `json:"process,omitempty"`
	File     FileType     `json:"file,omitempty"`
	Network  NetworkType  `json:"network,omitempty"`

	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	Severity int      `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Message  string   `json:"message,omitempty"`
	// +kubebuilder:validation:Optional
	Action ActionType `json:"action,omitempty"`
}

// KubeGuardPolicyStatus defines the observed state of KubeGuardPolicy.
type KubeGuardPolicyStatus struct {
	Status string `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=kgp
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Action",type=string,JSONPath=`.spec.action`,priority=10
// +kubebuilder:printcolumn:name="Severity",type=integer,JSONPath=`.spec.severity`,priority=10

// KubeGuardPolicy is the Schema for the kubeguardpolicies API.
type KubeGuardPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              KubeGuardPolicySpec   `json:"spec,omitempty"`
	Status            KubeGuardPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type KubeGuardPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []KubeGuardPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&KubeGuardPolicy{}, &KubeGuardPolicyList{})
}
