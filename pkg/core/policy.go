package core

import (
	"encoding/json"

	"github.com/kubeguard/kubeguard/api/v1alpha1"
	"github.com/kubeguard/kubeguard/pkg/k8s"
	"github.com/kubeguard/kubeguard/pkg/types"
)

// ============================================================
// Pod Events
// ============================================================

func (d *Daemon) onPodUpdate(eventType string, podData []byte) {
	var podEvent k8s.PodEvent
	if err := json.Unmarshal(podData, &podEvent); err != nil {
		d.log.Warn("Failed to parse pod event: %v", err)
		return
	}

	switch eventType {
	case "ADDED", "MODIFIED":
		d.handlePodAdded(&podEvent)
	case "DELETED":
		d.handlePodDeleted(&podEvent)
	}
}

func (d *Daemon) handlePodAdded(evt *k8s.PodEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, cs := range evt.Containers {
		c := &types.Container{
			ContainerID:   cs.ContainerID,
			ContainerName: cs.Name,
			PodName:       evt.PodName,
			Namespace:     evt.Namespace,
			Labels:        evt.Labels,
			PolicyEnabled: true,
		}

		pidns, mntns, err := d.k8s.GetContainerNamespace(cs.ContainerID)
		if err != nil {
			d.log.Warn("Cannot get ns for %s/%s: %v", evt.Namespace, evt.PodName, err)
		}
		c.PidNS = pidns
		c.MntNS = mntns

		d.containers[c.ContainerID] = c
		d.monitor.RegisterContainer(c)
		d.applyPolicies(c)

		d.log.Info("Container added: %s/%s/%s (pidns=%d, mntns=%d)",
			evt.Namespace, evt.PodName, cs.Name, pidns, mntns)
	}
}

func (d *Daemon) handlePodDeleted(evt *k8s.PodEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, cs := range evt.Containers {
		d.monitor.UnregisterContainer(cs.ContainerID)
		delete(d.containers, cs.ContainerID)
		d.log.Info("Container removed: %s/%s/%s", evt.Namespace, evt.PodName, cs.Name)
	}
}

// ============================================================
// CRD Policy Events
// ============================================================

// policyRecord stores either a NS-level or cluster-level policy.
type policyRecord struct {
	name      string
	namespace string // empty for cluster policies
	cluster   bool
	spec      *v1alpha1.KubeGuardPolicySpec // unified spec (cluster policies use same fields)
}

// onPolicyUpdate handles CRD policy events.
func (d *Daemon) onPolicyUpdate(eventType string, policyData []byte) {
	d.log.Debug("Policy event: %s", string(policyData))

	// Try to unmarshal both formats (ns and cluster)
	var raw struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec    v1alpha1.KubeGuardPolicySpec `json:"spec"`
		Cluster bool                         `json:"cluster,omitempty"`
	}

	if err := json.Unmarshal(policyData, &raw); err != nil {
		d.log.Warn("Failed to parse policy CRD: %v", err)
		return
	}

	key := raw.Metadata.Namespace + "/" + raw.Metadata.Name

	d.mu.Lock()
	defer d.mu.Unlock()

	switch eventType {
	case "ADDED", "MODIFIED":
		rec := &policyRecord{
			name:      raw.Metadata.Name,
			namespace: raw.Metadata.Namespace,
			cluster:   raw.Cluster,
			spec:      &raw.Spec,
		}

		if raw.Cluster {
			d.clusterPolicies[key] = rec
		} else {
			d.nsPolicies[key] = rec
		}

		d.log.Info("Policy %s (%s) %s", key, policyScope(rec), eventType)
		d.reapplyAllPolicies()

	case "DELETED":
		delete(d.nsPolicies, key)
		delete(d.clusterPolicies, key)
		d.log.Info("Policy %s deleted", key)
	}
}

func policyScope(rec *policyRecord) string {
	if rec.cluster {
		return "cluster"
	}
	return "namespace"
}

// ============================================================
// Policy Matching & Application
// ============================================================

func (d *Daemon) applyPolicies(c *types.Container) {
	var process types.ProcessRule
	var file types.FileRule
	var network types.NetworkRule

	// Collect cluster policies
	for key, rec := range d.clusterPolicies {
		if labelsMatch(rec.spec.Selector.MatchLabels, c.Labels) {
			d.log.Debug("Cluster policy %s matched %s/%s", key, c.Namespace, c.ContainerName)
			mergeRules(&process, &file, &network, rec.spec)
		}
	}

	// Collect namespace policies (override cluster)
	for key, rec := range d.nsPolicies {
		if rec.namespace != "" && rec.namespace != c.Namespace {
			continue
		}
		if !labelsMatch(rec.spec.Selector.MatchLabels, c.Labels) {
			continue
		}
		d.log.Info("NS policy %s matched %s/%s", key, c.Namespace, c.ContainerName)
		mergeRules(&process, &file, &network, rec.spec)
	}

	// Apply all collected rules in a single BPF map write
	if d.enforcer != nil {
		d.enforcer.ApplyRules(c.ContainerID, &process, &file, &network)
	}
}

// mergeRules merges a policy spec into accumulated rule sets.
func mergeRules(process *types.ProcessRule, file *types.FileRule, network *types.NetworkRule, spec *v1alpha1.KubeGuardPolicySpec) {
	p := convertProcessRule(&spec.Process)
	process.MatchPaths = append(process.MatchPaths, p.MatchPaths...)
	process.MatchDirectories = append(process.MatchDirectories, p.MatchDirectories...)

	f := convertFileRule(&spec.File)
	file.MatchPaths = append(file.MatchPaths, f.MatchPaths...)
	file.MatchDirectories = append(file.MatchDirectories, f.MatchDirectories...)

	n := convertNetworkRule(&spec.Network)
	network.MatchProtocols = append(network.MatchProtocols, n.MatchProtocols...)
}

func convertProcessRule(p *v1alpha1.ProcessType) types.ProcessRule {
	r := types.ProcessRule{}
	for _, mp := range p.MatchPaths {
		r.MatchPaths = append(r.MatchPaths, types.MatchRule{
			Path:   string(mp.Path),
			Action: types.PolicyAction(mp.Action),
		})
	}
	for _, md := range p.MatchDirectories {
		r.MatchDirectories = append(r.MatchDirectories, types.MatchRule{
			Path:      string(md.Directory),
			Action:    types.PolicyAction(md.Action),
			Recursive: md.Recursive,
		})
	}
	return r
}

func convertFileRule(f *v1alpha1.FileType) types.FileRule {
	r := types.FileRule{}
	for _, mp := range f.MatchPaths {
		r.MatchPaths = append(r.MatchPaths, types.MatchRule{
			Path:     string(mp.Path),
			Action:   types.PolicyAction(mp.Action),
			ReadOnly: mp.ReadOnly,
		})
	}
	for _, md := range f.MatchDirectories {
		r.MatchDirectories = append(r.MatchDirectories, types.MatchRule{
			Path:      string(md.Directory),
			Action:    types.PolicyAction(md.Action),
			Recursive: md.Recursive,
			ReadOnly:  md.ReadOnly,
		})
	}
	return r
}

func convertNetworkRule(n *v1alpha1.NetworkType) types.NetworkRule {
	r := types.NetworkRule{}
	for _, mp := range n.MatchProtocols {
		r.MatchProtocols = append(r.MatchProtocols, types.NetworkMatchRule{
			Protocol: string(mp.Protocol),
			Port:     mp.Port,
			Action:   types.PolicyAction(mp.Action),
		})
	}
	return r
}

func (d *Daemon) reapplyAllPolicies() {
	for _, c := range d.containers {
		d.applyPolicies(c)
	}
}

func labelsMatch(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return true
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ============================================================
// Event Processing
// ============================================================

func (d *Daemon) processEvents() {
	defer d.wg.Done()

	for {
		select {
		case event, ok := <-d.monitor.Events():
			if !ok {
				return
			}
			d.handleEvent(event)
		case <-d.stopCh:
			return
		}
	}
}

func (d *Daemon) handleEvent(event *types.SyscallEvent) {
	// Alerts (block + audit) are now emitted directly from the enforcer's
	// ring buffer via processAlerts(). This handler remains for general
	// syscall monitoring if needed in the future.
}
