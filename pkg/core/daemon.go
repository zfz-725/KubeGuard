// Package core is the central orchestration layer for KubeGuard.
// It initializes the eBPF monitor, enforcer, and K8s watchers.
package core

import (
	"fmt"
	"sync"

	"github.com/kubeguard/kubeguard/pkg/enforcer"
	"github.com/kubeguard/kubeguard/pkg/k8s"
	"github.com/kubeguard/kubeguard/pkg/log"
	"github.com/kubeguard/kubeguard/pkg/monitor"
	"github.com/kubeguard/kubeguard/pkg/types"
)

// DaemonConfig holds configuration for the KubeGuard daemon.
type DaemonConfig struct {
	Kubeconfig string
	Debug      bool
}

// Daemon is the main KubeGuard daemon.
type Daemon struct {
	config DaemonConfig
	log    *log.ComponentLogger

	// Subsystems
	monitor  *monitor.SystemMonitor
	enforcer *enforcer.Enforcer
	k8s      *k8s.Client

	// State
	containers      map[string]*types.Container // containerID -> Container
	nsPolicies      map[string]*policyRecord    // "ns/name" -> NS-level policy
	clusterPolicies map[string]*policyRecord    // "name" -> cluster-level policy
	mu              sync.RWMutex

	// Lifecycle
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewDaemon creates a new KubeGuard daemon.
func NewDaemon(cfg DaemonConfig) (*Daemon, error) {
	d := &Daemon{
		config:          cfg,
		log:             log.Component("daemon"),
		containers:      make(map[string]*types.Container),
		nsPolicies:      make(map[string]*policyRecord),
		clusterPolicies: make(map[string]*policyRecord),
		stopCh:          make(chan struct{}),
	}
	return d, nil
}

// Start initializes all subsystems and starts monitoring.
func (d *Daemon) Start() error {
	// 1. Initialize SystemMonitor (loads eBPF programs)
	d.log.Info("Initializing SystemMonitor...")
	d.monitor = monitor.NewSystemMonitor()
	if err := d.monitor.Init(); err != nil {
		return fmt.Errorf("failed to init monitor: %w", err)
	}
	d.log.Info("SystemMonitor initialized")

	// 2. Initialize Enforcer (loads BPF LSM programs)
	d.log.Info("Initializing Enforcer...")
	d.enforcer = enforcer.NewEnforcer(d.monitor)
	if err := d.enforcer.Init(); err != nil {
		d.log.Warn("Enforcer init failed (non-fatal): %v", err)
		// Enforcer is optional — monitor still works
	} else {
		d.log.Info("Enforcer initialized")
	}

	// 3. Initialize K8s client
	d.log.Info("Initializing K8s client...")
	d.k8s = k8s.NewClient(d.config.Kubeconfig)
	if err := d.k8s.Init(); err != nil {
		return fmt.Errorf("failed to init K8s client: %w", err)
	}
	d.log.Info("K8s client initialized")

	// 4. Start Pod watcher
	d.wg.Add(1)
	go d.k8s.WatchPods(d.onPodUpdate, d.stopCh, &d.wg)
	d.log.Info("Pod watcher started")

	// 5. Start Policy watcher
	d.wg.Add(1)
	go d.k8s.WatchPolicies(d.onPolicyUpdate, d.stopCh, &d.wg)
	d.log.Info("Policy watcher started")

	// 6. Start event processing loop (monitor perf events)
	d.wg.Add(1)
	go d.processEvents()
	d.log.Info("Event processing started")

	// 7. Start alert processing loop (enforcer ring buffer events)
	if d.enforcer != nil && d.enforcer.IsInitialized() {
		d.wg.Add(1)
		go d.processAlerts()
		d.log.Info("Alert processing started")
	}

	return nil
}

// Stop gracefully shuts down all subsystems.
func (d *Daemon) Stop() error {
	d.log.Info("Shutting down...")
	close(d.stopCh)
	d.wg.Wait()

	if d.monitor != nil {
		if err := d.monitor.Close(); err != nil {
			d.log.Error("Error closing monitor: %v", err)
		}
	}

	if d.enforcer != nil {
		if err := d.enforcer.Close(); err != nil {
			d.log.Error("Error closing enforcer: %v", err)
		}
	}

	return nil
}

// processAlerts reads alert events from the enforcer's ring buffer.
func (d *Daemon) processAlerts() {
	defer d.wg.Done()

	if d.enforcer == nil {
		return
	}

	for {
		select {
		case alert, ok := <-d.enforcer.Alerts():
			if !ok {
				return
			}
			log.Component("alert").Event("alert", alert)
		case <-d.stopCh:
			return
		}
	}
}
