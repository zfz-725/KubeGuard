package enforcer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/kubeguard/kubeguard/pkg/log"
	"github.com/kubeguard/kubeguard/pkg/monitor"
	"github.com/kubeguard/kubeguard/pkg/types"
)

// outerKey matches struct outer_key in bpf/common.h
type outerKey struct {
	Pidns uint32
	Mntns uint32
}

// ruleKey matches struct rule_key in bpf/common.h
const rulePathLen = 128

type ruleKey struct {
	Path     [rulePathLen]byte
	RuleType uint8
	_pad     [3]byte
	Port     uint32
}

// ruleValue matches struct rule_value in bpf/common.h
type ruleValue struct {
	Action uint8
	Flags  uint8
	_pad   [2]byte
}

// alertEvent matches struct alert_event in bpf/common.h (ring buffer event)
type alertEvent struct {
	Timestamp uint64
	Pidns     uint32
	Mntns     uint32
	PID       uint32
	EventType uint32
	Action    uint32
	Comm      [16]byte
	Path      [128]byte
}

// Enforcer manages BPF LSM programs for policy enforcement.
type Enforcer struct {
	log     *log.ComponentLogger
	monitor *monitor.SystemMonitor // containerID ↔ (pidns, mntns) lookup

	objs      *enforcerObjects
	links     []link.Link
	innerSpec *ebpf.MapSpec // inner map template for kubeguard_rules

	ringbufReader *ringbuf.Reader
	alertCh       chan *types.Alert

	mu sync.RWMutex
}

// NewEnforcer creates a new Enforcer.
func NewEnforcer(mon *monitor.SystemMonitor) *Enforcer {
	return &Enforcer{
		log:     log.Component("enforcer"),
		monitor: mon,
		alertCh: make(chan *types.Alert, 4096),
	}
}

// Init loads BPF LSM programs and attaches LSM hooks.
func (e *Enforcer) Init() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		e.log.Warn("Failed to remove memlock rlimit: %v", err)
	}

	objs := &enforcerObjects{}
	spec, err := loadEnforcer()
	if err != nil {
		return fmt.Errorf("loading enforcer spec: %w", err)
	}
	if err := spec.LoadAndAssign(objs, nil); err != nil {
		return fmt.Errorf("loading enforcer BPF objects: %w", err)
	}
	e.objs = objs

	// Save inner map template for Hash-of-Maps
	if rulesMap, ok := spec.Maps["kubeguard_rules"]; ok && rulesMap.InnerMap != nil {
		e.innerSpec = rulesMap.InnerMap.Copy()
	}

	// Attach LSM hooks
	links, err := e.attachLSMHooks()
	if err != nil {
		objs.Close()
		return fmt.Errorf("attaching LSM hooks: %w", err)
	}
	e.links = links

	// Open ring buffer reader for alert events
	rdr, err := ringbuf.NewReader(objs.KubeguardAlertEvents)
	if err != nil {
		e.log.Warn("Failed to open ringbuf reader (non-fatal): %v", err)
	} else {
		e.ringbufReader = rdr
		go e.readRingbufEvents()
	}

	e.log.Info("BPF LSM enforcer initialized with %d hooks", len(links))
	return nil
}

func (e *Enforcer) attachLSMHooks() ([]link.Link, error) {
	var links []link.Link

	l, err := link.AttachLSM(link.LSMOptions{
		Program: e.objs.EnforceProcess,
	})
	if err != nil {
		e.log.Warn("Failed to attach enforce_process LSM: %v", err)
	} else {
		links = append(links, l)
	}

	l, err = link.AttachLSM(link.LSMOptions{
		Program: e.objs.EnforceFileOpen,
	})
	if err != nil {
		e.log.Warn("Failed to attach enforce_file_open LSM: %v", err)
	} else {
		links = append(links, l)
	}

	l, err = link.AttachLSM(link.LSMOptions{
		Program: e.objs.EnforceConnect,
	})
	if err != nil {
		e.log.Warn("Failed to attach enforce_connect LSM: %v", err)
	} else {
		links = append(links, l)
	}

	l, err = link.AttachLSM(link.LSMOptions{
		Program: e.objs.EnforceBind,
	})
	if err != nil {
		e.log.Warn("Failed to attach enforce_bind LSM: %v", err)
	} else {
		links = append(links, l)
	}

	l, err = link.AttachLSM(link.LSMOptions{
		Program: e.objs.EnforceAccept,
	})
	if err != nil {
		e.log.Warn("Failed to attach enforce_accept LSM: %v", err)
	} else {
		links = append(links, l)
	}

	if len(links) == 0 {
		return nil, fmt.Errorf("no LSM hooks attached — is CONFIG_BPF_LSM enabled?")
	}
	return links, nil
}

// ApplyRules writes policy rules to BPF maps for a container.
// One inner map per container, all rule types (process/file/network) go into it.
func (e *Enforcer) ApplyRules(containerID string, process *types.ProcessRule, file *types.FileRule, network *types.NetworkRule) {
	if e.objs == nil {
		return // Enforcer not initialized
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	pidns, mntns, ok := e.monitor.GetContainerNs(containerID)
	if !ok {
		e.log.Warn("Cannot apply rules: container %s ns not found", containerID)
		return
	}

	innerMap, err := e.createInnerMap()
	if err != nil {
		e.log.Error("Failed to create inner map: %v", err)
		return
	}

	// Process rules (rule_type=1)
	if process != nil {
		for _, r := range process.MatchPaths {
			e.putRule(innerMap, r.Path, 1, 0, actionToVal(r.Action), 0)
		}
		for _, r := range process.MatchDirectories {
			e.putRule(innerMap, r.Path, 1, 0, actionToVal(r.Action), flagRecursive)
		}
	}

	// File rules (rule_type=2)
	if file != nil {
		for _, r := range file.MatchPaths {
			flags := uint8(0)
			if r.ReadOnly {
				flags |= flagReadOnly
			}
			e.putRule(innerMap, r.Path, 2, 0, actionToVal(r.Action), flags)
		}
		for _, r := range file.MatchDirectories {
			flags := uint8(0)
			if r.ReadOnly {
				flags |= flagReadOnly
			}
			if r.Recursive {
				flags |= flagRecursive
			}
			e.putRule(innerMap, r.Path, 2, 0, actionToVal(r.Action), flags)
		}
	}

	// Network rules (rule_type=3, empty path — BPF matches on port only)
	if network != nil {
		for _, r := range network.MatchProtocols {
			e.putRule(innerMap, "", 3, r.Port, actionToVal(r.Action), 0)
		}
	}

	// Put into outer Hash-of-Maps
	okey := outerKey{Pidns: pidns, Mntns: mntns}
	if err := e.objs.KubeguardRules.Put(&okey, innerMap); err != nil {
		e.log.Warn("Failed to put outer map for pidns=%d mntns=%d: %v", pidns, mntns, err)
	} else {
		e.log.Info("Rules applied for container %s (pidns=%d mntns=%d)", containerID, pidns, mntns)
	}
}

// Alerts returns the read-only alert channel (block + audit events from ring buffer).
func (e *Enforcer) Alerts() <-chan *types.Alert {
	return e.alertCh
}

// IsInitialized returns true if the enforcer was successfully initialized.
func (e *Enforcer) IsInitialized() bool {
	return e.objs != nil
}

// WasBlocked checks if an event was blocked (-EPERM retval).
// Deprecated: alerts now come from the ring buffer via Alerts().
func (e *Enforcer) WasBlocked(event *types.SyscallEvent) bool {
	return event.Retval == -13
}

// readRingbufEvents reads alert events from the BPF ring buffer.
func (e *Enforcer) readRingbufEvents() {
	if e.ringbufReader == nil {
		return
	}
	for {
		record, err := e.ringbufReader.Read()
		if err != nil {
			// Reader was closed
			return
		}

		var raw alertEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &raw); err != nil {
			e.log.Warn("Failed to parse ringbuf event: %v", err)
			continue
		}

		// Look up container info from ns keys
		containerID := ""
		namespace := ""
		podName := ""
		containerName := ""
		if c, ok := e.monitor.LookupByNs(raw.Pidns, raw.Mntns); ok {
			containerID = c.ContainerID
			namespace = c.Namespace
			podName = c.PodName
			containerName = c.ContainerName
		}

		action := "Audit"
		if raw.Action == 1 {
			action = "Block"
		}

		eventType := "Unknown"
		switch raw.EventType {
		case 1:
			eventType = "Process"
		case 2:
			eventType = "File"
		case 3:
			eventType = "Network"
		}

		comm := string(raw.Comm[:clen(raw.Comm[:])])
		path := string(raw.Path[:clen(raw.Path[:])])

		alert := &types.Alert{
			Timestamp:   log.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			EventType:   eventType,
			Action:      action,
			ContainerID: containerID,
			Namespace:   namespace,
			PodName:     podName,
			Container:   containerName,
			PID:         raw.PID,
			Comm:        comm,
			Path:        path,
			Message:     fmt.Sprintf("%s by KubeGuard policy: %s %s", action, eventType, path),
		}

		e.alertCh <- alert
	}
}

// clen returns the length of a null-terminated byte slice.
func clen(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return len(b)
}

// Close cleans up the enforcer.
func (e *Enforcer) Close() error {
	close(e.alertCh)
	if e.ringbufReader != nil {
		e.ringbufReader.Close()
	}
	for _, l := range e.links {
		l.Close()
	}
	if e.objs != nil {
		e.objs.Close()
	}
	return nil
}

// ============================================================
// Internal helpers
// ============================================================

const (
	flagReadOnly  uint8 = 1 << 0
	flagRecursive uint8 = 1 << 1
)

func actionToVal(a types.PolicyAction) uint8 {
	switch a {
	case types.ActionBlock:
		return 1
	case types.ActionAudit:
		return 2
	default:
		return 0 // Allow
	}
}

func (e *Enforcer) createInnerMap() (*ebpf.Map, error) {
	if e.innerSpec != nil {
		return ebpf.NewMap(e.innerSpec.Copy())
	}
	// Fallback: manual spec
	return ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    uint32(unsafe.Sizeof(ruleKey{})),
		ValueSize:  uint32(unsafe.Sizeof(ruleValue{})),
		MaxEntries: 1024,
	})
}

func (e *Enforcer) putRule(m *ebpf.Map, path string, ruleType uint8, port int, action uint8, flags uint8) {
	var key ruleKey
	key.RuleType = ruleType
	key.Port = uint32(port)
	// Only copy path for non-empty strings (network rules use empty path)
	if path != "" {
		copy(key.Path[:], path)
	}
	// For network rules, key.Path is already zero (from var key ruleKey{})

	val := ruleValue{
		Action: action,
		Flags:  flags,
	}

	if err := m.Put(&key, &val); err != nil {
		e.log.Warn("Failed to put rule %s: %v", path, err)
	}
}

func (e *Enforcer) putOuterMap(pidns, mntns uint32, inner *ebpf.Map) {
	okey := outerKey{Pidns: pidns, Mntns: mntns}
	if err := e.objs.KubeguardRules.Put(&okey, inner); err != nil {
		e.log.Warn("Failed to put outer map for pidns=%d mntns=%d: %v", pidns, mntns, err)
	}
}
