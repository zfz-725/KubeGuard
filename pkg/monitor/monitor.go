package monitor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/kubeguard/kubeguard/pkg/log"
	"github.com/kubeguard/kubeguard/pkg/types"
)

const (
	containerIDLen = 32
	maxPathLen     = 128
	taskCommLen    = 16
)

// NsKey matches struct ns_key in bpf/common.h
type NsKey struct {
	Pidns uint32
	Mntns uint32
}

// SystemMonitor manages the eBPF system call monitoring program.
type SystemMonitor struct {
	log *log.ComponentLogger

	objs          *monitorObjects
	links         []link.Link
	ringbufReader *ringbuf.Reader // reads from kubeguard_monitor_events

	containers map[string]*types.Container
	nsToCont   map[types.NsKey]string
	mu         sync.RWMutex

	eventCh chan *types.SyscallEvent
	stopCh  chan struct{}
}

// NewSystemMonitor creates a new SystemMonitor.
func NewSystemMonitor() *SystemMonitor {
	return &SystemMonitor{
		log:        log.Component("monitor"),
		containers: make(map[string]*types.Container),
		nsToCont:   make(map[types.NsKey]string),
		eventCh:    make(chan *types.SyscallEvent, 4096),
		stopCh:     make(chan struct{}),
	}
}

// Init loads the eBPF program and attaches tracepoints.
func (m *SystemMonitor) Init() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		m.log.Warn("Failed to remove memlock rlimit: %v", err)
	}

	objs := &monitorObjects{}
	if err := loadMonitorObjects(objs, nil); err != nil {
		return fmt.Errorf("loading eBPF objects: %w", err)
	}
	m.objs = objs

	links, err := m.attachTracepoints()
	if err != nil {
		objs.Close()
		return fmt.Errorf("attaching tracepoints: %w", err)
	}
	m.links = links

	rdr, err := ringbuf.NewReader(objs.KubeguardMonitorEvents)
	if err != nil {
		m.closeLinks()
		objs.Close()
		return fmt.Errorf("creating ringbuf reader: %w", err)
	}
	m.ringbufReader = rdr

	go m.readMonitorEvents()

	m.log.Info("eBPF monitor initialized with %d tracepoints", len(links))
	return nil
}

func (m *SystemMonitor) attachTracepoints() ([]link.Link, error) {
	var links []link.Link

	l, err := link.Tracepoint("syscalls", "sys_enter_execve", m.objs.TraceExecveEnter, nil)
	if err != nil {
		return nil, fmt.Errorf("attach sys_enter_execve: %w", err)
	}
	links = append(links, l)

	l, err = link.Tracepoint("syscalls", "sys_exit_execve", m.objs.TraceExecveExit, nil)
	if err != nil {
		return nil, fmt.Errorf("attach sys_exit_execve: %w", err)
	}
	links = append(links, l)

	l, err = link.Tracepoint("syscalls", "sys_enter_openat", m.objs.TraceOpenatEnter, nil)
	if err != nil {
		return nil, fmt.Errorf("attach sys_enter_openat: %w", err)
	}
	links = append(links, l)

	l, err = link.Tracepoint("syscalls", "sys_exit_openat", m.objs.TraceOpenatExit, nil)
	if err != nil {
		return nil, fmt.Errorf("attach sys_exit_openat: %w", err)
	}
	links = append(links, l)

	l, err = link.Tracepoint("syscalls", "sys_enter_connect", m.objs.TraceConnectEnter, nil)
	if err != nil {
		return nil, fmt.Errorf("attach sys_enter_connect: %w", err)
	}
	links = append(links, l)

	l, err = link.Tracepoint("syscalls", "sys_exit_connect", m.objs.TraceConnectExit, nil)
	if err != nil {
		return nil, fmt.Errorf("attach sys_exit_connect: %w", err)
	}
	links = append(links, l)

	return links, nil
}

// readMonitorEvents reads batched syscall events from the ring buffer.
// Each batch contains: 8-byte TSMS header + N × 220-byte syscall_event records.
func (m *SystemMonitor) readMonitorEvents() {
	m.log.Info("Monitor ringbuf reader started")

	for {
		record, err := m.ringbufReader.Read()
		if err != nil {
			return
		}

		m.parseBatch(record.RawSample)
	}
}

// parseBatch splits a batch from the ring buffer into individual events.
// Batch format: [8-byte TSMS header][EVENT_SIZE × N events]
const eventSize = 220 // sizeof(struct syscall_event) from BPF side

func (m *SystemMonitor) parseBatch(data []byte) {
	// Skip the 8-byte TSMS header
	if len(data) < 8 {
		return
	}
	data = data[8:]

	// Split into fixed-size events
	for len(data) >= eventSize {
		event := m.parseEvent(data[:eventSize])
		if event != nil {
			select {
			case m.eventCh <- event:
			case <-m.stopCh:
				return
			default:
				// channel full, drop event (non-blocking)
			}
		}
		data = data[eventSize:]
	}
}

// The C struct syscall_event layout (BPF is packed):
//
//	u64 timestamp  (8)   → offset 0
//	u32 pid, ppid, uid, pidns, mntns, event_type, syscall_id (28) → offset 8
//	s64 retval     (8)   → offset 36
//	char comm[16]  (16)  → offset 44
//	char path[128] (128) → offset 60
//	char container_id[32] (32) → offset 188
//	total: 220 bytes
type rawSyscallEvent struct {
	Timestamp   uint64
	PID         uint32
	PPID        uint32
	UID         uint32
	PidNS       uint32
	MntNS       uint32
	EventType   uint32
	SyscallID   uint32
	Retval      int64
	Comm        [taskCommLen]byte
	Path        [maxPathLen]byte
	ContainerID [containerIDLen]byte
}

func (m *SystemMonitor) parseEvent(data []byte) *types.SyscallEvent {
	if len(data) < int(unsafe.Sizeof(rawSyscallEvent{})) {
		return nil
	}

	var raw rawSyscallEvent
	reader := bytes.NewReader(data)
	if err := binary.Read(reader, binary.LittleEndian, &raw); err != nil {
		return nil
	}

	event := &types.SyscallEvent{
		Timestamp:   raw.Timestamp,
		PID:         raw.PID,
		PPID:        raw.PPID,
		UID:         raw.UID,
		PidNS:       raw.PidNS,
		MntNS:       raw.MntNS,
		EventType:   raw.EventType,
		SyscallID:   int32(raw.SyscallID),
		Retval:      raw.Retval,
		Comm:        cstr(raw.Comm[:]),
		Path:        cstr(raw.Path[:]),
		ContainerID: cstr(raw.ContainerID[:]),
	}

	m.mu.RLock()
	if c, ok := m.containers[event.ContainerID]; ok {
		event.Namespace = c.Namespace
		event.PodName = c.PodName
		event.Container = c.ContainerName
	}
	m.mu.RUnlock()

	return event
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// ============================================================
// Container Management
// ============================================================

// RegisterContainer adds a container and updates the eBPF nsmap.
func (m *SystemMonitor) RegisterContainer(c *types.Container) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.containers[c.ContainerID] = c

	if c.PidNS != 0 && c.MntNS != 0 {
		key := types.NsKey{PidNS: c.PidNS, MntNS: c.MntNS}
		m.nsToCont[key] = c.ContainerID

		var cid [containerIDLen]byte
		copy(cid[:], c.ContainerID)

		bpfKey := NsKey{Pidns: c.PidNS, Mntns: c.MntNS}
		if err := m.objs.KubeguardNsmap.Put(&bpfKey, &cid); err != nil {
			m.log.Warn("BPF nsmap update failed for %s: %v", c.ContainerID, err)
		} else {
			m.log.Debug("Registered container %s (pidns=%d, mntns=%d)",
				c.ContainerID, c.PidNS, c.MntNS)
		}
	}
}

// UnregisterContainer removes a container from tracking and BPF maps.
func (m *SystemMonitor) UnregisterContainer(containerID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if c, ok := m.containers[containerID]; ok {
		bpfKey := NsKey{Pidns: c.PidNS, Mntns: c.MntNS}
		_ = m.objs.KubeguardNsmap.Delete(&bpfKey)
		delete(m.nsToCont, types.NsKey{PidNS: c.PidNS, MntNS: c.MntNS})
	}
	delete(m.containers, containerID)
}

// GetContainerNs returns the pidns and mntns for a container.
func (m *SystemMonitor) GetContainerNs(containerID string) (uint32, uint32, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.containers[containerID]
	if !ok {
		return 0, 0, false
	}
	return c.PidNS, c.MntNS, true
}

// LookupByNs looks up a container by its pidns and mntns (reverse lookup).
func (m *SystemMonitor) LookupByNs(pidns, mntns uint32) (*types.Container, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cid, ok := m.nsToCont[types.NsKey{PidNS: pidns, MntNS: mntns}]
	if !ok {
		return nil, false
	}
	c, ok := m.containers[cid]
	return c, ok
}

// Events returns the syscall event channel.
func (m *SystemMonitor) Events() <-chan *types.SyscallEvent {
	return m.eventCh
}

// Close stops the monitor and cleans up resources.
func (m *SystemMonitor) Close() error {
	close(m.stopCh)
	m.closeLinks()
	if m.ringbufReader != nil {
		m.ringbufReader.Close()
	}
	if m.objs != nil {
		m.objs.Close()
	}
	return nil
}

func (m *SystemMonitor) closeLinks() {
	for _, l := range m.links {
		l.Close()
	}
	m.links = nil
}
