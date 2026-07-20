package monitor

// MonitorConfig holds tunable parameters for the per-CPU batch cache.
// These mirror the BPF-side #defines in bpf/monitor_cache.h.
type MonitorConfig struct {
	// CacheSize is the per-CPU cache size in bytes (default 16384 = 16KB).
	CacheSize int

	// MaxCacheTimeMs is the maximum time (ms) events can sit in the cache
	// before being flushed (default 1ms).
	MaxCacheTimeMs int

	// WakeupInterval controls how often the ring buffer wakes up userspace.
	// 1 = every flush, N = every Nth flush (default 5).
	WakeupInterval int

	// EnableStealing enables idle CPU cache stealing (default true).
	EnableStealing bool

	// StealTimeoutMs is the time (ms) before an idle CPU's cache is stolen
	// (default 3ms = 3×MaxCacheTimeMs).
	StealTimeoutMs int
}

// DefaultMonitorConfig returns the recommended configuration matching
// eAudit's proven defaults.
func DefaultMonitorConfig() MonitorConfig {
	return MonitorConfig{
		CacheSize:      16384, // 16KB
		MaxCacheTimeMs: 1,     // 1ms
		WakeupInterval: 5,     // every 5th flush
		EnableStealing: true,
		StealTimeoutMs: 3, // 3×MaxCacheTimeMs
	}
}
