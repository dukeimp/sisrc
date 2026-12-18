// Package systemstatus provides real host metrics and non-blocking egress IP
// discovery for the authenticated UI.
package systemstatus

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/dukeimp/sisrc/internal/proxyvpn"
)

const (
	DefaultEgressTTL = 60 * time.Second
	probeTimeout     = 8 * time.Second
)

type Usage struct {
	Percent    float64 `json:"percent"`
	UsedBytes  uint64  `json:"used_bytes"`
	TotalBytes uint64  `json:"total_bytes"`
	Path       string  `json:"path,omitempty"`
}

type Egress struct {
	IP          string    `json:"ip,omitempty"`
	Country     string    `json:"country,omitempty"`
	Region      string    `json:"region,omitempty"`
	City        string    `json:"city,omitempty"`
	CountryCode string    `json:"country_code,omitempty"`
	Mode        string    `json:"mode"`
	Kind        string    `json:"kind,omitempty"`
	Label       string    `json:"label,omitempty"`
	Proxy       string    `json:"proxy,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitempty"`
	AttemptedAt time.Time `json:"attempted_at,omitempty"`
	LatencyMS   int64     `json:"latency_ms,omitempty"`
	Refreshing  bool      `json:"refreshing"`
	Stale       bool      `json:"stale"`
	Error       string    `json:"error,omitempty"`
}

type Status struct {
	Available   bool              `json:"available"`
	CollectedAt time.Time         `json:"collected_at"`
	CPU         *Usage            `json:"cpu"`
	Memory      *Usage            `json:"memory"`
	Disk        *Usage            `json:"disk"`
	Egress      Egress            `json:"egress"`
	Errors      map[string]string `json:"errors,omitempty"`
}

type probeFunc func(context.Context, string) ProbeResult

type Monitor struct {
	dataDir string
	ttl     time.Duration
	probe   probeFunc

	mu       sync.Mutex
	proxy    string
	egress   Egress
	running  bool
	sequence uint64
}

func NewMonitor(dataDir string) *Monitor {
	return &Monitor{dataDir: dataDir, ttl: DefaultEgressTTL, probe: Probe}
}

// EgressSnapshot never waits on the network. A missing/expired value starts one
// background probe; polling callers receive the last value with refreshing=true.
// Changing proxy invalidates the old IP immediately so one node's address cannot
// be presented as another node's current egress.
func (m *Monitor) EgressSnapshot(rawProxy string) Egress {
	if m == nil {
		return Egress{Mode: proxyMode(rawProxy), Error: "系统监控不可用"}
	}
	m.mu.Lock()
	if m.proxy != rawProxy {
		m.proxy = rawProxy
		m.sequence++
		// The old goroutine is generation-gated below. Let the new proxy start
		// its own probe immediately instead of waiting on a result we will discard.
		m.running = false
		m.egress = Egress{Mode: proxyMode(rawProxy), Proxy: proxyvpn.RedactedURL(rawProxy)}
	}
	fresh := !m.egress.CheckedAt.IsZero() && m.egress.Error == "" && time.Since(m.egress.CheckedAt) < m.ttl
	if fresh || m.running {
		m.egress.Refreshing = m.running
		result := m.egress
		m.mu.Unlock()
		return result
	}
	m.running = true
	m.sequence++
	sequence := m.sequence
	m.egress.Mode = proxyMode(rawProxy)
	m.egress.Proxy = proxyvpn.RedactedURL(rawProxy)
	m.egress.Refreshing = true
	m.egress.Error = ""
	result := m.egress
	probe := m.probe
	m.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		probed := probe(ctx, rawProxy)
		cancel()
		var geo GeoInfo
		if probed.OK {
			geo = lookupGeo(context.Background(), probed.IP)
		}
		now := time.Now()
		m.mu.Lock()
		defer m.mu.Unlock()
		// A late completion belongs to the old proxy/configuration generation.
		if sequence != m.sequence {
			return
		}
		m.running = false
		m.egress.Refreshing = false
		m.egress.AttemptedAt = now
		m.egress.LatencyMS = probed.LatencyMS
		if probed.OK {
			m.egress.IP = probed.IP
			m.egress.Country = geo.Country
			m.egress.Region = geo.Region
			m.egress.City = geo.City
			m.egress.CountryCode = geo.CountryCode
			m.egress.CheckedAt = now
			m.egress.Error = ""
			m.egress.Stale = false
			return
		}
		m.egress.Error = probed.Error
		m.egress.Stale = m.egress.IP != ""
	}()
	return result
}

// Invalidate expires the success cache after a proxy save. An in-flight old probe
// is generation-gated and cannot overwrite the next configuration.
func (m *Monitor) Invalidate() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.sequence++
	m.running = false
	m.egress.CheckedAt = time.Time{}
	m.egress.Refreshing = false
	m.egress.Stale = m.egress.IP != ""
	m.mu.Unlock()
}

// Resources reads host CPU, memory and the filesystem containing SISRC's data
// directory. Failures are per-resource and do not discard the other measurements.
func (m *Monitor) Resources(rawProxy string) Status {
	status := Status{CollectedAt: time.Now(), Errors: map[string]string{}}
	status.Egress = m.EgressSnapshot(rawProxy)
	if values, err := cpu.Percent(200*time.Millisecond, false); err == nil && len(values) > 0 {
		status.CPU = &Usage{Percent: clampPercent(values[0])}
	} else if err != nil {
		status.Errors["cpu"] = err.Error()
	}
	if value, err := mem.VirtualMemory(); err == nil {
		status.Memory = &Usage{Percent: clampPercent(value.UsedPercent), UsedBytes: value.Used, TotalBytes: value.Total}
	} else {
		status.Errors["memory"] = err.Error()
	}
	path := m.dataDir
	if path == "" {
		path, _ = os.Getwd()
	}
	if value, err := disk.Usage(path); err == nil {
		status.Disk = &Usage{Percent: clampPercent(value.UsedPercent), UsedBytes: value.Used, TotalBytes: value.Total, Path: path}
	} else {
		status.Errors["disk"] = err.Error()
	}
	status.Available = status.CPU != nil || status.Memory != nil || status.Disk != nil
	if len(status.Errors) == 0 {
		status.Errors = nil
	}
	return status
}

func clampPercent(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}
