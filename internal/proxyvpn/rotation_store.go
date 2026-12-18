package proxyvpn

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	UsableProbeTTL  = 30 * time.Minute
	MaxSwitchEvents = 500
	DefaultProbeURL = "https://api.ipify.org?format=json"
)

// RotationConfig is persisted in the proxyvpn settings JSON. PreviousGlobalProxy
// is used only to restore the user's original direct/custom egress on exit; it is
// deliberately not included in API status views.
type RotationConfig struct {
	Mode                  string `json:"mode"`
	CurrentNodeID         string `json:"current_node_id,omitempty"`
	IntervalSec           int    `json:"interval_sec"`
	RequestCount          int64  `json:"request_count"`
	RequestThreshold      int    `json:"request_threshold"`
	FailoverProbeInterval int    `json:"failover_probe_interval"`
	FailoverThreshold     int    `json:"failover_threshold"`
	WAFEnabled            bool   `json:"waf_enabled"`
	WAFThreshold          int    `json:"waf_threshold"`
	WAFWindowSec          int    `json:"waf_window_sec"`
	CooldownSec           int    `json:"cooldown_sec"`
	LastSwitchAt          int64  `json:"last_switch_at,omitempty"`
	LastProbeAt           int64  `json:"last_probe_at,omitempty"`
	LastProbeOK           bool   `json:"last_probe_ok"`
	LastProbeError        string `json:"last_probe_error,omitempty"`
	RequestSeen           int64  `json:"request_seen"`
	LastError             string `json:"last_error,omitempty"`
	ListenURL             string `json:"listen_url,omitempty"`
	ProbeURL              string `json:"probe_url,omitempty"`
	FailCount             int    `json:"fail_count,omitempty"`
	LastOutboundHost      string `json:"last_outbound_host,omitempty"`
	LastSkipAt            int64  `json:"last_skip_at,omitempty"`
	EntryActive           bool   `json:"entry_active,omitempty"`
	LLMEnabled            bool   `json:"llm_enabled,omitempty"`
	PreviousGlobalProxy   string `json:"previous_global_proxy,omitempty"`
	PreviousSelectedNode  string `json:"previous_selected_node_id,omitempty"`
}

type RotationStatus struct {
	Mode                  string `json:"mode"`
	CurrentNodeID         string `json:"current_node_id,omitempty"`
	IntervalSec           int    `json:"interval_sec"`
	RequestCount          int64  `json:"request_count"`
	RequestThreshold      int    `json:"request_threshold"`
	FailoverProbeInterval int    `json:"failover_probe_interval"`
	FailoverThreshold     int    `json:"failover_threshold"`
	WAFEnabled            bool   `json:"waf_enabled"`
	WAFThreshold          int    `json:"waf_threshold"`
	WAFWindowSec          int    `json:"waf_window_sec"`
	CooldownSec           int    `json:"cooldown_sec"`
	LastSwitchAt          int64  `json:"last_switch_at,omitempty"`
	LastProbeAt           int64  `json:"last_probe_at,omitempty"`
	LastProbeOK           bool   `json:"last_probe_ok"`
	LastProbeError        string `json:"last_probe_error,omitempty"`
	RequestSeen           int64  `json:"request_seen"`
	UsableCount           int    `json:"usable_count"`
	ListenURL             string `json:"listen_url,omitempty"`
	Running               bool   `json:"running"`
	EntryActive           bool   `json:"entry_active"`
	LLMEnabled            bool   `json:"llm_enabled"`
	LastError             string `json:"last_error,omitempty"`
	ProbeURL              string `json:"probe_url,omitempty"`
}

func DefaultRotationConfig() RotationConfig {
	return RotationConfig{
		Mode: "manual", IntervalSec: 300, RequestThreshold: 50,
		FailoverProbeInterval: 30, FailoverThreshold: 3,
		WAFEnabled: false, WAFThreshold: 3, WAFWindowSec: 120, CooldownSec: 15,
	}
}

func normalizeRotationConfig(cfg RotationConfig) RotationConfig {
	def := DefaultRotationConfig()
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if !AutomaticMode(cfg.Mode) && cfg.Mode != "manual" {
		cfg.Mode = def.Mode
	}
	if cfg.IntervalSec == 0 {
		cfg.IntervalSec = def.IntervalSec
	}
	if cfg.RequestThreshold == 0 {
		cfg.RequestThreshold = def.RequestThreshold
	}
	if cfg.FailoverProbeInterval == 0 {
		cfg.FailoverProbeInterval = def.FailoverProbeInterval
	}
	if cfg.FailoverThreshold == 0 {
		cfg.FailoverThreshold = def.FailoverThreshold
	}
	if cfg.WAFThreshold == 0 {
		cfg.WAFThreshold = def.WAFThreshold
	}
	if cfg.WAFWindowSec == 0 {
		cfg.WAFWindowSec = def.WAFWindowSec
	}
	if cfg.CooldownSec < 0 {
		cfg.CooldownSec = def.CooldownSec
	}
	return cfg
}

func AutomaticMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "rotate", "count", "failover":
		return true
	default:
		return false
	}
}

func ValidateRotationConfig(cfg RotationConfig) error {
	if cfg.Mode != "manual" && !AutomaticMode(cfg.Mode) {
		return errors.New("mode 必须是 manual、rotate、count 或 failover")
	}
	if cfg.IntervalSec < 10 || cfg.IntervalSec > 86400 {
		return errors.New("interval_sec 必须在 10 到 86400 秒之间")
	}
	if cfg.RequestThreshold < 1 || cfg.RequestThreshold > 10000 {
		return errors.New("request_threshold 必须在 1 到 10000 之间")
	}
	if cfg.FailoverProbeInterval < 10 || cfg.FailoverProbeInterval > 86400 {
		return errors.New("failover_probe_interval 必须在 10 到 86400 秒之间")
	}
	if cfg.FailoverThreshold < 1 || cfg.FailoverThreshold > 1000 {
		return errors.New("failover_threshold 必须在 1 到 1000 之间")
	}
	if cfg.WAFThreshold < 1 || cfg.WAFThreshold > 1000 {
		return errors.New("waf_threshold 必须在 1 到 1000 之间")
	}
	if cfg.WAFWindowSec < 1 || cfg.WAFWindowSec > 86400 {
		return errors.New("waf_window_sec 必须在 1 到 86400 秒之间")
	}
	if cfg.CooldownSec < 0 || cfg.CooldownSec > 86400 {
		return errors.New("cooldown_sec 必须在 0 到 86400 秒之间")
	}
	if cfg.ListenURL != "" {
		if _, err := ParseEndpoint(cfg.ListenURL); err != nil {
			return fmt.Errorf("listen_url 无效: %w", err)
		}
	}
	return nil
}

func (c RotationConfig) Status() RotationStatus {
	return RotationStatus{
		Mode: c.Mode, CurrentNodeID: c.CurrentNodeID, IntervalSec: c.IntervalSec,
		RequestCount: c.RequestCount, RequestThreshold: c.RequestThreshold,
		FailoverProbeInterval: c.FailoverProbeInterval, FailoverThreshold: c.FailoverThreshold,
		WAFEnabled: c.WAFEnabled, WAFThreshold: c.WAFThreshold, WAFWindowSec: c.WAFWindowSec,
		CooldownSec: c.CooldownSec, LastSwitchAt: c.LastSwitchAt, LastProbeAt: c.LastProbeAt,
		LastProbeOK: c.LastProbeOK, LastProbeError: c.LastProbeError, RequestSeen: c.RequestSeen,
		ListenURL: c.ListenURL, EntryActive: c.EntryActive, LLMEnabled: c.LLMEnabled,
		LastError: c.LastError, ProbeURL: c.ProbeURL,
	}
}

type NodeProbeResult struct {
	NodeID    string `json:"node_id"`
	OK        bool   `json:"ok"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
	ExitIP    string `json:"exit_ip,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	CheckedAt int64  `json:"checked_at"`
}

func (r NodeProbeResult) Usable(now time.Time) bool {
	return r.NodeID != "" && r.OK && r.CheckedAt > 0 && now.Sub(time.Unix(r.CheckedAt, 0)) <= UsableProbeTTL && now.Unix() >= r.CheckedAt-1
}

type ProbeStatus struct {
	Running     bool              `json:"running"`
	Done        int               `json:"done"`
	Total       int               `json:"total"`
	OK          int               `json:"ok"`
	Bad         int               `json:"bad"`
	Results     []NodeProbeResult `json:"results"`
	StartedAt   int64             `json:"started_at,omitempty"`
	CheckedAt   int64             `json:"checked_at,omitempty"`
	Concurrency int               `json:"concurrency,omitempty"`
	Canceled    bool              `json:"canceled,omitempty"`
}

type SwitchEvent struct {
	ID           string `json:"id"`
	FromNodeID   string `json:"from_node_id,omitempty"`
	ToNodeID     string `json:"to_node_id,omitempty"`
	Reason       string `json:"reason"`
	Host         string `json:"host,omitempty"`
	Time         int64  `json:"time"`
	FromExitIP   string `json:"from_exit_ip,omitempty"`
	ToExitIP     string `json:"to_exit_ip,omitempty"`
	ExitIP       string `json:"exit_ip,omitempty"`
	IPVerified   bool   `json:"ip_verified"`
	Detail       string `json:"detail,omitempty"`
	SkipNoUsable bool   `json:"skip_no_usable,omitempty"`
}

func (s *Store) UpdateRotation(fn func(*RotationConfig) error) (RotationConfig, error) {
	state, err := s.update(func(state *State) error { return fn(&state.Rotation) })
	return state.Rotation, err
}

func (s *Store) SaveRotation(cfg RotationConfig) error {
	cfg = normalizeRotationConfig(cfg)
	if err := ValidateRotationConfig(cfg); err != nil {
		return err
	}
	_, err := s.UpdateRotation(func(current *RotationConfig) error { *current = cfg; return nil })
	return err
}

// CommitSwitch persists the selector, current node and event in one settings
// update. The in-memory upstream is swapped only after this succeeds.
func (s *Store) CommitSwitch(cfg RotationConfig, event SwitchEvent) error {
	_, err := s.update(func(state *State) error {
		state.Rotation = cfg
		state.SelectedNodeID = cfg.CurrentNodeID
		state.Switches = prependSwitch(state.Switches, event)
		return nil
	})
	return err
}

func prependSwitch(events []SwitchEvent, event SwitchEvent) []SwitchEvent {
	if event.ID == "" {
		event.ID = newID()
	}
	out := append([]SwitchEvent{event}, events...)
	if len(out) > MaxSwitchEvents {
		out = out[:MaxSwitchEvents]
	}
	return out
}

func (s *Store) RecordSwitch(event SwitchEvent) error {
	_, err := s.update(func(state *State) error {
		state.Switches = prependSwitch(state.Switches, event)
		return nil
	})
	return err
}

func (s *Store) ClearSwitches() error {
	_, err := s.update(func(state *State) error { state.Switches = []SwitchEvent{}; return nil })
	return err
}

func (s *Store) RecordProbe(result NodeProbeResult) error {
	_, err := s.update(func(state *State) error {
		if state.Probes == nil {
			state.Probes = map[string]NodeProbeResult{}
		}
		state.Probes[result.NodeID] = result
		return nil
	})
	return err
}

func (s *Store) SaveProbeStatus(status ProbeStatus) error {
	if status.Results == nil {
		status.Results = []NodeProbeResult{}
	}
	_, err := s.update(func(state *State) error { state.Probe = status; return nil })
	return err
}

// SaveProbeBatch persists several node results and an optional live status in
// one settings update. Batch probes use it to avoid one full-state write per
// node, which matters when a subscription contains hundreds of nodes.
func (s *Store) SaveProbeBatch(results []NodeProbeResult, status *ProbeStatus) error {
	_, err := s.update(func(state *State) error {
		if state.Probes == nil {
			state.Probes = map[string]NodeProbeResult{}
		}
		for _, result := range results {
			if result.NodeID != "" {
				state.Probes[result.NodeID] = result
			}
		}
		if status != nil {
			copyStatus := *status
			if copyStatus.Results == nil {
				copyStatus.Results = []NodeProbeResult{}
			}
			state.Probe = copyStatus
		}
		return nil
	})
	return err
}

func (s *Store) SetSubscriptionEnabled(id string, enabled bool) error {
	_, err := s.update(func(state *State) error {
		for i := range state.Subscriptions {
			if state.Subscriptions[i].ID == id {
				state.Subscriptions[i].Enabled = enabled
				state.Subscriptions[i].UpdatedAt = time.Now().Unix()
				return nil
			}
		}
		return errors.New("订阅不存在")
	})
	return err
}
