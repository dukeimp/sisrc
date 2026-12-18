package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/agent"
	"github.com/dukeimp/sisrc/internal/proxyvpn"
	"github.com/dukeimp/sisrc/internal/traffic"
)

// proxyVPNRotators keeps one Rotator per PostgreSQL DB handle, mirroring
// proxyVPNStores. The rotator owns the local rotation listener, the scheduler
// and the batch-probe goroutines, so there must be exactly one per process.
var proxyVPNRotators sync.Map

// proxyVPNEntryMu serializes activation/deactivation of the rotation entry,
// which swaps settings.global_proxy and restarts the local listener.
var proxyVPNEntryMu sync.Mutex

func (s *Server) proxyVPNRotator() (*proxyvpn.Rotator, *proxyvpn.Store, error) {
	store, err := s.proxyVPNStore()
	if err != nil {
		return nil, nil, err
	}
	if s.m == nil || s.m.pg == nil {
		return nil, nil, errors.New("PostgreSQL settings 不可用")
	}
	if existing, ok := proxyVPNRotators.Load(s.m.pg); ok {
		return existing.(*proxyvpn.Rotator), store, nil
	}
	rotator := proxyvpn.NewRotator(store, nil)
	actual, loaded := proxyVPNRotators.LoadOrStore(s.m.pg, rotator)
	rot := actual.(*proxyvpn.Rotator)
	if !loaded {
		rot.SetTrafficObserved(func() bool { return s.m.TrafficEnabled() })
		rot.SetSwitchHook(func() { s.invalidateSystemStatus() })
	}
	return rot, store, nil
}

// initProxyVPNRotation wires the rotation engine into the server lifetime:
//   - starts the single scheduler goroutine on the server context
//   - forwards MITM traffic observations (WAF headers / failures / counts) when
//     traffic capture is on; the local listener forwards them when capture is off
//   - starts the local rotation listener automatically (it is always listening;
//     the proxy / LLM switches only control whether traffic is routed to it)
//   - resumes the persisted proxy and LLM switches
//   - starts the subscription auto-refresh loop
func (s *Server) initProxyVPNRotation() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		log.Printf("[proxyvpn] 初始化轮换引擎失败: %v", err)
		return
	}
	rotator.Run(s.ctx)
	rotator.SetTrafficObserved(func() bool { return s.m.TrafficEnabled() })
	if s.m.traffic != nil {
		s.m.traffic.SetOutboundObserver(func(obs traffic.OutboundObservation) {
			if obs.Err != nil {
				rotator.ObserveError(obs.Host, obs.Err)
				return
			}
			rotator.NoteOutbound(obs.Host)
			rotator.ObserveResponse(obs.Host, obs.Header)
		})
	}
	// Every LLM HTTP client resolves its proxy through this override. When the
	// 大模型 switch is on and the listener has an active node, model traffic
	// exits through the same local rotation listener.
	agent.SetLLMProxyOverride(func() string {
		if !rotator.HasActiveNode() || rotator.ListenURL() == "" {
			return ""
		}
		state, err := store.Snapshot()
		if err != nil || !state.Rotation.LLMEnabled {
			return ""
		}
		return rotator.ListenURL()
	})
	s.goBackground(func() { s.proxyVPNAutoRefreshLoop(s.ctx) })

	proxyVPNEntryMu.Lock()
	defer proxyVPNEntryMu.Unlock()
	state, err := store.Snapshot()
	if err != nil {
		log.Printf("[proxyvpn] 读取轮换状态失败: %v", err)
		return
	}
	listenURL, err := rotator.StartListener(s.ctx)
	if err != nil {
		log.Printf("[proxyvpn] 启动本地轮换监听失败: %v", err)
		if state.Rotation.EntryActive {
			s.restoreEntryOnStartupFailure(rotator, store)
		}
		return
	}
	log.Printf("[proxyvpn] 本地轮换监听已启动：%s", listenURL)
	if !state.Rotation.EntryActive && !state.Rotation.LLMEnabled {
		// Heal a stale settings.global_proxy that still points at our listener
		// after an unclean shutdown.
		if strings.TrimSpace(s.m.GlobalProxy()) == listenURL {
			_ = s.m.SetGlobalProxy("")
			s.invalidateSystemStatus()
		}
		return
	}
	rotator.SyncCurrent(s.ctx)
	if !state.Rotation.EntryActive {
		if strings.TrimSpace(s.m.GlobalProxy()) == listenURL {
			_ = s.m.SetGlobalProxy("")
			s.invalidateSystemStatus()
		}
		if state.Rotation.LLMEnabled && !rotator.HasActiveNode() {
			_, _ = store.UpdateRotation(func(current *proxyvpn.RotationConfig) error {
				current.LLMEnabled = false
				return nil
			})
			_ = rotator.Reload()
			log.Printf("[proxyvpn] 没有 30 分钟内真实探测成功的可用节点，大模型走代理开关已关闭")
		}
		return
	}
	if !rotator.HasActiveNode() {
		s.restoreEntryOnStartupFailure(rotator, store)
		log.Printf("[proxyvpn] 没有 30 分钟内真实探测成功的可用节点，代理开关已关闭并恢复直连")
		return
	}
	if err := s.m.SetGlobalProxy(listenURL); err != nil {
		_ = s.m.SetGlobalProxy("")
		s.restoreEntryOnStartupFailure(rotator, store)
		log.Printf("[proxyvpn] 恢复代理出口失败，已回退直连: %v", err)
		return
	}
	s.invalidateSystemStatus()
	log.Printf("[proxyvpn] 代理开关已恢复：全局出口 -> %s（当前节点 %s）", listenURL, rotator.CurrentNodeID())
}

// syncProxyVPNRotationAfterChange re-validates the in-memory upstream after a
// node/subscription edit. A running rotator switches away from a node that was
// deleted, disabled or lost its fresh probe result; if no usable node remains
// while the proxy switch is on, the switch is turned off to keep traffic off a
// dead listener.
func (s *Server) syncProxyVPNRotationAfterChange() {
	rotator, store, err := s.proxyVPNRotator()
	if err != nil || !rotator.Running() {
		return
	}
	state, err := store.Snapshot()
	if err != nil {
		return
	}
	// With both switches off no traffic is routed through the listener, so
	// subscription/node edits must not trigger background node changes or
	// "no usable node" switch records. The next switch-on syncs explicitly.
	if !state.Rotation.EntryActive && !state.Rotation.LLMEnabled {
		return
	}
	result := rotator.SyncCurrent(s.ctx)
	if result.Error != "" {
		log.Printf("[proxyvpn] 同步当前节点失败: %s", result.Error)
	}
	if rotator.HasActiveNode() {
		return
	}
	if state.Rotation.EntryActive {
		if err := s.disableProxyVPNEntry(); err != nil {
			log.Printf("[proxyvpn] 已无可用节点，关闭代理开关失败: %v", err)
			return
		}
		log.Printf("[proxyvpn] 已无可用节点，已自动关闭代理开关并恢复直连")
	}
}

// rebuildLLMForProxyRoute rebuilds cached LLM providers/agents so a change to
// the 大模型 proxy switch takes effect on the next model call.
func (s *Server) rebuildLLMForProxyRoute() error {
	s.invalidateProfileAgents()
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if !on {
		return nil
	}
	return s.applyLLM(cfg)
}

// applyProxyVPNKeepSelection updates the global egress without touching the
// stored node selection. Used while the rotation entry switches the global
// proxy to its local listener or restores the pre-entry egress.
func (s *Server) applyProxyVPNKeepSelection(raw string) error {
	if err := s.m.SetGlobalProxy(raw); err != nil {
		return err
	}
	s.invalidateSystemStatus()
	s.invalidateProfileAgents()
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if on {
		if err := s.applyLLM(cfg); err != nil {
			return fmt.Errorf("全局出口已更新，但重建 Agent 失败: %w", err)
		}
	}
	return nil
}

// enableProxyVPNEntry starts the local rotation listener (if needed), makes sure
// a fresh usable node is active, and points the global egress at the listener.
// The listener itself stays running even when the switch is off.
func (s *Server) enableProxyVPNEntry() (string, error) {
	proxyVPNEntryMu.Lock()
	defer proxyVPNEntryMu.Unlock()
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		return "", err
	}
	listenURL, err := rotator.StartListener(s.ctx)
	if err != nil {
		return "", err
	}
	rotator.SyncCurrent(s.ctx)
	if !rotator.HasActiveNode() {
		return "", errors.New("没有 30 分钟内真实探测成功的可用节点：请先检测节点，再开启代理开关")
	}
	if _, err := store.UpdateRotation(func(cfg *proxyvpn.RotationConfig) error {
		cfg.EntryActive = true
		cfg.PreviousGlobalProxy = ""
		cfg.PreviousSelectedNode = ""
		cfg.LastError = ""
		return nil
	}); err != nil {
		return "", err
	}
	_ = rotator.Reload()
	if err := s.applyProxyVPNKeepSelection(listenURL); err != nil {
		_, _ = store.UpdateRotation(func(cfg *proxyvpn.RotationConfig) error {
			cfg.EntryActive = false
			return nil
		})
		_ = rotator.Reload()
		_ = s.applyProxyVPNKeepSelection("")
		return "", err
	}
	return listenURL, nil
}

// disableProxyVPNEntry turns the proxy switch off: global egress returns to
// direct while the local listener keeps running for later switches.
func (s *Server) disableProxyVPNEntry() error {
	proxyVPNEntryMu.Lock()
	defer proxyVPNEntryMu.Unlock()
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		return err
	}
	state, err := store.Snapshot()
	if err != nil {
		return err
	}
	wasActive := state.Rotation.EntryActive
	if wasActive {
		if _, err := store.UpdateRotation(func(current *proxyvpn.RotationConfig) error {
			current.EntryActive = false
			current.PreviousGlobalProxy = ""
			current.PreviousSelectedNode = ""
			current.LastError = ""
			return nil
		}); err != nil {
			return err
		}
		_ = rotator.Reload()
	}
	rawProxy := strings.TrimSpace(s.m.GlobalProxy())
	if rawProxy == "" {
		return nil
	}
	if !wasActive && rawProxy != strings.TrimSpace(rotator.ListenURL()) {
		// Not ours: leave a manually configured global proxy untouched.
		return nil
	}
	return s.applyProxyVPNKeepSelection("")
}

// restoreEntryOnStartupFailure turns the persisted proxy switch off and forces
// direct egress so startup never leaves traffic pointed at a dead listener.
func (s *Server) restoreEntryOnStartupFailure(rotator *proxyvpn.Rotator, store *proxyvpn.Store) {
	_, err := store.UpdateRotation(func(current *proxyvpn.RotationConfig) error {
		current.EntryActive = false
		current.LLMEnabled = false
		current.PreviousGlobalProxy = ""
		current.PreviousSelectedNode = ""
		current.LastError = ""
		return nil
	})
	if err == nil {
		_ = rotator.Reload()
	}
	if err := s.m.SetGlobalProxy(""); err != nil {
		log.Printf("[proxyvpn] 回退直连失败: %v", err)
	}
	s.invalidateSystemStatus()
}

func (s *Server) writeProxyVPNPayload(w http.ResponseWriter, message string) {
	payload, err := s.proxyVPNPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload.Message = message
	writeJSON(w, http.StatusOK, payload)
}

func decodeOptionalProxyVPNBody(w http.ResponseWriter, r *http.Request, limit int64, target any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(target)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// --- rotation settings -----------------------------------------------------

type proxyVPNRotationInput struct {
	Mode                  *string `json:"mode"`
	IntervalSec           *int    `json:"interval_sec"`
	RequestThreshold      *int    `json:"request_threshold"`
	FailoverProbeInterval *int    `json:"failover_probe_interval"`
	FailoverThreshold     *int    `json:"failover_threshold"`
	WAFEnabled            *bool   `json:"waf_enabled"`
	WAFThreshold          *int    `json:"waf_threshold"`
	WAFWindowSec          *int    `json:"waf_window_sec"`
	CooldownSec           *int    `json:"cooldown_sec"`
	ProbeURL              *string `json:"probe_url"`
}

func (s *Server) putProxyVPNRotation(w http.ResponseWriter, r *http.Request) {
	var input proxyVPNRotationInput
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &input); err != nil {
		writeErr(w, http.StatusBadRequest, "轮换设置请求无效: "+err.Error())
		return
	}
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	state, err := store.Snapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := state.Rotation
	if input.Mode != nil {
		cfg.Mode = strings.ToLower(strings.TrimSpace(*input.Mode))
	}
	if input.IntervalSec != nil {
		cfg.IntervalSec = *input.IntervalSec
	}
	if input.RequestThreshold != nil {
		cfg.RequestThreshold = *input.RequestThreshold
	}
	if input.FailoverProbeInterval != nil {
		cfg.FailoverProbeInterval = *input.FailoverProbeInterval
	}
	if input.FailoverThreshold != nil {
		cfg.FailoverThreshold = *input.FailoverThreshold
	}
	if input.WAFEnabled != nil {
		cfg.WAFEnabled = *input.WAFEnabled
	}
	if input.WAFThreshold != nil {
		cfg.WAFThreshold = *input.WAFThreshold
	}
	if input.WAFWindowSec != nil {
		cfg.WAFWindowSec = *input.WAFWindowSec
	}
	if input.CooldownSec != nil {
		cfg.CooldownSec = *input.CooldownSec
	}
	if input.ProbeURL != nil {
		cfg.ProbeURL = strings.TrimSpace(*input.ProbeURL)
	}
	if cfg.ProbeURL != "" {
		parsed, parseErr := url.Parse(cfg.ProbeURL)
		if parseErr != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			writeErr(w, http.StatusBadRequest, "探测 URL 必须是 http:// 或 https:// 链接")
			return
		}
	}
	if err := rotator.Configure(cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Settings apply immediately; the proxy / LLM switches alone decide whether
	// traffic is routed through the local listener.
	s.writeProxyVPNPayload(w, "轮换设置已生效")
}

func (s *Server) postProxyVPNEntry(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	if body.Enabled {
		if err := s.stopOpenVPN(); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		listenURL, err := s.enableProxyVPNEntry()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.writeProxyVPNPayload(w, "代理开关已开启：全局流量经本地轮换入口 "+listenURL+" 出网")
		return
	}
	if err := s.disableProxyVPNEntry(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "代理开关已关闭：已恢复直连")
}

// postProxyVPNLLMRoute toggles whether all LLM HTTP clients route through the
// local rotation listener. The switch is persisted and applies immediately by
// rebuilding cached providers/agents; turning it off restores each config's own
// proxy (or direct).
func (s *Server) postProxyVPNLLMRoute(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	proxyVPNEntryMu.Lock()
	defer proxyVPNEntryMu.Unlock()
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Enabled {
		if _, err := rotator.StartListener(s.ctx); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		rotator.SyncCurrent(s.ctx)
		if !rotator.HasActiveNode() {
			writeErr(w, http.StatusBadRequest, "没有 30 分钟内真实探测成功的可用节点：请先检测节点，再开启大模型走代理")
			return
		}
	}
	if _, err := store.UpdateRotation(func(cfg *proxyvpn.RotationConfig) error {
		cfg.LLMEnabled = body.Enabled
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = rotator.Reload()
	if err := s.rebuildLLMForProxyRoute(); err != nil {
		writeErr(w, http.StatusInternalServerError, "大模型代理开关已保存，但重建模型客户端失败: "+err.Error())
		return
	}
	message := "大模型走代理已开启：模型请求经本地轮换入口发出"
	if !body.Enabled {
		message = "大模型走代理已关闭：恢复各模型配置自身的代理/直连"
	}
	s.writeProxyVPNPayload(w, message)
}

func (s *Server) postProxyVPNSwitchNext(w http.ResponseWriter, r *http.Request) {
	rotator, _, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !rotator.Running() {
		writeErr(w, http.StatusBadRequest, "轮换入口未运行，请先开启自动轮换入口")
		return
	}
	result := rotator.SwitchNext(r.Context(), "manual", "", false)
	if !result.OK {
		writeErr(w, http.StatusBadRequest, result.Error)
		return
	}
	s.invalidateSystemStatus()
	s.writeProxyVPNPayload(w, "已切换到下一个可用节点")
}

// --- node batch probe ------------------------------------------------------

func (s *Server) getProxyVPNProbe(w http.ResponseWriter, _ *http.Request) {
	rotator, _, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, probe, _, _, err := rotator.Status()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, probe)
}

func (s *Server) startProxyVPNProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Timeout        int    `json:"timeout"`
		Concurrency    int    `json:"concurrency"`
		SubscriptionID string `json:"subscription_id"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var status proxyvpn.ProbeStatus
	var started bool
	if subscriptionID := strings.TrimSpace(body.SubscriptionID); subscriptionID != "" {
		state, err := store.Snapshot()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		ids := make([]string, 0)
		for _, node := range state.Nodes {
			if node.SubscriptionID == subscriptionID {
				ids = append(ids, node.ID)
			}
		}
		if len(ids) == 0 {
			writeErr(w, http.StatusBadRequest, "该订阅没有可检测的节点")
			return
		}
		// Use the server context: the probe must survive after this response ends.
		status, started, err = rotator.StartProbeScope(s.ctx, body.Timeout, body.Concurrency, ids, 0)
	} else {
		status, started, err = rotator.StartProbe(s.ctx, body.Timeout, body.Concurrency)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !started {
		status.Running = true
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) cancelProxyVPNProbe(w http.ResponseWriter, _ *http.Request) {
	rotator, _, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	canceled := rotator.CancelProbe()
	_, probe, _, _, err := rotator.Status()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Canceled bool                 `json:"canceled"`
		Progress int                  `json:"done"`
		Total    int                  `json:"total"`
		Status   proxyvpn.ProbeStatus `json:"status"`
	}{Canceled: canceled, Progress: probe.Done, Total: probe.Total, Status: probe})
}

// --- node management -------------------------------------------------------

func pickUsableProxyVPNNode(state proxyvpn.State, now time.Time) *proxyvpn.Node {
	subscriptions := make(map[string]bool, len(state.Subscriptions))
	for _, subscription := range state.Subscriptions {
		subscriptions[subscription.ID] = subscription.Enabled
	}
	for i := range state.Nodes {
		node := &state.Nodes[i]
		if !node.Enabled || !subscriptions[node.SubscriptionID] {
			continue
		}
		if state.Probes[node.ID].Usable(now) {
			copyNode := *node
			return &copyNode
		}
	}
	return nil
}

func (s *Server) deleteProxyVPNNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs   []string `json:"ids"`
		Scope string   `json:"scope"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 256<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	rotator, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	state, err := store.Snapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ids := append([]string(nil), body.IDs...)
	if strings.EqualFold(strings.TrimSpace(body.Scope), "unavailable") {
		ids = ids[:0]
		for _, node := range state.Nodes {
			if probe, ok := state.Probes[node.ID]; ok && probe.NodeID != "" && !probe.OK {
				ids = append(ids, node.ID)
			}
		}
	}
	if len(ids) == 0 {
		s.writeProxyVPNPayload(w, "没有可删除的节点（先执行一次节点检测，或勾选要删除的节点）")
		return
	}
	previousSelected := state.SelectedNodeID
	after, err := store.DeleteNodes(ids)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	removedSelected := false
	for _, id := range ids {
		if id == previousSelected {
			removedSelected = true
			break
		}
	}
	if rotator.Running() {
		s.syncProxyVPNRotationAfterChange()
	} else if removedSelected {
		if replacement := pickUsableProxyVPNNode(after, time.Now()); replacement != nil {
			if raw, err := replacement.Endpoint.URL(); err == nil {
				if err := s.applyProxyVPN(raw, replacement.ID); err == nil {
					_, _ = store.UpdateRotation(func(cfg *proxyvpn.RotationConfig) error {
						cfg.CurrentNodeID = replacement.ID
						return nil
					})
					_ = rotator.Reload()
				}
			}
		} else {
			_ = s.applyProxyVPN("", "")
		}
	}
	s.writeProxyVPNPayload(w, fmt.Sprintf("已删除 %d 个节点", len(ids)))
}

func (s *Server) toggleProxyVPNNode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	_, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.SetNodeEnabled(r.PathValue("id"), body.Enabled); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	if !body.Enabled {
		s.syncProxyVPNRotationAfterChange()
	}
	message := "节点已启用"
	if !body.Enabled {
		message = "节点已停用"
	}
	s.writeProxyVPNPayload(w, message)
}

func (s *Server) toggleProxyVPNSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	_, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.SetSubscriptionEnabled(r.PathValue("id"), body.Enabled); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	if !body.Enabled {
		s.syncProxyVPNRotationAfterChange()
	}
	message := "订阅已启用"
	if !body.Enabled {
		message = "订阅已停用，其节点不再参与轮换"
	}
	s.writeProxyVPNPayload(w, message)
}

func (s *Server) updateProxyVPNSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       *string `json:"name"`
		URL        *string `json:"url"`
		RefreshSec *int    `json:"refresh_sec"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	_, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	update := proxyvpn.SubscriptionUpdate{Name: body.Name, URL: body.URL, RefreshSec: body.RefreshSec}
	if _, err := store.UpdateSubscription(r.PathValue("id"), update); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "不存在") {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "订阅已更新")
}

// --- switch records --------------------------------------------------------

func (s *Server) clearProxyVPNSwitches(w http.ResponseWriter, _ *http.Request) {
	_, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.ClearSwitches(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, "出口切换记录已清空")
}

func (s *Server) deleteProxyVPNSwitches(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := decodeOptionalProxyVPNBody(w, r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效: "+err.Error())
		return
	}
	_, store, err := s.proxyVPNRotator()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.DeleteSwitches(body.IDs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeProxyVPNPayload(w, fmt.Sprintf("已删除 %d 条切换记录", len(body.IDs)))
}

// --- subscription auto refresh --------------------------------------------

func (s *Server) proxyVPNAutoRefreshLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Minute):
	}
	s.runDueProxyVPNSubscriptions(ctx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDueProxyVPNSubscriptions(ctx)
		}
	}
}

func (s *Server) runDueProxyVPNSubscriptions(ctx context.Context) {
	store, err := s.proxyVPNStore()
	if err != nil {
		return
	}
	state, err := store.Snapshot()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	type dueSubscription struct {
		subscription proxyvpn.Subscription
		last         int64
	}
	due := make([]dueSubscription, 0)
	for _, subscription := range state.Subscriptions {
		if !subscription.Enabled || subscription.RefreshSec < proxyvpn.MinRefreshSec {
			continue
		}
		lower := strings.ToLower(subscription.URL)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			continue
		}
		last := subscription.LastFetchAt
		if last == 0 || now-last >= int64(subscription.RefreshSec) {
			due = append(due, dueSubscription{subscription: subscription, last: last})
		}
	}
	if len(due) == 0 {
		return
	}
	sort.Slice(due, func(i, j int) bool { return due[i].last < due[j].last })
	if len(due) > 3 {
		due = due[:3]
	}
	rotator, _, _ := s.proxyVPNRotator()
	for _, item := range due {
		if ctx.Err() != nil {
			return
		}
		result, _, fetchErr := s.fetchProxyVPNSubscription(ctx, item.subscription.URL)
		if fetchErr == nil {
			if parseError := parseProxyVPNError(result); parseError != "" {
				fetchErr = errors.New(parseError)
			}
		}
		errorText := ""
		if fetchErr != nil {
			errorText = fetchErr.Error()
		}
		if _, err := store.ReplaceNodes(item.subscription.ID, result.Nodes, errorText); err != nil {
			log.Printf("[proxyvpn] 定时更新订阅 %s 失败: %v", item.subscription.Name, err)
			continue
		}
		if fetchErr != nil {
			log.Printf("[proxyvpn] 定时更新订阅 %s 失败: %s", item.subscription.Name, errorText)
			continue
		}
		log.Printf("[proxyvpn] 定时更新订阅 %s 完成：%d 个节点", item.subscription.Name, len(result.Nodes))
		if rotator == nil {
			continue
		}
		rotator.SyncCurrent(ctx)
		ids := make([]string, 0)
		if fresh, err := store.Snapshot(); err == nil {
			for _, node := range fresh.Nodes {
				if node.SubscriptionID == item.subscription.ID {
					ids = append(ids, node.ID)
				}
			}
		}
		// A full probe of a large refreshed list would issue one real handshake per
		// node; sample a bounded batch so the fresh pool becomes usable without
		// flooding the network from a background timer.
		if len(ids) > 0 {
			_, _, _ = rotator.StartProbeScope(ctx, 5, 32, ids, 40)
		}
	}
}
