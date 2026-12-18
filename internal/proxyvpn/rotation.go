package proxyvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SwitchResult struct {
	OK      bool         `json:"ok"`
	Skipped bool         `json:"skipped,omitempty"`
	NodeID  string       `json:"node_id,omitempty"`
	Error   string       `json:"error,omitempty"`
	Event   *SwitchEvent `json:"event,omitempty"`
}

type rotationObservation struct{ reason, host string }

type Rotator struct {
	store   *Store
	probeFn ProbeFunc
	now     func() time.Time

	runOnce          sync.Once
	baseCtx          context.Context
	mu               sync.RWMutex
	cfg              RotationConfig
	local            *localProxy
	running          bool
	lastError        string
	nextRotate       time.Time
	nextFailover     time.Time
	current          atomic.Pointer[Node]
	switchMu         sync.Mutex
	observations     chan rotationObservation
	observationState *observationState
	trafficObserved  atomic.Pointer[func() bool]
	switchHook       atomic.Pointer[func()]

	probeMu      sync.Mutex
	probeCancel  context.CancelFunc
	probeRunning bool
	// probeLive is the in-memory progress of the current/last batch probe. The
	// store holds a throttled copy so the UI can poll without one full-state
	// write per node.
	probeLiveMu    sync.Mutex
	probeLive      *ProbeStatus
	probePending   []NodeProbeResult
	probeLastFlush time.Time
	probeFlushMu   sync.Mutex
}

func NewRotator(store *Store, probe ProbeFunc) *Rotator {
	if probe == nil {
		probe = ProbeNode
	}
	r := &Rotator{
		store: store, probeFn: probe, now: time.Now,
		observations: make(chan rotationObservation, 256), observationState: newObservationState(),
		cfg: DefaultRotationConfig(),
	}
	return r
}

// Run starts exactly one Server-context-owned scheduler. It does not change the
// global proxy; the server integration does that only on entry/exit.
func (r *Rotator) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	r.runOnce.Do(func() {
		r.baseCtx = ctx
		_ = r.Reload()
		r.mu.Lock()
		r.nextRotate = r.now().Add(time.Duration(r.cfg.IntervalSec) * time.Second)
		r.nextFailover = r.now().Add(time.Duration(r.cfg.FailoverProbeInterval) * time.Second)
		r.mu.Unlock()
		go r.worker(ctx)
	})
}

func (r *Rotator) worker(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer func() { _ = r.StopLocal() }()
	for {
		select {
		case <-ctx.Done():
			r.CancelProbe()
			return
		case observation := <-r.observations:
			r.switchAutomatic(ctx, observation.reason, observation.host)
		case <-ticker.C:
			r.runScheduled(ctx)
		}
	}
}

func (r *Rotator) runScheduled(ctx context.Context) {
	r.mu.RLock()
	cfg := r.cfg
	rotateDue := !r.nextRotate.IsZero() && !r.now().Before(r.nextRotate)
	failoverDue := !r.nextFailover.IsZero() && !r.now().Before(r.nextFailover)
	r.mu.RUnlock()
	if !r.Running() {
		return
	}
	// The listener always runs, but scheduled rotation / failover probing only
	// matters while at least one proxy switch (global traffic or LLM traffic) is
	// routing through it; otherwise keep the node selection quiet.
	if !cfg.EntryActive && !cfg.LLMEnabled {
		return
	}
	switch cfg.Mode {
	case "rotate":
		if rotateDue {
			r.switchAutomatic(ctx, "rotate", cfg.LastOutboundHost)
			r.mu.Lock()
			r.nextRotate = r.now().Add(time.Duration(cfg.IntervalSec) * time.Second)
			r.mu.Unlock()
		}
	case "failover":
		if failoverDue {
			r.probeCurrent(ctx)
			r.mu.Lock()
			r.nextFailover = r.now().Add(time.Duration(cfg.FailoverProbeInterval) * time.Second)
			r.mu.Unlock()
		}
	}
}

func (r *Rotator) Reload() error {
	state, err := r.store.Snapshot()
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cfg = state.Rotation
	if r.lastError == "" {
		r.lastError = state.Rotation.LastError
	}
	r.mu.Unlock()
	return nil
}

func (r *Rotator) Configure(cfg RotationConfig) error {
	cfg = normalizeRotationConfig(cfg)
	if err := ValidateRotationConfig(cfg); err != nil {
		return err
	}
	if err := r.store.SaveRotation(cfg); err != nil {
		return err
	}
	r.mu.Lock()
	r.cfg = cfg
	r.lastError = cfg.LastError
	r.nextRotate = r.now().Add(time.Duration(cfg.IntervalSec) * time.Second)
	r.nextFailover = r.now().Add(time.Duration(cfg.FailoverProbeInterval) * time.Second)
	r.mu.Unlock()
	return nil
}

// StartListener starts the local rotation listener without selecting or
// switching a node. The server starts it automatically with the process so the
// proxy switches only control whether traffic is routed to this listener.
func (r *Rotator) StartListener(ctx context.Context) (string, error) {
	r.Run(ctx)
	if err := r.Reload(); err != nil {
		return "", err
	}
	r.mu.Lock()
	if r.running && r.local != nil {
		url := r.cfg.ListenURL
		r.mu.Unlock()
		return url, nil
	}
	cfg := r.cfg
	listen := cfg.ListenURL
	if listen == "" {
		listen = "http://127.0.0.1:0"
	}
	r.mu.Unlock()
	proxy, err := startLocalProxy(ctx, listen, localHooks{
		current: r.currentNode,
		// When the MITM recording proxy is on, it sits in front of this listener
		// and the traffic observer reports one observation per captured request
		// (including decrypted HTTPS responses); counting the CONNECT tunnel here
		// as well would double count. With capture off this listener is the only
		// observer and sees plain HTTP requests and CONNECT tunnels.
		note: func(host string, header http.Header) {
			if r.TrafficObserved() || isInternalEgressRequest(header) {
				return
			}
			r.NoteOutbound(host)
		},
		response: r.ObserveResponse,
		failure: func(host string, err error) {
			if r.TrafficObserved() {
				return
			}
			r.ObserveError(host, err)
		},
		observeLocal: func() bool { return !r.TrafficObserved() },
	})
	if err != nil {
		r.setRuntimeError(err.Error())
		return "", err
	}
	actual := proxyURLFromAddr(proxy.ln.Addr().String())
	cfg.ListenURL = actual
	cfg.LastError = ""
	if err := r.store.SaveRotation(cfg); err != nil {
		_ = proxy.Close()
		return "", err
	}
	r.mu.Lock()
	r.local = proxy
	r.running = true
	r.cfg = cfg
	r.lastError = ""
	r.nextRotate = r.now().Add(time.Duration(cfg.IntervalSec) * time.Second)
	r.nextFailover = r.now().Add(time.Duration(cfg.FailoverProbeInterval) * time.Second)
	r.mu.Unlock()
	return actual, nil
}

// StartLocal starts the listener and immediately selects the initial usable
// node ("start" event). Activation obeys the same strict fresh-probe whitelist
// as later switches.
func (r *Rotator) StartLocal(ctx context.Context) (string, error) {
	actual, err := r.StartListener(ctx)
	if err != nil {
		return "", err
	}
	result := r.ensureCurrent(context.Background(), "start")
	if result.Error != "" && !result.Skipped {
		r.setRuntimeError(result.Error)
	}
	return actual, nil
}

// HasActiveNode reports whether the listener has a node it can actually
// forward through right now (fresh probe and enabled).
func (r *Rotator) HasActiveNode() bool {
	return r.Running() && r.current.Load() != nil
}

func proxyURLFromAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return "http://" + net.JoinHostPort(host, port)
}

func (r *Rotator) StopLocal() error {
	r.mu.Lock()
	proxy := r.local
	r.local = nil
	r.running = false
	r.mu.Unlock()
	r.current.Store(nil)
	if proxy != nil {
		return proxy.Close()
	}
	return nil
}

func (r *Rotator) Running() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.running && r.local != nil
}

func (r *Rotator) ListenURL() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.ListenURL
}

func (r *Rotator) currentNode() *Node {
	if !r.Running() {
		return nil
	}
	return r.current.Load()
}

func (r *Rotator) CurrentNodeID() string {
	if node := r.current.Load(); node != nil {
		return node.ID
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.CurrentNodeID
}

func (r *Rotator) SetTrafficObserved(fn func() bool) {
	if fn == nil {
		r.trafficObserved.Store(nil)
		return
	}
	r.trafficObserved.Store(&fn)
}

func (r *Rotator) TrafficObserved() bool {
	fn := r.trafficObserved.Load()
	return fn != nil && (*fn)()
}

func (r *Rotator) setRuntimeError(text string) {
	r.mu.Lock()
	r.lastError = text
	r.cfg.LastError = text
	r.mu.Unlock()
	_, _ = r.store.UpdateRotation(func(cfg *RotationConfig) error { cfg.LastError = text; return nil })
}

func (r *Rotator) NoteOutbound(host string) {
	if !r.Running() {
		return
	}
	host = normalizedObservationHost(host)
	r.mu.Lock()
	r.cfg.RequestCount++
	r.cfg.RequestSeen++
	r.cfg.LastOutboundHost = host
	count := r.cfg.RequestCount
	seen := r.cfg.RequestSeen
	threshold := r.cfg.RequestThreshold
	mode := r.cfg.Mode
	if mode == "count" && seen >= int64(threshold) {
		r.cfg.RequestSeen = 0
		seen = 0
	}
	r.mu.Unlock()
	_, err := r.store.UpdateRotation(func(cfg *RotationConfig) error {
		cfg.RequestCount = count
		cfg.RequestSeen = seen
		cfg.LastOutboundHost = host
		return nil
	})
	if err != nil {
		r.setRuntimeError("持久化请求计数失败: " + err.Error())
		return
	}
	if mode == "count" && seen == 0 && count > 0 {
		r.enqueue("count", host)
	}
}

func (r *Rotator) enqueue(reason, host string) {
	select {
	case r.observations <- rotationObservation{reason: reason, host: normalizedObservationHost(host)}:
	default:
		// A full queue already contains ample switch signals; never block traffic.
	}
}

func (r *Rotator) ObserveResponse(host string, headers http.Header) {
	host = normalizedObservationHost(host)
	r.observationState.resetFailure(host)
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if !r.Running() || !AutomaticMode(cfg.Mode) || !cfg.WAFEnabled {
		return
	}
	signal := DetectWAFSignal(headers)
	if signal == "" {
		return
	}
	if r.observationState.waf(host, signal, r.now(), cfg.WAFThreshold, time.Duration(cfg.WAFWindowSec)*time.Second) {
		r.enqueue("waf_"+signal, host)
	}
}

func (r *Rotator) ObserveError(host string, _ error) {
	host = normalizedObservationHost(host)
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if !r.Running() || !AutomaticMode(cfg.Mode) {
		return
	}
	// A short post-switch grace/cooldown and a per-host consecutive streak keep
	// target-wide outages from causing a node-switch loop.
	if cfg.LastSwitchAt > 0 && r.now().Sub(time.Unix(cfg.LastSwitchAt, 0)) < time.Duration(cfg.CooldownSec)*time.Second {
		return
	}
	if r.observationState.failure(host, r.now(), cfg.FailoverThreshold, time.Duration(cfg.WAFWindowSec)*time.Second) {
		r.enqueue("request_error", host)
	}
}

func (r *Rotator) switchAutomatic(ctx context.Context, reason, host string) {
	r.mu.RLock()
	automatic := AutomaticMode(r.cfg.Mode) && r.running
	r.mu.RUnlock()
	if !automatic {
		return
	}
	_ = r.SwitchNext(ctx, reason, host, true)
}

func (r *Rotator) ensureCurrent(ctx context.Context, reason string) SwitchResult {
	state, err := r.store.Snapshot()
	if err != nil {
		return SwitchResult{Error: err.Error()}
	}
	current := state.Rotation.CurrentNodeID
	if current == "" {
		// Older state only tracked SelectedNodeID; honour a manually selected node
		// as the initial rotation member instead of skipping it.
		current = state.SelectedNodeID
	}
	for _, node := range enabledNodes(state) {
		if node.ID == current && state.Probes[current].Usable(r.now()) {
			copyNode := node
			r.current.Store(&copyNode)
			if state.Rotation.CurrentNodeID != current {
				_, _ = r.store.UpdateRotation(func(cfg *RotationConfig) error {
					cfg.CurrentNodeID = current
					return nil
				})
			}
			return SwitchResult{OK: true, NodeID: current}
		}
	}
	r.current.Store(nil)
	return r.SwitchNext(ctx, reason, state.Rotation.LastOutboundHost, false)
}

func (r *Rotator) SwitchNext(ctx context.Context, reason, host string, automatic bool) SwitchResult {
	return r.switchTo(ctx, "", reason, host, automatic)
}

func (r *Rotator) SelectNode(ctx context.Context, id string) SwitchResult {
	return r.switchTo(ctx, id, "manual_select", "", false)
}

func (r *Rotator) switchTo(ctx context.Context, preferred, reason, host string, automatic bool) SwitchResult {
	r.switchMu.Lock()
	defer r.switchMu.Unlock()
	if !r.Running() {
		return SwitchResult{Error: "本地轮换入口未运行"}
	}
	state, err := r.store.Snapshot()
	if err != nil {
		return SwitchResult{Error: err.Error()}
	}
	cfg := state.Rotation
	if automatic && !AutomaticMode(cfg.Mode) {
		return SwitchResult{Error: "当前为 manual 模式"}
	}
	now := r.now()
	if automatic && reactiveSwitchReason(reason) && cfg.LastSwitchAt > 0 && now.Sub(time.Unix(cfg.LastSwitchAt, 0)) < time.Duration(cfg.CooldownSec)*time.Second {
		return SwitchResult{OK: false, Skipped: true, NodeID: cfg.CurrentNodeID, Error: "自动切换冷却中"}
	}
	nodes := enabledNodes(state)
	usable := make([]Node, 0, len(nodes))
	for _, node := range nodes {
		if state.Probes[node.ID].Usable(now) {
			usable = append(usable, node)
		}
	}
	currentUsable := false
	for _, node := range usable {
		if node.ID == cfg.CurrentNodeID {
			currentUsable = true
			break
		}
	}
	if !currentUsable && cfg.CurrentNodeID != "" {
		r.current.Store(nil)
		cfg.CurrentNodeID = ""
	}
	if len(usable) == 0 {
		return r.skipNoUsable(cfg, state, reason, host, "没有 30 分钟内真实探测成功的启用节点，本次不切换")
	}
	var next *Node
	if preferred != "" {
		for i := range usable {
			if usable[i].ID == preferred {
				next = &usable[i]
				break
			}
		}
		if next == nil {
			return SwitchResult{Error: "目标节点不存在、已停用或没有 30 分钟内的成功探测"}
		}
	} else {
		start := -1
		for i := range usable {
			if usable[i].ID == cfg.CurrentNodeID {
				start = i
				break
			}
		}
		for step := 1; step <= len(usable); step++ {
			candidate := &usable[(start+step+len(usable))%len(usable)]
			if candidate.ID != cfg.CurrentNodeID {
				next = candidate
				break
			}
		}
	}
	if next == nil {
		return r.skipNoUsable(cfg, state, reason, host, "没有另一个可切换的新鲜可用节点，保留当前节点")
	}
	if err := next.Endpoint.Validate(); err != nil {
		return SwitchResult{Error: "目标节点配置无效: " + err.Error(), NodeID: cfg.CurrentNodeID}
	}
	from := cfg.CurrentNodeID
	event := SwitchEvent{
		FromNodeID: from, ToNodeID: next.ID, Reason: reason,
		Host: normalizedObservationHost(host), Time: now.Unix(), Detail: "切换成功；目标节点有 30 分钟内的真实探测成功结论",
		FromExitIP: state.Probes[from].ExitIP, ToExitIP: state.Probes[next.ID].ExitIP,
		ExitIP: state.Probes[next.ID].ExitIP, IPVerified: state.Probes[next.ID].OK && state.Probes[next.ID].ExitIP != "",
	}
	cfg.CurrentNodeID = next.ID
	cfg.LastSwitchAt = now.Unix()
	cfg.RequestSeen = 0
	cfg.FailCount = 0
	cfg.LastError = ""
	if err := r.store.CommitSwitch(cfg, event); err != nil {
		return SwitchResult{Error: "切换未生效，持久化失败: " + err.Error(), NodeID: from}
	}
	copy := *next
	r.current.Store(&copy)
	r.mu.Lock()
	r.cfg = cfg
	r.lastError = ""
	r.mu.Unlock()
	r.observationState.switched(event.Host)
	r.fireSwitchHook()
	return SwitchResult{OK: true, NodeID: next.ID, Event: &event}
}

func (r *Rotator) skipNoUsable(cfg RotationConfig, state State, reason, host, detail string) SwitchResult {
	now := r.now()
	event := SwitchEvent{
		FromNodeID: cfg.CurrentNodeID, ToNodeID: cfg.CurrentNodeID,
		Reason: "skip_no_usable", Host: normalizedObservationHost(host), Time: now.Unix(),
		FromExitIP: state.Probes[cfg.CurrentNodeID].ExitIP, ToExitIP: state.Probes[cfg.CurrentNodeID].ExitIP,
		ExitIP: state.Probes[cfg.CurrentNodeID].ExitIP, IPVerified: state.Probes[cfg.CurrentNodeID].OK && state.Probes[cfg.CurrentNodeID].ExitIP != "",
		Detail: detail + "（触发原因：" + reason + "）", SkipNoUsable: true,
	}
	cfg.LastError = detail
	var err error
	if cfg.LastSkipAt == 0 || now.Unix()-cfg.LastSkipAt >= 60 {
		cfg.LastSkipAt = now.Unix()
		err = r.store.CommitSwitch(cfg, event)
	} else {
		err = r.store.SaveRotation(cfg)
	}
	if err != nil {
		return SwitchResult{Error: err.Error(), Skipped: true, NodeID: cfg.CurrentNodeID}
	}
	r.mu.Lock()
	r.cfg = cfg
	r.lastError = detail
	r.mu.Unlock()
	return SwitchResult{OK: false, Skipped: true, NodeID: cfg.CurrentNodeID, Error: detail, Event: &event}
}

// reactiveSwitchReason reports whether a switch is triggered by a failure
// signal rather than by the configured schedule. The post-switch cooldown only
// throttles reactive switches: time rotation already has its own interval and
// count rotation its own request budget, so a 10s rotate interval or a small
// request threshold must not be swallowed by the default cooldown.
func reactiveSwitchReason(reason string) bool {
	return reason == "request_error" || reason == "failover" || strings.HasPrefix(reason, "waf_")
}

func enabledNodes(state State) []Node {
	enabledSubscriptions := map[string]bool{}
	for _, subscription := range state.Subscriptions {
		enabledSubscriptions[subscription.ID] = subscription.Enabled
	}
	out := make([]Node, 0, len(state.Nodes))
	for _, node := range state.Nodes {
		if node.Enabled && enabledSubscriptions[node.SubscriptionID] {
			out = append(out, node)
		}
	}
	return out
}

func (r *Rotator) Status() (RotationStatus, ProbeStatus, []SwitchEvent, State, error) {
	// Read the live probe snapshot BEFORE the store snapshot. A finished batch
	// holds probeLiveMu while flushing its final results, so seeing Running=false
	// here guarantees the following store snapshot already contains them.
	live := r.probeLiveSnapshot()
	state, err := r.store.Snapshot()
	if err != nil {
		return RotationStatus{}, ProbeStatus{}, nil, State{}, err
	}
	status := state.Rotation.Status()
	status.Running = r.Running()
	r.mu.RLock()
	if r.lastError != "" {
		status.LastError = r.lastError
	}
	r.mu.RUnlock()
	for _, node := range enabledNodes(state) {
		if state.Probes[node.ID].Usable(r.now()) {
			status.UsableCount++
		}
	}
	if !status.Running {
		status.CurrentNodeID = state.Rotation.CurrentNodeID
	}
	probe := state.Probe
	if live != nil {
		probe = *live
	}
	return status, probe, state.Switches, state, nil
}

// SetSwitchHook installs one process-local callback fired after a node switch
// is committed. The server uses it to expire the cached egress-IP card so the
// sidebar immediately re-probes through the new node.
func (r *Rotator) SetSwitchHook(fn func()) {
	if fn == nil {
		r.switchHook.Store(nil)
		return
	}
	r.switchHook.Store(&fn)
}

func (r *Rotator) fireSwitchHook() {
	if fn := r.switchHook.Load(); fn != nil {
		(*fn)()
	}
}

// SyncCurrent re-validates the in-memory upstream after node/subscription edits.
// It keeps a still-fresh usable current node and otherwise selects the next
// usable node. While the local listener is stopped it is a no-op.
func (r *Rotator) SyncCurrent(ctx context.Context) SwitchResult {
	if err := r.Reload(); err != nil {
		return SwitchResult{Error: err.Error()}
	}
	if !r.Running() {
		r.current.Store(nil)
		return SwitchResult{}
	}
	state, err := r.store.Snapshot()
	if err != nil {
		return SwitchResult{Error: err.Error()}
	}
	now := r.now()
	current := r.current.Load()
	if current != nil {
		for _, node := range enabledNodes(state) {
			if node.ID == current.ID {
				if state.Probes[node.ID].Usable(now) {
					copy := node
					r.current.Store(&copy)
					return SwitchResult{OK: true, NodeID: node.ID}
				}
				break
			}
		}
		r.current.Store(nil)
	}
	return r.ensureCurrent(ctx, "sync")
}

// ProbeRunning reports whether a batch probe batch is currently executing.
func (r *Rotator) ProbeRunning() bool {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	return r.probeRunning
}

func (r *Rotator) probeCurrent(ctx context.Context) {
	node := r.current.Load()
	if node == nil {
		r.setRuntimeError("failover 探测跳过：当前没有可用节点")
		r.switchAutomatic(ctx, "failover", "")
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	result := r.probeFn(probeCtx, *node, r.currentProbeURL())
	cancel()
	if ctx.Err() == nil {
		_ = r.store.RecordProbe(result)
	}
	now := r.now().Unix()
	cfg, err := r.store.UpdateRotation(func(cfg *RotationConfig) error {
		cfg.LastProbeAt = now
		cfg.LastProbeOK = result.OK
		cfg.LastProbeError = result.Reason
		if result.OK {
			cfg.LastProbeError = ""
			cfg.FailCount = 0
		} else {
			cfg.FailCount++
		}
		return nil
	})
	if err != nil {
		r.setRuntimeError(err.Error())
		return
	}
	r.mu.Lock()
	r.cfg = cfg
	r.mu.Unlock()
	if !result.OK && cfg.FailCount >= cfg.FailoverThreshold {
		r.switchAutomatic(context.Background(), "failover", cfg.LastOutboundHost)
	}
}

func (r *Rotator) currentProbeURL() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.ProbeURL
}

func (r *Rotator) ValidateListenLoopback() error {
	raw := r.ListenURL()
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return errors.New("轮换监听必须是回环 HTTP URL")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("轮换监听端口无效")
	}
	return nil
}
