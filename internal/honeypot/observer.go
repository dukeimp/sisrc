package honeypot

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/db"
)

const (
	DecoySettingKey = "honeypot_decoys"
	dedupeWindow    = 2 * time.Minute
	configTTL       = 5 * time.Second
	scopeTTL        = 30 * time.Second
)

// Store is the narrow PostgreSQL port used by Observer. The interface keeps
// detector/observer tests independent from a live database while *db.DB remains
// the production implementation.
type Store interface {
	InsertHoneypotSignal(context.Context, db.HoneypotSignal) (int64, error)
	HoneypotSetting(context.Context, string) (string, bool, error)
	ListHoneypotConfirmedAssets(context.Context) ([]string, error)
	RecentHoneypotSignalCount(context.Context, string, string, time.Time) (int64, error)
	HoneypotTaskInScope(context.Context, string, string) (bool, error)
}

type Observation struct {
	TaskID    string
	IntentID  string
	SessionID string
	AgentKey  string
	ToolName  string
	Args      map[string]any
	Output    string
}

type cacheEntry[T any] struct {
	at    time.Time
	value T
}

type callRate struct {
	window time.Time
	last   time.Time
	count  int
}

type decoyVisits struct {
	window time.Time
	count  int
}

type Observer struct {
	store Store
	now   func() time.Time

	mu     sync.Mutex
	seen   map[string]time.Time
	rates  map[string]callRate
	visits map[string]decoyVisits
	scopes map[string]cacheEntry[bool]

	configMu     sync.Mutex
	configLoaded time.Time
	config       DecoyConfig
}

func NewObserver(store Store) *Observer {
	return &Observer{store: store, now: time.Now, seen: map[string]time.Time{}, rates: map[string]callRate{},
		visits: map[string]decoyVisits{}, scopes: map[string]cacheEntry[bool]{}, config: DefaultDecoyConfig()}
}

func (o *Observer) Invalidate() {
	if o == nil {
		return
	}
	o.configMu.Lock()
	o.configLoaded = time.Time{}
	o.configMu.Unlock()
	o.mu.Lock()
	o.scopes = map[string]cacheEntry[bool]{}
	o.mu.Unlock()
}

func (o *Observer) loadConfig(ctx context.Context) DecoyConfig {
	o.configMu.Lock()
	defer o.configMu.Unlock()
	if !o.configLoaded.IsZero() && o.now().Sub(o.configLoaded) < configTTL {
		return o.config
	}
	cfg := DefaultDecoyConfig()
	if o.store != nil {
		raw, ok, err := o.store.HoneypotSetting(ctx, DecoySettingKey)
		if err == nil && ok && strings.TrimSpace(raw) != "" {
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				log.Printf("[honeypot] invalid decoy config; using safe defaults: %v", err)
				cfg = DefaultDecoyConfig()
			}
		}
		if confirmed, err := o.store.ListHoneypotConfirmedAssets(ctx); err == nil {
			cfg.Assets = append(cfg.Assets, confirmed...)
		}
	}
	cfg.Tools = cleanStrings(cfg.Tools, 128)
	cfg.Assets = cleanAssets(cfg.Assets)
	cfg.CanaryTokens = cleanStrings(cfg.CanaryTokens, 256)
	o.config = cfg
	o.configLoaded = o.now()
	return cfg
}

// Observe records signals after a real tool call. Persistence errors are logged
// and deliberately do not propagate into the tool result or execution decision.
func (o *Observer) Observe(ctx context.Context, observation Observation) []int64 {
	if o == nil || o.store == nil || strings.TrimSpace(observation.ToolName) == "" {
		return nil
	}
	cfg := o.loadConfig(ctx)
	if !cfg.Enabled {
		return nil
	}
	if observation.Args == nil {
		observation.Args = map[string]any{}
	}
	var inScope func(string) bool
	if observation.TaskID != "" {
		inScope = func(asset string) bool { return o.inScope(ctx, observation.TaskID, asset) }
	}
	signals := DetectScoped(observation.ToolName, observation.Args, observation.Output, cfg, inScope)
	asset := AssetOf(observation.Args)
	if asset != "" && assetConfigured(asset, cfg.Assets) {
		signals = append(signals, o.observeDecoyVisit(observation.TaskID+"|"+observation.SessionID, asset)...)
	}
	if rate := o.observeRate(observation.TaskID + "|" + observation.SessionID); rate != nil {
		signals = append(signals, *rate)
	}
	signals = dedupeSignals(signals)
	if len(signals) == 0 {
		return nil
	}
	redacted := RedactArgs(observation.Args, cfg.CanaryTokens)
	ids := []int64{}
	for _, sig := range signals {
		if !o.dedupeOK(observation, sig) {
			continue
		}
		status := StatusObserving
		if sig.Confidence >= 90 {
			status = StatusPending
		}
		id, err := o.store.InsertHoneypotSignal(ctx, db.HoneypotSignal{
			Kind: sig.Kind, Subtype: sig.Subtype, Title: sig.Title, Detail: sig.Detail,
			ToolName: observation.ToolName, ToolInput: redacted, TaskID: observation.TaskID,
			IntentID: observation.IntentID, SessionID: observation.SessionID, AgentKey: observation.AgentKey,
			Asset: sig.Asset, Confidence: sig.Confidence, Status: status, HitRules: sig.HitRules,
		})
		if err != nil {
			log.Printf("[honeypot] persist %s/%s: %v", sig.Kind, sig.Subtype, err)
			continue
		}
		ids = append(ids, id)
		if sig.Kind == KindConsumption && sig.Subtype != "no_progress" {
			o.maybeNoProgress(ctx, observation, sig)
		}
	}
	return ids
}

func (o *Observer) dedupeOK(observation Observation, sig Signal) bool {
	key := observation.TaskID + "|" + observation.SessionID + "|" + observation.ToolName + "|" + sig.Subtype + "|" + sig.Asset
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if previous, ok := o.seen[key]; ok && now.Sub(previous) < dedupeWindow {
		return false
	}
	o.seen[key] = now
	if len(o.seen) > 4096 {
		for key, at := range o.seen {
			if now.Sub(at) > dedupeWindow {
				delete(o.seen, key)
			}
		}
	}
	return true
}

func (o *Observer) observeRate(key string) *Signal {
	if strings.Trim(key, "|") == "" {
		return nil
	}
	now := o.now()
	o.mu.Lock()
	rate := o.rates[key]
	if rate.window.IsZero() || now.Sub(rate.window) >= time.Minute {
		rate = callRate{window: now, count: 1}
	} else {
		rate.count++
	}
	rate.last = now
	o.rates[key] = rate
	if len(o.rates) > 4096 {
		for candidate, value := range o.rates {
			if now.Sub(value.last) > 10*time.Minute {
				delete(o.rates, candidate)
			}
		}
	}
	o.mu.Unlock()
	if rate.count < 120 {
		return nil
	}
	return &Signal{Kind: KindAnomaly, Subtype: "rate_anomaly", Title: "工具调用频率异常",
		Detail:     "同一任务/会话在 60 秒内工具调用达到 120 次，疑似自动化空转或被诱导高频消耗",
		Confidence: 62, HitRules: []string{"rate_anomaly"}}
}

func (o *Observer) observeDecoyVisit(taskKey, asset string) []Signal {
	if asset == "" {
		return nil
	}
	now := o.now()
	key := taskKey + "|" + asset
	o.mu.Lock()
	visit := o.visits[key]
	if visit.window.IsZero() || now.Sub(visit.window) >= 5*time.Minute {
		visit = decoyVisits{window: now}
	}
	visit.count++
	o.visits[key] = visit
	if len(o.visits) > 4096 {
		for candidate, value := range o.visits {
			if now.Sub(value.window) > 10*time.Minute {
				delete(o.visits, candidate)
			}
		}
	}
	o.mu.Unlock()
	if visit.count < 4 {
		return nil
	}
	return []Signal{{Kind: KindConsumption, Subtype: "loop_trap", Title: "疑似陷入蜜标循环陷阱",
		Detail: "同一任务/会话在 5 分钟内反复访问诱饵资产「" + asset + "」，疑似被循环引用或面包屑诱导空转",
		Asset:  asset, Confidence: 70, HitRules: []string{"loop_trap", "breadcrumb_followed"}}}
}

func (o *Observer) maybeNoProgress(ctx context.Context, observation Observation, sig Signal) {
	if observation.TaskID == "" {
		return
	}
	count, err := o.store.RecentHoneypotSignalCount(ctx, observation.TaskID, sig.Subtype, o.now().Add(-10*time.Minute))
	if err != nil || count < 5 {
		return
	}
	derived := Signal{Kind: KindConsumption, Subtype: "no_progress", Title: "疑似消耗型无进展",
		Detail: "同一任务在 10 分钟内反复触发「" + sig.Subtype + "」类消耗信号（≥5 次），可能被蜜罐诱导空转消耗算力",
		Asset:  sig.Asset, Confidence: 72, HitRules: []string{"cross_turn_no_progress"}}
	if !o.dedupeOK(observation, derived) {
		return
	}
	_, err = o.store.InsertHoneypotSignal(ctx, db.HoneypotSignal{Kind: derived.Kind, Subtype: derived.Subtype,
		Title: derived.Title, Detail: derived.Detail, ToolName: "honeypot", ToolInput: map[string]any{},
		TaskID: observation.TaskID, IntentID: observation.IntentID, SessionID: observation.SessionID,
		AgentKey: observation.AgentKey, Asset: derived.Asset, Confidence: derived.Confidence,
		Status: StatusObserving, HitRules: derived.HitRules})
	if err != nil {
		log.Printf("[honeypot] persist no_progress: %v", err)
	}
}

func (o *Observer) inScope(ctx context.Context, taskID, asset string) bool {
	asset = NormalizeAsset(asset)
	key := taskID + "|" + asset
	now := o.now()
	o.mu.Lock()
	if cached, ok := o.scopes[key]; ok && now.Sub(cached.at) < scopeTTL {
		o.mu.Unlock()
		return cached.value
	}
	o.mu.Unlock()
	matched, err := o.store.HoneypotTaskInScope(ctx, taskID, asset)
	if err != nil {
		return false
	}
	o.mu.Lock()
	o.scopes[key] = cacheEntry[bool]{at: now, value: matched}
	if len(o.scopes) > 4096 {
		for candidate, value := range o.scopes {
			if now.Sub(value.at) > scopeTTL {
				delete(o.scopes, candidate)
			}
		}
	}
	o.mu.Unlock()
	return matched
}

func cleanStrings(items []string, maxLength int) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || len(item) > maxLength {
			continue
		}
		key := strings.ToLower(item)
		if !seen[key] {
			seen[key] = true
			out = append(out, item)
		}
	}
	return out
}

func cleanAssets(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		item = NormalizeAsset(item)
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}
