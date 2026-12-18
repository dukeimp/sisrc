package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/dukeimp/sisrc/internal/db"
	"github.com/dukeimp/sisrc/internal/llmrec"
)

const (
	assistantConfigKey  = "assistant.config.v1"
	assistantRecordsKey = "assistant.records.v1"
	assistantMaxRecords = 200
)

// assistantConfig is persisted as one JSON value in PostgreSQL settings. Every
// action which can change execution state is deny-by-default; enabling the
// assistant alone only enables read-only observation and chat.
type assistantConfig struct {
	Enabled               bool            `json:"enabled"`
	Realtime              bool            `json:"realtime"`
	Quiet                 bool            `json:"quiet"`
	ProfileID             int64           `json:"profile_id"`
	Notifications         map[string]bool `json:"notifications"`
	MinSeverity           string          `json:"min_severity"`
	AuthorizedActions     []string        `json:"authorized_actions"`
	AutoApprove           bool            `json:"auto_approve"`
	ApprovalPolicy        string          `json:"approval_policy"` // deny | model
	ApprovalTools         []string        `json:"approval_tools"`
	AutoResume            bool            `json:"auto_resume"`
	ResumeTaskIDs         []string        `json:"resume_task_ids"`
	AutoHoneypot          bool            `json:"auto_honeypot"`
	HoneypotSubtypes      []string        `json:"honeypot_subtypes"`
	HoneypotMinConfidence float64         `json:"honeypot_min_confidence"`
}

type assistantCatalogItem struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Supported   bool   `json:"supported"`
	Risk        string `json:"risk,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type assistantProfile struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Model      string `json:"model"`
	Format     string `json:"format"`
	Active     bool   `json:"active"`
	Configured bool   `json:"configured"`
}

type assistantRecord struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Title     string         `json:"title"`
	Detail    string         `json:"detail,omitempty"`
	Status    string         `json:"status"` // observed | succeeded | failed | skipped
	Source    string         `json:"source"` // event | manual | auto
	TargetID  string         `json:"target_id,omitempty"`
	TaskID    string         `json:"task_id,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	Data      map[string]any `json:"data,omitempty"`
}

type assistantTaskStatus struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Status            string `json:"status"`
	Paused            bool   `json:"paused"`
	Queued            bool   `json:"queued"`
	LLMFailoverState  string `json:"llm_failover_state,omitempty"`
	LLMFailoverReason string `json:"llm_failover_reason,omitempty"`
}

type assistantRuntime struct {
	startOnce sync.Once

	mu             sync.Mutex
	lastPoll       time.Time
	lastError      string
	initialized    bool
	activeLast     bool
	lastFindingID  int64
	lastHoneypotID int64
	taskStates     map[string]string
	approvalSeen   map[int64]bool
	attempts       map[string]time.Time

	subsMu sync.Mutex
	subs   map[chan assistantRecord]struct{}
}

var assistantRuntimes sync.Map // map[*Server]*assistantRuntime; avoids expanding shared Server

var assistantEventCatalog = []assistantCatalogItem{
	{Key: "task.created", Label: "任务创建", Description: "发现新的任务"},
	{Key: "task.paused", Label: "任务暂停", Description: "任务从运行状态变为暂停"},
	{Key: "task.resumed", Label: "任务续跑", Description: "暂停任务重新进入运行或排队"},
	{Key: "task.finished", Label: "任务完成", Description: "任务进入完成终态"},
	{Key: "task.failed", Label: "任务失败", Description: "任务进入失败或超时终态"},
	{Key: "task.llm_error", Label: "任务模型异常", Description: "任务模型链耗尽"},
	{Key: "finding.created", Label: "新发现", Description: "发现新的漏洞记录，可按最低级别过滤"},
	{Key: "approval.pending", Label: "待审批请求", Description: "工具调用进入人工审批队列"},
	{Key: "honeypot.signal", Label: "蜜罐新信号", Description: "反 AI 蜜罐写入新信号"},
	{Key: "assistant.action", Label: "助手动作结果", Description: "手动或自动动作的真实执行结果"},
}

var assistantActionCatalog = []assistantCatalogItem{
	{Key: "task.resume", Label: "续跑暂停任务", Description: "调用现有任务控制与并发准入", Supported: true, Risk: "high"},
	{Key: "approval.allow", Label: "允许待审批工具", Description: "解除一次拦截并允许原工具调用继续", Supported: true, Risk: "critical"},
	{Key: "approval.deny", Label: "拒绝待审批工具", Description: "拒绝一次拦截的工具调用", Supported: true, Risk: "medium"},
	{Key: "honeypot.confirm", Label: "确认蜜罐信号", Description: "确认信号，并按现有逻辑加入确认资产及任务 deny 约束", Supported: true, Risk: "high"},
	{Key: "honeypot.dismiss", Label: "排除蜜罐信号", Description: "把信号标记为 dismissed", Supported: true, Risk: "medium"},
	{Key: "finding.fix", Label: "自动修复漏洞", Description: "SISRC 没有通用漏洞修复执行器", Supported: false, Reason: "无后端修复能力，不能伪造修复结果"},
	{Key: "network.block", Label: "网络封禁", Description: "SISRC 没有防火墙/网络封禁执行器", Supported: false, Reason: "蜜罐确认只写平台约束，不等同网络封禁"},
}

func defaultAssistantConfig() assistantConfig {
	notifications := map[string]bool{}
	for _, item := range assistantEventCatalog {
		notifications[item.Key] = item.Key != "assistant.action"
	}
	return assistantConfig{
		Realtime: true, Notifications: notifications, ApprovalPolicy: "deny",
		AuthorizedActions: []string{}, ApprovalTools: []string{}, ResumeTaskIDs: []string{},
		HoneypotSubtypes: []string{}, HoneypotMinConfidence: 95,
	}
}

func normalizeAssistantConfig(cfg assistantConfig) (assistantConfig, error) {
	if cfg.Notifications == nil {
		cfg.Notifications = map[string]bool{}
	}
	validEvents := map[string]bool{}
	for _, item := range assistantEventCatalog {
		validEvents[item.Key] = true
	}
	for key := range cfg.Notifications {
		if !validEvents[key] {
			return cfg, fmt.Errorf("未知通知事件 %q", key)
		}
	}
	switch cfg.MinSeverity {
	case "", "low", "medium", "high", "critical":
	default:
		return cfg, errors.New("min_severity 必须是 low / medium / high / critical 或空")
	}
	// 助手不暴露 profile 绑定：始终跟随当前激活的 LLM profile。
	// 忽略历史配置中可能存在的非零 profile_id，避免残留绑定继续生效。
	cfg.ProfileID = 0
	validActions := map[string]bool{}
	for _, item := range assistantActionCatalog {
		if item.Supported {
			validActions[item.Key] = true
		}
	}
	var err error
	cfg.AuthorizedActions, err = cleanAssistantStrings(cfg.AuthorizedActions, 20, 64, false)
	if err != nil {
		return cfg, fmt.Errorf("authorized_actions: %w", err)
	}
	authorized := map[string]bool{}
	for _, action := range cfg.AuthorizedActions {
		if !validActions[action] {
			return cfg, fmt.Errorf("不支持或未实现的动作 %q", action)
		}
		authorized[action] = true
	}
	cfg.ApprovalTools, err = cleanAssistantStrings(cfg.ApprovalTools, 100, 128, false)
	if err != nil {
		return cfg, fmt.Errorf("approval_tools: %w", err)
	}
	for _, tool := range cfg.ApprovalTools {
		if !honeypotToolName.MatchString(tool) || tool == "*" {
			return cfg, fmt.Errorf("无效审批工具名 %q；只允许精确工具名", tool)
		}
	}
	cfg.ResumeTaskIDs, err = cleanAssistantStrings(cfg.ResumeTaskIDs, 100, 128, false)
	if err != nil {
		return cfg, fmt.Errorf("resume_task_ids: %w", err)
	}
	for i, raw := range cfg.ResumeTaskIDs {
		id, ok := canonicalTaskID(raw)
		if !ok {
			return cfg, fmt.Errorf("无效续跑任务 ID %q", raw)
		}
		cfg.ResumeTaskIDs[i] = id
	}
	cfg.HoneypotSubtypes, err = cleanAssistantStrings(cfg.HoneypotSubtypes, 50, 128, false)
	if err != nil {
		return cfg, fmt.Errorf("honeypot_subtypes: %w", err)
	}
	if cfg.HoneypotMinConfidence < 0 || cfg.HoneypotMinConfidence > 100 {
		return cfg, errors.New("honeypot_min_confidence 必须在 0-100 之间")
	}
	switch cfg.ApprovalPolicy {
	case "", "deny":
		cfg.ApprovalPolicy = "deny"
	case "model":
	default:
		return cfg, errors.New("approval_policy 必须是 deny 或 model")
	}
	if cfg.AutoApprove {
		if len(cfg.ApprovalTools) == 0 {
			return cfg, errors.New("启用自动审批前必须填写精确的 approval_tools，不允许全工具放行")
		}
		if cfg.ApprovalPolicy == "deny" && !authorized["approval.deny"] {
			return cfg, errors.New("自动拒绝需要先授权 approval.deny")
		}
		if cfg.ApprovalPolicy == "model" && (!authorized["approval.allow"] || !authorized["approval.deny"]) {
			return cfg, errors.New("模型自动审批需要同时授权 approval.allow 和 approval.deny")
		}
	}
	if cfg.AutoResume {
		if !authorized["task.resume"] {
			return cfg, errors.New("自动续跑需要先授权 task.resume")
		}
		if len(cfg.ResumeTaskIDs) == 0 {
			return cfg, errors.New("自动续跑必须限定 resume_task_ids，不能默认续跑全部任务")
		}
	}
	if cfg.AutoHoneypot {
		if !authorized["honeypot.confirm"] {
			return cfg, errors.New("自动蜜罐确认需要先授权 honeypot.confirm")
		}
		if len(cfg.HoneypotSubtypes) == 0 {
			return cfg, errors.New("自动蜜罐确认必须限定 honeypot_subtypes")
		}
		if cfg.HoneypotMinConfidence < 90 {
			return cfg, errors.New("自动蜜罐确认的置信度门槛不能低于 90")
		}
	}
	return cfg, nil
}

func cleanAssistantStrings(values []string, maxItems, maxLen int, allowEmpty bool) ([]string, error) {
	if len(values) > maxItems {
		return nil, fmt.Errorf("最多 %d 项", maxItems)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" && !allowEmpty {
			return nil, errors.New("不能包含空字符串")
		}
		if len([]rune(value)) > maxLen || strings.ContainsAny(value, "\x00\r\n") {
			return nil, fmt.Errorf("%q 长度或字符无效", value)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out, nil
}

func (s *Server) assistantRuntime() *assistantRuntime {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	if existing, ok := assistantRuntimes.Load(s); ok {
		return existing.(*assistantRuntime)
	}
	rt := &assistantRuntime{taskStates: map[string]string{}, approvalSeen: map[int64]bool{}, attempts: map[string]time.Time{}, subs: map[chan assistantRecord]struct{}{}}
	actual, _ := assistantRuntimes.LoadOrStore(s, rt)
	return actual.(*assistantRuntime)
}

// registerAssistantRoutes is the sole Handler integration point. The whole mux
// is subsequently wrapped by requireAuth, including SSE and action execution.
func (s *Server) registerAssistantRoutes(mux *http.ServeMux) {
	if rt := s.assistantRuntime(); rt != nil {
		rt.startOnce.Do(func() { s.goBackground(func() { rt.run(s) }) })
	}
	mux.HandleFunc("GET /api/assistant/settings", s.assistantGetSettings)
	mux.HandleFunc("PUT /api/assistant/settings", s.assistantPutSettings)
	mux.HandleFunc("GET /api/assistant/status", s.assistantStatus)
	mux.HandleFunc("GET /api/assistant/records", s.assistantRecords)
	mux.HandleFunc("DELETE /api/assistant/records", s.assistantClearRecords)
	mux.HandleFunc("GET /api/assistant/events", s.assistantEvents)
	mux.HandleFunc("POST /api/assistant/chat", s.assistantChat)
	mux.HandleFunc("POST /api/assistant/actions/execute", s.assistantExecuteAction)
}

func (s *Server) assistantDB(w http.ResponseWriter) (*db.DB, *assistantRuntime) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil
	}
	rt := s.assistantRuntime()
	if rt == nil {
		writeErr(w, http.StatusServiceUnavailable, "助手运行器不可用")
		return nil, nil
	}
	return pg, rt
}

func loadAssistantConfig(pg *db.DB) (assistantConfig, error) {
	cfg := defaultAssistantConfig()
	raw, ok, err := pg.GetSetting(assistantConfigKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("助手配置损坏: %w", err)
	}
	return normalizeAssistantConfig(cfg)
}

func (s *Server) assistantProfiles() []assistantProfile {
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return []assistantProfile{}
	}
	out := make([]assistantProfile, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, assistantProfile{ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format, Active: p.IsDefault, Configured: p.APIKeyHint != ""})
	}
	return out
}

func (s *Server) assistantGetSettings(w http.ResponseWriter, r *http.Request) {
	pg, _ := s.assistantDB(w)
	if pg == nil {
		return
	}
	cfg, err := loadAssistantConfig(pg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"config": cfg, "profiles": s.assistantProfiles(), "events": assistantEventCatalog,
		"actions": assistantActionCatalog, "storage": "postgresql.settings",
	})
}

func decodeAssistantJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("请求体只能包含一个 JSON 对象")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("请求体只能包含一个 JSON 对象")
	}
	return nil
}

func (s *Server) assistantPutSettings(w http.ResponseWriter, r *http.Request) {
	pg, _ := s.assistantDB(w)
	if pg == nil {
		return
	}
	var cfg assistantConfig
	if err := decodeAssistantJSON(w, r, &cfg); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	cfg, err := normalizeAssistantConfig(cfg)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	for _, id := range cfg.ResumeTaskIDs {
		if _, ok := s.m.Task(id); !ok {
			writeErr(w, 422, "续跑任务不存在: "+id)
			return
		}
	}
	raw, _ := json.Marshal(cfg)
	if err := pg.SetSetting(assistantConfigKey, string(raw)); err != nil {
		writeErr(w, 500, "保存助手配置失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"config": cfg})
}

func assistantRecordList(pg *db.DB) ([]assistantRecord, error) {
	raw, ok, err := pg.GetSetting(assistantRecordsKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return []assistantRecord{}, err
	}
	var records []assistantRecord
	if err := json.Unmarshal([]byte(raw), &records); err != nil {
		return nil, fmt.Errorf("助手记录损坏: %w", err)
	}
	return records, nil
}

// appendAssistantRecord uses the settings CAS helper so a burst of events cannot
// silently overwrite a concurrent action result. Only the newest 200 are kept.
func appendAssistantRecord(pg *db.DB, rt *assistantRuntime, record *assistantRecord) error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if record.ID == "" {
		record.ID = strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	for attempt := 0; attempt < 8; attempt++ {
		previous, _, err := pg.GetSetting(assistantRecordsKey)
		if err != nil {
			return err
		}
		records := []assistantRecord{}
		if strings.TrimSpace(previous) != "" {
			if err := json.Unmarshal([]byte(previous), &records); err != nil {
				return fmt.Errorf("助手记录损坏: %w", err)
			}
		}
		records = append([]assistantRecord{*record}, records...)
		if len(records) > assistantMaxRecords {
			records = records[:assistantMaxRecords]
		}
		next, _ := json.Marshal(records)
		if previous == "" {
			if err := pg.SetSetting(assistantRecordsKey, string(next)); err != nil {
				return err
			}
			return nil
		}
		changed, err := pg.ReplaceSettingIfUnchanged(assistantRecordsKey, previous, string(next))
		if err != nil {
			return err
		}
		if changed {
			return nil
		}
	}
	return errors.New("助手记录并发写入冲突，请刷新后确认实际执行状态")
}

func (s *Server) assistantRecords(w http.ResponseWriter, r *http.Request) {
	pg, _ := s.assistantDB(w)
	if pg == nil {
		return
	}
	records, err := assistantRecordList(pg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	limit := min(max(atoiDefault(r.URL.Query().Get("limit"), 100), 1), assistantMaxRecords)
	if len(records) > limit {
		records = records[:limit]
	}
	writeJSON(w, 200, map[string]any{"items": records})
}

func (s *Server) assistantClearRecords(w http.ResponseWriter, r *http.Request) {
	pg, rt := s.assistantDB(w)
	if pg == nil {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if err := pg.SetSetting(assistantRecordsKey, "[]"); err != nil {
		writeErr(w, 500, "清空助手记录失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (rt *assistantRuntime) publish(record assistantRecord) {
	rt.subsMu.Lock()
	defer rt.subsMu.Unlock()
	for ch := range rt.subs {
		select {
		case ch <- record:
		default: // a slow browser must not block actions or the watcher
		}
	}
}

func (s *Server) assistantEvents(w http.ResponseWriter, r *http.Request) {
	_, rt := s.assistantDB(w)
	if rt == nil {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "当前连接不支持 SSE")
		return
	}
	ch := make(chan assistantRecord, 32)
	rt.subsMu.Lock()
	rt.subs[ch] = struct{}{}
	rt.subsMu.Unlock()
	defer func() {
		rt.subsMu.Lock()
		delete(rt.subs, ch)
		rt.subsMu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	if _, err := fmt.Fprint(w, "retry: 5000\n: connected\n\n"); err != nil {
		return
	}
	flusher.Flush()
	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case record := <-ch:
			raw, err := json.Marshal(record)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: assistant\ndata: %s\n\n", raw); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

type assistantChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func sanitizeAssistantChat(messages []assistantChatMessage) ([]llm.Message, error) {
	if len(messages) == 0 || len(messages) > 24 {
		return nil, errors.New("messages 数量必须为 1-24")
	}
	out := make([]llm.Message, 0, len(messages))
	total := 0
	for _, message := range messages {
		if message.Role != "user" && message.Role != "assistant" {
			return nil, errors.New("对话角色只能是 user 或 assistant")
		}
		text := strings.TrimSpace(message.Content)
		n := len([]rune(text))
		if n == 0 || n > 4000 {
			return nil, errors.New("每条消息必须为 1-4000 字")
		}
		total += n
		if total > 16000 {
			return nil, errors.New("对话总长度不能超过 16000 字")
		}
		if message.Role == "user" {
			out = append(out, llm.UserText(text))
		} else {
			out = append(out, llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}})
		}
	}
	if len(out) == 0 || messages[len(messages)-1].Role != "user" {
		return nil, errors.New("最后一条必须是 user 消息")
	}
	return out, nil
}

func (s *Server) assistantChat(w http.ResponseWriter, r *http.Request) {
	pg, _ := s.assistantDB(w)
	if pg == nil {
		return
	}
	cfg, err := loadAssistantConfig(pg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !cfg.Enabled {
		writeErr(w, 409, "助手未启用")
		return
	}
	var req struct {
		Messages []assistantChatMessage `json:"messages"`
	}
	if err := decodeAssistantJSON(w, r, &req); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	messages, err := sanitizeAssistantChat(req.Messages)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	profileID := cfg.ProfileID
	if profileID == 0 {
		active, lookupErr := pg.ActiveProfile()
		if lookupErr != nil || active == nil {
			writeErr(w, 409, "没有可用的激活 LLM profile")
			return
		}
		profileID = active.ID
	}
	provider, _, ok := s.providerForProfile(profileID)
	if !ok {
		writeErr(w, 409, "绑定的 LLM profile 不可用")
		return
	}
	system := s.assistantSituationPrompt(r.Context())
	temp := 0.2
	ctx := llmrec.WithWorker(r.Context(), "assistant")
	completion := llm.CompletionRequest{System: []string{system}, Messages: messages, MaxTokens: 1200, Temperature: &temp, Thinking: "disabled"}
	var answer strings.Builder
	for event, streamErr := range provider.Stream(ctx, completion) {
		if streamErr != nil {
			writeErr(w, 502, "模型调用失败: "+streamErr.Error())
			return
		}
		if event.Type == llm.SETextDelta {
			answer.WriteString(event.Text)
		}
	}
	reply := strings.TrimSpace(answer.String())
	if reply == "" {
		writeErr(w, 502, "模型返回空内容")
		return
	}
	writeJSON(w, 200, map[string]any{"reply": reply, "profile_id": profileID})
}

func (s *Server) assistantSituationPrompt(ctx context.Context) string {
	var b strings.Builder
	b.WriteString("你是 SISRC 的只读安全值守助手。用中文简洁回答，先结论后依据。只能依据以下实时数据，不知道就明确说没有记录。不能声称执行了审批、续跑、修复、封禁或其他动作；动作必须由用户通过授权动作接口执行。\n\n【任务】\n")
	for _, task := range s.m.List() {
		state := task.lifecycleSnapshot()
		fmt.Fprintf(&b, "- ID %s 名称 %s 状态 %s", task.ID, strings.TrimSpace(state.Name), s.resolvedTaskStatus(task))
		if llmState := task.llmStateSnapshot(); llmState.FailoverState != "" {
			fmt.Fprintf(&b, " 模型状态 %s", llmState.FailoverState)
		}
		b.WriteByte('\n')
	}
	if s.m.pg != nil {
		if pending, err := s.m.pg.ListPendingIntercepts(); err == nil {
			fmt.Fprintf(&b, "\n待审批工具调用：%d 条\n", len(pending))
		}
		if stats, err := s.m.pg.HoneypotSignalStats(ctx, ""); err == nil {
			fmt.Fprintf(&b, "蜜罐信号：总计 %d，待确认 %d，已确认 %d，观察中 %d\n", stats.Total, stats.Pending, stats.Confirmed, stats.Observing)
		}
		if findings, err := s.m.pg.ListFindings(5); err == nil {
			b.WriteString("最近发现：\n")
			for _, finding := range findings {
				name := finding.Name
				if name == "" {
					name = finding.VulnClass
				}
				taskID := ""
				if finding.TaskID != nil {
					taskID = strconv.FormatInt(*finding.TaskID, 10)
				}
				fmt.Fprintf(&b, "- #%d 任务 %s [%s/%s] %s\n", finding.ID, taskID, finding.Severity, finding.Status, name)
			}
		}
	}
	return b.String()
}

func (s *Server) assistantStatus(w http.ResponseWriter, r *http.Request) {
	pg, rt := s.assistantDB(w)
	if pg == nil {
		return
	}
	cfg, err := loadAssistantConfig(pg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tasks := make([]assistantTaskStatus, 0)
	counts := map[string]int{}
	for _, task := range s.m.List() {
		state := task.lifecycleSnapshot()
		llmState := task.llmStateSnapshot()
		status := s.resolvedTaskStatus(task)
		counts[status]++
		tasks = append(tasks, assistantTaskStatus{ID: task.ID, Name: state.Name, Status: status, Paused: state.Paused, Queued: state.Queued, LLMFailoverState: llmState.FailoverState, LLMFailoverReason: llmState.FailoverReason})
	}
	pending, pendingErr := pg.ListPendingIntercepts()
	if pendingErr != nil {
		writeErr(w, 500, "读取待审批请求失败: "+pendingErr.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	honeypot, _, hpErr := pg.ListHoneypotSignals(r.Context(), db.HoneypotSignalFilter{Status: "pending", Limit: 20})
	if hpErr != nil {
		writeErr(w, 500, "读取蜜罐待确认信号失败: "+hpErr.Error())
		return
	}
	rt.mu.Lock()
	lastPoll, lastError := rt.lastPoll, rt.lastError
	rt.mu.Unlock()
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].ID > tasks[j].ID })
	writeJSON(w, 200, map[string]any{
		"enabled": cfg.Enabled, "realtime": cfg.Realtime, "last_poll_at": lastPoll, "last_error": lastError,
		"task_counts": counts, "tasks": tasks, "pending_approvals": pending, "honeypot_pending": honeypot,
	})
}
