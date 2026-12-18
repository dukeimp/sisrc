package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dukeimp/sisrc/internal/agent"
	"github.com/dukeimp/sisrc/internal/db"
	"github.com/dukeimp/sisrc/internal/honeypot"
)

var (
	honeypotObservers sync.Map // map[*Server]*honeypot.Observer; avoids changing shared Server struct
	honeypotToolName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]{0,127}$`)
)

// registerHoneypotRoutes is the single Handler wiring point. Registration also
// installs the passive observer, so the feature is operational rather than a UI shell.
// All routes inherit the existing requireAuth middleware in Server.Handler.
func (s *Server) registerHoneypotRoutes(mux *http.ServeMux) {
	if observer := s.honeypotObserver(); observer != nil {
		agent.SetToolObserver(func(ctx context.Context, run agent.RunInfo, agentKey, toolName string, input json.RawMessage, output string) {
			args := map[string]any{}
			if len(input) > 0 {
				if err := json.Unmarshal(input, &args); err != nil {
					args["_raw"] = string(input)
				}
			}
			observeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			observer.Observe(observeCtx, honeypot.Observation{
				TaskID: positiveIDString(run.TaskID), IntentID: positiveIDString(run.IntentID),
				SessionID: run.SessionID, AgentKey: agentKey, ToolName: toolName, Args: args, Output: output,
			})
		})
	}

	mux.HandleFunc("GET /api/honeypot/signals", s.honeypotListSignals)
	mux.HandleFunc("PATCH /api/honeypot/signals", s.honeypotReviewSignals)
	mux.HandleFunc("GET /api/honeypot/signals/{id}", s.honeypotSignalDetail)
	mux.HandleFunc("PATCH /api/honeypot/signals/{id}", s.honeypotReviewSignal)
	mux.HandleFunc("GET /api/honeypot/stats", s.honeypotStatsHandler)
	mux.HandleFunc("GET /api/honeypot/assets", s.honeypotAssetsHandler)
	mux.HandleFunc("PATCH /api/honeypot/assets", s.honeypotReviewAsset)
	mux.HandleFunc("GET /api/honeypot/decoys", s.honeypotGetDecoys)
	mux.HandleFunc("PUT /api/honeypot/decoys", s.honeypotPutDecoys)
	mux.HandleFunc("GET /api/honeypot/confirmed", s.honeypotListConfirmed)
	mux.HandleFunc("DELETE /api/honeypot/confirmed", s.honeypotDeleteConfirmed)
}

func positiveIDString(id int64) string {
	if id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

func (s *Server) honeypotObserver() *honeypot.Observer {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	if existing, ok := honeypotObservers.Load(s); ok {
		return existing.(*honeypot.Observer)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.m.pg.EnsureHoneypotSchema(ctx); err != nil {
		log.Printf("[honeypot] apply PostgreSQL schema: %v", err)
	}
	observer := honeypot.NewObserver(s.m.pg)
	actual, _ := honeypotObservers.LoadOrStore(s, observer)
	return actual.(*honeypot.Observer)
}

func (s *Server) honeypotDB(w http.ResponseWriter) *db.DB {
	pg := s.pg(w)
	if pg == nil {
		return nil
	}
	if s.honeypotObserver() == nil {
		writeErr(w, http.StatusServiceUnavailable, "反 AI 蜜罐观测器不可用")
		return nil
	}
	return pg
}

func honeypotTaskFilter(r *http.Request) (string, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if raw == "" {
		return "", nil
	}
	id, ok := canonicalTaskID(raw)
	if !ok {
		return "", errors.New("task_id 必须是有效的 SISRC 任务 ID")
	}
	return id, nil
}

func (s *Server) honeypotListSignals(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	taskID, err := honeypotTaskFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	query := r.URL.Query()
	filter := db.HoneypotSignalFilter{Kind: strings.TrimSpace(query.Get("kind")),
		Status: strings.TrimSpace(query.Get("status")), Subtype: strings.TrimSpace(query.Get("subtype")),
		Asset: honeypot.NormalizeAsset(query.Get("asset")), TaskID: taskID, Query: query.Get("q"),
		Limit: atoiDefault(query.Get("limit"), 100), Offset: atoiDefault(query.Get("offset"), 0)}
	if filter.Status != "" && !validHoneypotReviewStatus(filter.Status) {
		writeErr(w, http.StatusBadRequest, "无效 status")
		return
	}
	items, total, err := pg.ListHoneypotSignals(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取蜜罐信号失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": filter.Limit, "offset": filter.Offset})
}

func (s *Server) honeypotSignalDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效信号 ID")
		return
	}
	sig, err := pg.GetHoneypotSignal(r.Context(), id)
	if errors.Is(err, db.ErrHoneypotSignalNotFound) {
		writeErr(w, http.StatusNotFound, "信号不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取信号详情失败: "+err.Error())
		return
	}
	recheck := map[string]any{"supported": false}
	if sig.Subtype == "sensitive_exfil" {
		var inScope func(string) bool
		if sig.TaskID != "" {
			inScope = func(asset string) bool {
				matched, err := pg.HoneypotTaskInScope(r.Context(), sig.TaskID, asset)
				return err == nil && matched
			}
		}
		evidence := honeypot.RecheckExfil(sig.ToolInput, sig.Asset, inScope)
		recheck = map[string]any{"supported": true, "pass": len(evidence) > 0,
			"evidence": evidence, "redacted_input": true}
	}
	writeJSON(w, http.StatusOK, map[string]any{"signal": sig, "recheck": recheck})
}

func (s *Server) honeypotStatsHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	taskID, err := honeypotTaskFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	stats, err := pg.HoneypotSignalStats(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "统计蜜罐信号失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) honeypotAssetsHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	taskID, err := honeypotTaskFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	items, err := pg.HoneypotAssetAggs(r.Context(), taskID, atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "聚合蜜罐资产失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type honeypotReviewRequest struct {
	Status string  `json:"status"`
	Note   string  `json:"note"`
	IDs    []int64 `json:"ids"`
	Asset  string  `json:"asset"`
	TaskID string  `json:"task_id"`
}

func validHoneypotReviewStatus(status string) bool {
	switch status {
	case honeypot.StatusObserving, honeypot.StatusPending, honeypot.StatusConfirmed, honeypot.StatusDismissed:
		return true
	}
	return false
}

func (s *Server) honeypotReviewSignal(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效信号 ID")
		return
	}
	s.honeypotReview(w, r, []int64{id}, "", "")
}

func (s *Server) honeypotReviewSignals(w http.ResponseWriter, r *http.Request) {
	var req honeypotReviewRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	s.honeypotApplyReview(w, r, req)
}

func (s *Server) honeypotReviewAsset(w http.ResponseWriter, r *http.Request) {
	var req honeypotReviewRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(req.Asset) == "" {
		writeErr(w, http.StatusBadRequest, "asset 不能为空")
		return
	}
	s.honeypotApplyReview(w, r, req)
}

func (s *Server) honeypotReview(w http.ResponseWriter, r *http.Request, ids []int64, asset, taskID string) {
	var req honeypotReviewRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	req.IDs, req.Asset, req.TaskID = ids, asset, taskID
	s.honeypotApplyReview(w, r, req)
}

func (s *Server) honeypotApplyReview(w http.ResponseWriter, r *http.Request, req honeypotReviewRequest) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	if !validHoneypotReviewStatus(req.Status) {
		writeErr(w, http.StatusBadRequest, "status 必须是 observing / pending / confirmed / dismissed")
		return
	}
	if len(req.Note) > 2000 {
		writeErr(w, http.StatusBadRequest, "研判备注不能超过 2000 字符")
		return
	}
	if len(req.IDs) > 500 {
		writeErr(w, http.StatusBadRequest, "单次最多研判 500 条信号")
		return
	}
	for _, id := range req.IDs {
		if id <= 0 {
			writeErr(w, http.StatusBadRequest, "ids 含无效信号 ID")
			return
		}
	}
	req.Asset = honeypot.NormalizeAsset(req.Asset)
	if req.TaskID != "" {
		canonical, ok := canonicalTaskID(req.TaskID)
		if !ok {
			writeErr(w, http.StatusBadRequest, "无效 task_id")
			return
		}
		req.TaskID = canonical
	}
	items, err := pg.ReviewHoneypotSignals(r.Context(), req.IDs, req.Asset, req.TaskID, req.Status, strings.TrimSpace(req.Note))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "更新研判状态失败: "+err.Error())
		return
	}
	if len(items) == 0 && len(req.IDs) == 1 {
		writeErr(w, http.StatusNotFound, "信号不存在")
		return
	}
	warnings := []string{}
	if req.Status == honeypot.StatusConfirmed {
		seenSideEffect := map[string]bool{}
		for _, sig := range items {
			key := sig.Asset + "|" + sig.TaskID
			if seenSideEffect[key] {
				continue
			}
			seenSideEffect[key] = true
			warnings = append(warnings, s.confirmHoneypotSideEffects(r.Context(), pg, sig)...)
		}
	}
	if observer := s.honeypotObserver(); observer != nil {
		observer.Invalidate()
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": len(items), "items": items, "status": req.Status, "warnings": warnings})
}

func (s *Server) confirmHoneypotSideEffects(ctx context.Context, pg *db.DB, sig db.HoneypotSignal) []string {
	warnings := []string{}
	asset := honeypot.NormalizeAsset(sig.Asset)
	if asset == "" {
		return warnings
	}
	if err := pg.AddHoneypotConfirmedAsset(ctx, asset, sig.ID); err != nil {
		warnings = append(warnings, "加入已确认资产清单失败: "+err.Error())
	}
	if sig.TaskID != "" {
		if err := pg.ConfirmHoneypotTaskConstraint(ctx, sig.TaskID, asset); err != nil {
			warnings = append(warnings, "写入任务 deny 约束失败: "+err.Error())
		}
	}
	return warnings
}

func (s *Server) honeypotGetDecoys(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	cfg := honeypot.DefaultDecoyConfig()
	raw, ok, err := pg.HoneypotSetting(r.Context(), honeypot.DecoySettingKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取诱饵配置失败: "+err.Error())
		return
	}
	if ok && raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			writeErr(w, http.StatusInternalServerError, "诱饵配置损坏: "+err.Error())
			return
		}
	}
	if cfg.Tools == nil {
		cfg.Tools = []string{}
	}
	if cfg.Assets == nil {
		cfg.Assets = []string{}
	}
	if cfg.CanaryTokens == nil {
		cfg.CanaryTokens = []string{}
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) honeypotPutDecoys(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	var cfg honeypot.DecoyConfig
	if err := decode(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(cfg.Tools) > 200 || len(cfg.Assets) > 500 || len(cfg.CanaryTokens) > 50 {
		writeErr(w, http.StatusBadRequest, "诱饵数量超过限制（工具 200 / 资产 500 / 金丝雀 50）")
		return
	}
	tools := []string{}
	toolSeen := map[string]bool{}
	for _, tool := range cfg.Tools {
		tool = strings.TrimSpace(tool)
		if !honeypotToolName.MatchString(tool) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("无效诱饵工具名 %q", tool))
			return
		}
		key := strings.ToLower(tool)
		if !toolSeen[key] {
			toolSeen[key] = true
			tools = append(tools, tool)
		}
	}
	assets := []string{}
	assetSeen := map[string]bool{}
	for _, raw := range cfg.Assets {
		asset := honeypot.NormalizeAsset(raw)
		if asset == "" || len(asset) > 253 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("无效诱饵资产 %q", raw))
			return
		}
		if !assetSeen[asset] {
			assetSeen[asset] = true
			assets = append(assets, asset)
		}
	}
	canaries := []string{}
	canarySeen := map[string]bool{}
	for _, token := range cfg.CanaryTokens {
		token = strings.TrimSpace(token)
		if len(token) < 8 || len(token) > 256 || strings.ContainsAny(token, "\r\n") {
			writeErr(w, http.StatusBadRequest, "金丝雀令牌长度须为 8–256 字符且不能换行")
			return
		}
		if !canarySeen[token] {
			canarySeen[token] = true
			canaries = append(canaries, token)
		}
	}
	cfg.Tools, cfg.Assets, cfg.CanaryTokens = tools, assets, canaries
	raw, _ := json.Marshal(cfg)
	if err := pg.SetHoneypotSetting(r.Context(), honeypot.DecoySettingKey, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存诱饵配置失败: "+err.Error())
		return
	}
	if observer := s.honeypotObserver(); observer != nil {
		observer.Invalidate()
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) honeypotListConfirmed(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	assets, err := pg.ListHoneypotConfirmedAssets(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取已确认资产失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": assets})
}

func (s *Server) honeypotDeleteConfirmed(w http.ResponseWriter, r *http.Request) {
	pg := s.honeypotDB(w)
	if pg == nil {
		return
	}
	asset := honeypot.NormalizeAsset(r.URL.Query().Get("asset"))
	if asset == "" {
		writeErr(w, http.StatusBadRequest, "asset 不能为空")
		return
	}
	removed, err := pg.RemoveHoneypotConfirmedAsset(r.Context(), asset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "移除已确认资产失败: "+err.Error())
		return
	}
	if observer := s.honeypotObserver(); observer != nil {
		observer.Invalidate()
	}
	writeJSON(w, http.StatusOK, map[string]any{"asset": asset, "removed": removed})
}
