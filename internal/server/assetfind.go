package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/dukeimp/sisrc/internal/db"
)

const (
	assetFindMaxTargets = 10
	assetFindMaxItems   = 100
)

var assetFindManagers sync.Map // map[*Server]*assetFindManager; Server remains unchanged

// registerAssetFindRoutes is the dedicated asset-discovery integration point.
// The enclosing /api handler supplies JWT authentication and CORS.
func (s *Server) registerAssetFindRoutes(mux *http.ServeMux) {
	manager := s.assetFindManager()
	mux.HandleFunc("GET /api/assetfind/providers", manager.providers)
	mux.HandleFunc("GET /api/assetfind/jobs", manager.listJobs)
	mux.HandleFunc("POST /api/assetfind/jobs", manager.createJob)
	mux.HandleFunc("GET /api/assetfind/jobs/{id}", manager.getJob)
	mux.HandleFunc("DELETE /api/assetfind/jobs/{id}", manager.deleteJob)
	mux.HandleFunc("GET /api/assetfind/jobs/{id}/items", manager.items)
	mux.HandleFunc("POST /api/assetfind/jobs/{id}/import", manager.importItems)
	mux.HandleFunc("POST /api/assetfind/jobs/{id}/create-task", manager.createTask)
}

type assetFindManager struct {
	server *Server
	mu     sync.Mutex
	cancel map[string]context.CancelFunc
}

func (s *Server) assetFindManager() *assetFindManager {
	if existing, ok := assetFindManagers.Load(s); ok {
		return existing.(*assetFindManager)
	}
	manager := &assetFindManager{server: s, cancel: map[string]context.CancelFunc{}}
	actual, loaded := assetFindManagers.LoadOrStore(s, manager)
	if loaded {
		return actual.(*assetFindManager)
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		recovered, err := s.m.pg.RecoverAssetFindJobs(ctx)
		cancel()
		if err != nil {
			log.Printf("[assetfind] recover interrupted jobs: %v", err)
		} else if recovered > 0 {
			log.Printf("[assetfind] marked %d interrupted discovery jobs", recovered)
		}
	}
	return manager
}

func (m *assetFindManager) database(w http.ResponseWriter) *db.DB {
	if m == nil || m.server == nil || m.server.m == nil || m.server.m.pg == nil || m.server.cyberspace == nil {
		writeErr(w, http.StatusServiceUnavailable, "资产发现所需的 PostgreSQL 或搜索引擎客户端不可用")
		return nil
	}
	return m.server.m.pg
}

func (m *assetFindManager) providers(w http.ResponseWriter, _ *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	providers := make([]cyberspaceProviderDTO, 0, len(cyberspaceProviders))
	ready := 0
	for _, provider := range cyberspaceProviders {
		config, _, err := m.server.cyberspace.read(provider.id)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "读取搜索引擎配置失败")
			return
		}
		dto := provider.dto(config)
		dto.DiscoveryCapabilities = []string{"被动子域名"}
		providers = append(providers, dto)
		if config.Enabled && config.Key != "" {
			ready++
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": providers, "ready": ready, "total": len(providers),
		"empty": ready == 0,
		"message": func() string {
			if ready == 0 {
				return "尚未启用搜索引擎；可创建任务验证流程，但不会得到提供商结果。请先在系统设置中配置。"
			}
			return ""
		}(),
	})
}

type assetFindCreateRequest struct {
	Name      string   `json:"name"`
	Targets   []string `json:"targets"`
	Providers []string `json:"providers"`
}

func decodeAssetFindJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil || decoder.Decode(new(any)) != io.EOF {
		writeErr(w, http.StatusBadRequest, "请求 JSON 无效")
		return false
	}
	return true
}

func (m *assetFindManager) createJob(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	var req assetFindCreateRequest
	if !decodeAssetFindJSON(w, r, &req) {
		return
	}
	targets, err := normalizeAssetFindTargets(req.Targets)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	providers, err := normalizeAssetFindProviders(req.Providers)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "资产发现 · " + strings.Join(targets, ", ")
	}
	if runes := []rune(name); len(runes) > 80 {
		name = string(runes[:80])
	}
	job := db.AssetFindJob{
		ID: uuid.NewString(), Name: name, Targets: targets, Providers: providers,
		Status: "queued", Phase: "queued", Total: len(targets)*len(providers) + 2,
		Warnings: []string{},
	}
	if err := pg.CreateAssetFindJob(r.Context(), &job); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存资产发现任务失败")
		return
	}
	ctx, cancel := context.WithCancel(m.server.ctx)
	m.mu.Lock()
	m.cancel[job.ID] = cancel
	m.mu.Unlock()
	if !m.server.goBackground(func() { m.run(ctx, job.ID) }) {
		cancel()
		m.mu.Lock()
		delete(m.cancel, job.ID)
		m.mu.Unlock()
		_ = pg.UpdateAssetFindProgress(context.Background(), job.ID, "failed", "failed", 0, nil, "服务正在关闭", true)
		writeErr(w, http.StatusServiceUnavailable, "服务正在关闭")
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (m *assetFindManager) listJobs(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	jobs, err := pg.ListAssetFindJobs(r.Context(), 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取资产发现任务失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (m *assetFindManager) getJob(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	job, err := pg.AssetFindJob(r.Context(), r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "资产发现任务不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取资产发现任务失败")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, job)
}

func (m *assetFindManager) deleteJob(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	id := r.PathValue("id")
	m.mu.Lock()
	cancel := m.cancel[id]
	delete(m.cancel, id)
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	deleted, err := pg.DeleteAssetFindJob(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "删除资产发现任务失败")
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "资产发现任务不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (m *assetFindManager) items(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	filter := db.AssetFindItemFilter{
		Kind: strings.TrimSpace(r.URL.Query().Get("kind")), Provider: strings.TrimSpace(r.URL.Query().Get("provider")),
		Query: strings.TrimSpace(r.URL.Query().Get("q")), Limit: 500,
	}
	if filter.Kind != "" && filter.Kind != "root_domain" && filter.Kind != "subdomain" && filter.Kind != "ip" && filter.Kind != "web" {
		writeErr(w, http.StatusBadRequest, "结果类型无效")
		return
	}
	if imported := r.URL.Query().Get("imported"); imported != "" {
		value, err := strconv.ParseBool(imported)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "入库筛选值无效")
			return
		}
		filter.Imported = &value
	}
	items, total, err := pg.ListAssetFindItems(r.Context(), r.PathValue("id"), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取发现结果失败")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

type assetFindIDsRequest struct {
	ItemIDs []int64 `json:"item_ids"`
}

type assetFindCreateTaskRequest struct {
	ItemIDs                []int64  `json:"item_ids"`
	TaskID                 int64    `json:"task_id,omitempty"`
	Name                   string   `json:"name,omitempty"`
	Goal                   string   `json:"goal,omitempty"`
	AuthorizationConfirmed bool     `json:"authorization_confirmed"`
	AuthorizationScopes    []string `json:"authorization_scopes"`
}

func (m *assetFindManager) importItems(w http.ResponseWriter, r *http.Request) {
	pg := m.database(w)
	if pg == nil {
		return
	}
	var req assetFindIDsRequest
	if !decodeAssetFindJSON(w, r, &req) {
		return
	}
	items, err := importAssetFindSelection(r.Context(), pg, r.PathValue("id"), req.ItemIDs)
	if err != nil {
		writeAssetFindMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "imported": len(items), "items": items})
}

func (m *assetFindManager) createTask(w http.ResponseWriter, r *http.Request) {
	var req assetFindCreateTaskRequest
	if !decodeAssetFindJSON(w, r, &req) {
		return
	}
	if !req.AuthorizationConfirmed {
		writeErr(w, http.StatusForbidden, "必须明确确认已获得授权，才能创建测试任务或修改现有任务范围")
		return
	}
	pg := m.database(w)
	if pg == nil {
		return
	}
	jobID := r.PathValue("id")
	job, err := pg.AssetFindJob(r.Context(), jobID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "资产发现任务不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取资产发现任务失败")
		return
	}
	items, err := importAssetFindSelection(r.Context(), pg, jobID, req.ItemIDs)
	if err != nil {
		writeAssetFindMutationError(w, err)
		return
	}
	scopes, scopeInputs, err := assetFindAuthorizationScopes(job, items, req.AuthorizationScopes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	assetIDs := make([]int64, 0, len(items))
	for _, item := range items {
		if item.AssetID != nil {
			assetIDs = append(assetIDs, *item.AssetID)
		}
	}
	taskID := req.TaskID
	created := false
	if taskID == 0 {
		goal := strings.TrimSpace(req.Goal)
		if goal == "" {
			goal = "仅测试本次明确授权的资产范围；发现结果需经证据复核。"
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "授权测试 · " + job.Name
		}
		task, createErr := m.server.m.CreateTaskWithOptions(
			"资产发现授权测试："+strings.Join(job.Targets, ", "), goal, db.TaskCreateOptions{
				Name: name, CyberspaceProviderIDs: append([]string(nil), job.Providers...),
				CyberspaceAuthorizationConfirmed: true, CyberspaceAuthorizationScopes: scopes,
			})
		if createErr != nil {
			writeErr(w, http.StatusBadRequest, "创建测试任务失败："+createErr.Error())
			return
		}
		taskID, _ = strconv.ParseInt(task.ID, 10, 64)
		created = true
	} else {
		if _, err := pg.Assets().RegisterTaskAssetScopes(taskID, scopeInputs); err != nil {
			writeAssetFindMutationError(w, err)
			return
		}
	}
	if _, err := pg.Assets().AttachAssetsToTask(taskID, assetIDs, "资产发现任务 "+jobID+"：操作者明确确认授权后选择加入"); err != nil {
		writeAssetFindMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "task_id": strconv.FormatInt(taskID, 10), "created": created,
		"attached": len(assetIDs), "authorization_scopes": scopes,
	})
}

func writeAssetFindMutationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, db.ErrTaskAssetTaskNotFound), errors.Is(err, db.ErrTaskAssetAssetNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}
