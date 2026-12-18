package server

import (
	"net/http"
	"time"
)

type runningIntentOverview struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	Title     string    `json:"title"`
	TaskName  string    `json:"task_name"`
	Priority  int       `json:"priority"`
	Owner     string    `json:"owner"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Server) registerOperationsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/overview", s.operationsOverview)
	mux.HandleFunc("GET /api/traffic/timeline", s.trafficTimeline)
}

func (s *Server) operationsOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT n.id, t.id,
		COALESCE(NULLIF(n.payload->>'summary',''), NULLIF(n.payload->>'title',''), NULLIF(n.payload->>'text',''), '未命名意图'),
		COALESCE(NULLIF(t.name,''), NULLIF(t.description,''), '未命名任务'),
		n.priority, COALESCE(n.owner,''), n.created_at, n.updated_at
		FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		WHERE n.kind='intent' AND n.state='running' AND t.deleted_at IS NULL AND t.archived_at IS NULL
		ORDER BY n.priority DESC, n.updated_at DESC LIMIT 50`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取运行中意图失败: "+err.Error())
		return
	}
	defer rows.Close()
	items := make([]runningIntentOverview, 0)
	for rows.Next() {
		var item runningIntentOverview
		var id, taskID int64
		if err := rows.Scan(&id, &taskID, &item.Title, &item.TaskName, &item.Priority, &item.Owner, &item.CreatedAt, &item.UpdatedAt); err != nil {
			writeErr(w, http.StatusInternalServerError, "解析运行中意图失败: "+err.Error())
			return
		}
		item.ID = i64s(id)
		item.TaskID = i64s(taskID)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"running_intents": items, "generated_at": time.Now()})
}

func (s *Server) trafficTimeline(w http.ResponseWriter, r *http.Request) {
	window := atoiDefault(r.URL.Query().Get("window"), 900)
	bucket := atoiDefault(r.URL.Query().Get("bucket"), 15)
	if window < 60 || window > 86400 || bucket < 5 || bucket > 3600 || window/bucket > 240 || window%bucket != 0 {
		writeErr(w, http.StatusBadRequest, "window/bucket 必须在 60 秒至 24 小时内，且最多 240 个完整时间桶")
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "points": []any{}, "total_requests": 0, "total_unreachable": 0})
		return
	}
	now := time.Now()
	result, err := tr.Timeline(now.Add(-time.Duration(window)*time.Second), now, time.Duration(bucket)*time.Second)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取攻击流量趋势失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": s.m.TrafficEnabled(), "start": result.Start, "end": result.End,
		"window": window, "bucket_seconds": result.BucketSeconds,
		"total_requests": result.TotalRequests, "total_unreachable": result.TotalUnreachable,
		"total_bytes": result.TotalBytes, "points": result.Points,
	})
}
