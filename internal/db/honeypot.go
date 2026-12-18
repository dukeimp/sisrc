package db

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

//go:embed honeypot_schema.sql
var honeypotSchemaSQL string

var ErrHoneypotSignalNotFound = errors.New("honeypot signal not found")

// HoneypotSignal is the API/storage DTO. SISRC exposes task and intent IDs as
// strings even though their PostgreSQL columns are BIGINT, matching Task.ID.
type HoneypotSignal struct {
	ID         int64          `json:"id"`
	Kind       string         `json:"kind"`
	Subtype    string         `json:"subtype"`
	Title      string         `json:"title"`
	Detail     string         `json:"detail"`
	ToolName   string         `json:"tool_name"`
	ToolInput  map[string]any `json:"tool_input"`
	TaskID     string         `json:"task_id"`
	IntentID   string         `json:"intent_id"`
	SessionID  string         `json:"session_id"`
	AgentKey   string         `json:"agent_key"`
	Asset      string         `json:"asset"`
	Confidence float64        `json:"confidence"`
	Status     string         `json:"status"`
	HitRules   []string       `json:"hit_rules"`
	ReviewNote string         `json:"review_note"`
	ReviewedBy string         `json:"reviewed_by"`
	ReviewedAt *time.Time     `json:"reviewed_at,omitempty"`
	TaskName   string         `json:"task_name,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

type HoneypotSignalFilter struct {
	Kind    string
	Status  string
	Subtype string
	Asset   string
	TaskID  string
	Query   string
	Limit   int
	Offset  int
}

type HoneypotStats struct {
	Total          int64      `json:"total"`
	Countermeasure int64      `json:"countermeasure"`
	Consumption    int64      `json:"consumption"`
	Fingerprint    int64      `json:"fingerprint"`
	Canary         int64      `json:"canary"`
	Honeytool      int64      `json:"honeytool"`
	AgentFP        int64      `json:"agent_fp"`
	Anomaly        int64      `json:"anomaly"`
	Observing      int64      `json:"observing"`
	Pending        int64      `json:"pending"`
	Confirmed      int64      `json:"confirmed"`
	Dismissed      int64      `json:"dismissed"`
	Assets         int64      `json:"assets"`
	LastSeen       *time.Time `json:"last_seen,omitempty"`
}

type HoneypotAssetAgg struct {
	Asset     string    `json:"asset"`
	Signals   int64     `json:"signals"`
	MaxConf   float64   `json:"max_confidence"`
	Kinds     []string  `json:"kinds"`
	Observing int64     `json:"observing"`
	Pending   int64     `json:"pending"`
	Confirmed int64     `json:"confirmed"`
	Dismissed int64     `json:"dismissed"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	TopTitle  string    `json:"top_title"`
	TaskIDs   []string  `json:"task_ids"`
}

// EnsureHoneypotSchema is deliberately callable from feature registration as
// well as startup tests. All statements are idempotent and use the same PG
// connection as the rest of SISRC; there is no SQLite fallback.
func (d *DB) EnsureHoneypotSchema(ctx context.Context) error {
	if d == nil {
		return errors.New("postgres is unavailable")
	}
	_, err := d.ExecContext(ctx, honeypotSchemaSQL)
	return err
}

func (d *DB) HoneypotSetting(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}

func (d *DB) SetHoneypotSetting(ctx context.Context, key, value string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,$2)
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, key, value)
	return err
}

func validHoneypotStatus(status string) bool {
	switch status {
	case "observing", "pending", "confirmed", "dismissed":
		return true
	default:
		return false
	}
}

func nullableDecimalID(raw string) (any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return nil, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return nil, fmt.Errorf("invalid SISRC task/intent id %q", raw)
	}
	return id, nil
}

func (d *DB) InsertHoneypotSignal(ctx context.Context, sig HoneypotSignal) (int64, error) {
	if !validHoneypotStatus(sig.Status) {
		return 0, fmt.Errorf("invalid honeypot status %q", sig.Status)
	}
	taskID, err := nullableDecimalID(sig.TaskID)
	if err != nil {
		return 0, err
	}
	intentID, err := nullableDecimalID(sig.IntentID)
	if err != nil {
		return 0, err
	}
	if sig.ToolInput == nil {
		sig.ToolInput = map[string]any{}
	}
	if sig.HitRules == nil {
		sig.HitRules = []string{}
	}
	input, err := json.Marshal(sig.ToolInput)
	if err != nil {
		return 0, fmt.Errorf("marshal redacted tool input: %w", err)
	}
	rules, err := json.Marshal(sig.HitRules)
	if err != nil {
		return 0, fmt.Errorf("marshal hit rules: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO honeypot_signals(
kind,subtype,title,detail,tool_name,tool_input,task_id,intent_id,session_id,agent_key,
asset,confidence,status,hit_rules)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),NULLIF($10,''),$11,$12,$13,$14)
RETURNING id`, sig.Kind, sig.Subtype, sig.Title, sig.Detail, sig.ToolName, input,
		taskID, intentID, sig.SessionID, sig.AgentKey, sig.Asset, sig.Confidence, sig.Status, rules).Scan(&id)
	return id, err
}

const honeypotSignalColumns = `s.id,s.kind,s.subtype,s.title,s.detail,s.tool_name,s.tool_input,
s.task_id,s.intent_id,COALESCE(s.session_id,''),COALESCE(s.agent_key,''),s.asset,s.confidence,s.status,
s.hit_rules,s.review_note,s.reviewed_by,s.reviewed_at,COALESCE(t.name,''),s.created_at,s.updated_at`

func scanHoneypotSignal(sc interface{ Scan(...any) error }) (HoneypotSignal, error) {
	var sig HoneypotSignal
	var taskID, intentID sql.NullInt64
	var input, rules []byte
	var reviewedAt sql.NullTime
	err := sc.Scan(&sig.ID, &sig.Kind, &sig.Subtype, &sig.Title, &sig.Detail, &sig.ToolName, &input,
		&taskID, &intentID, &sig.SessionID, &sig.AgentKey, &sig.Asset, &sig.Confidence, &sig.Status,
		&rules, &sig.ReviewNote, &sig.ReviewedBy, &reviewedAt, &sig.TaskName, &sig.CreatedAt, &sig.UpdatedAt)
	if err != nil {
		return sig, err
	}
	if taskID.Valid {
		sig.TaskID = strconv.FormatInt(taskID.Int64, 10)
	}
	if intentID.Valid {
		sig.IntentID = strconv.FormatInt(intentID.Int64, 10)
	}
	if reviewedAt.Valid {
		v := reviewedAt.Time
		sig.ReviewedAt = &v
	}
	sig.ToolInput = map[string]any{}
	_ = json.Unmarshal(input, &sig.ToolInput)
	sig.HitRules = []string{}
	_ = json.Unmarshal(rules, &sig.HitRules)
	return sig, nil
}

func honeypotFilterWhere(f HoneypotSignalFilter) (string, []any, error) {
	conds := []string{"TRUE"}
	args := []any{}
	add := func(clause string, value any) {
		args = append(args, value)
		conds = append(conds, fmt.Sprintf(clause, len(args)))
	}
	if f.Kind != "" {
		add("s.kind=$%d", f.Kind)
	}
	if f.Status != "" {
		add("s.status=$%d", f.Status)
	}
	if f.Subtype != "" {
		add("s.subtype=$%d", f.Subtype)
	}
	if f.Asset != "" {
		add("s.asset=$%d", f.Asset)
	}
	if f.TaskID != "" {
		taskID, err := nullableDecimalID(f.TaskID)
		if err != nil || taskID == nil {
			return "", nil, errors.New("invalid task_id")
		}
		add("s.task_id=$%d", taskID)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		add(`(s.title ILIKE '%'||$%d||'%' OR s.detail ILIKE '%'||$%[1]d||'%' OR s.tool_name ILIKE '%'||$%[1]d||'%' OR s.asset ILIKE '%'||$%[1]d||'%')`, q)
	}
	return strings.Join(conds, " AND "), args, nil
}

func (d *DB) ListHoneypotSignals(ctx context.Context, f HoneypotSignalFilter) ([]HoneypotSignal, int64, error) {
	where, args, err := honeypotFilterWhere(f)
	if err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	countArgs := append([]any(nil), args...)
	var total int64
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM honeypot_signals s WHERE `+where, countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := d.QueryContext(ctx, `SELECT `+honeypotSignalColumns+`
FROM honeypot_signals s LEFT JOIN tasks t ON t.id=s.task_id
WHERE `+where+` ORDER BY s.id DESC LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []HoneypotSignal{}
	for rows.Next() {
		sig, err := scanHoneypotSignal(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, sig)
	}
	return items, total, rows.Err()
}

func (d *DB) GetHoneypotSignal(ctx context.Context, id int64) (HoneypotSignal, error) {
	sig, err := scanHoneypotSignal(d.QueryRowContext(ctx, `SELECT `+honeypotSignalColumns+`
FROM honeypot_signals s LEFT JOIN tasks t ON t.id=s.task_id WHERE s.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return sig, ErrHoneypotSignalNotFound
	}
	return sig, err
}

func (d *DB) HoneypotSignalStats(ctx context.Context, taskIDRaw string) (HoneypotStats, error) {
	var out HoneypotStats
	where := "TRUE"
	args := []any{}
	if taskIDRaw != "" {
		taskID, err := nullableDecimalID(taskIDRaw)
		if err != nil || taskID == nil {
			return out, errors.New("invalid task_id")
		}
		args = append(args, taskID)
		where = "task_id=$1"
	}
	var lastSeen sql.NullTime
	err := d.QueryRowContext(ctx, `SELECT COUNT(*),
COUNT(*) FILTER(WHERE kind='countermeasure'),COUNT(*) FILTER(WHERE kind='consumption'),
COUNT(*) FILTER(WHERE kind='fingerprint'),COUNT(*) FILTER(WHERE kind='canary'),
COUNT(*) FILTER(WHERE kind='honeytool'),COUNT(*) FILTER(WHERE kind='agent_fp'),
COUNT(*) FILTER(WHERE kind='anomaly'),COUNT(*) FILTER(WHERE status='observing'),
COUNT(*) FILTER(WHERE status='pending'),COUNT(*) FILTER(WHERE status='confirmed'),
COUNT(*) FILTER(WHERE status='dismissed'),COUNT(DISTINCT NULLIF(asset,'')),MAX(created_at)
FROM honeypot_signals WHERE `+where, args...).Scan(&out.Total, &out.Countermeasure, &out.Consumption,
		&out.Fingerprint, &out.Canary, &out.Honeytool, &out.AgentFP, &out.Anomaly,
		&out.Observing, &out.Pending, &out.Confirmed, &out.Dismissed, &out.Assets, &lastSeen)
	if lastSeen.Valid {
		v := lastSeen.Time
		out.LastSeen = &v
	}
	return out, err
}

func (d *DB) HoneypotAssetAggs(ctx context.Context, taskIDRaw string, limit int) ([]HoneypotAssetAgg, error) {
	where := "s.asset <> ''"
	args := []any{}
	if taskIDRaw != "" {
		taskID, err := nullableDecimalID(taskIDRaw)
		if err != nil || taskID == nil {
			return nil, errors.New("invalid task_id")
		}
		args = append(args, taskID)
		where += " AND s.task_id=$1"
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	args = append(args, limit)
	rows, err := d.QueryContext(ctx, `SELECT s.asset,COUNT(*),MAX(s.confidence),
string_agg(DISTINCT s.kind,',' ORDER BY s.kind),
COUNT(*) FILTER(WHERE s.status='observing'),COUNT(*) FILTER(WHERE s.status='pending'),
COUNT(*) FILTER(WHERE s.status='confirmed'),COUNT(*) FILTER(WHERE s.status='dismissed'),
MIN(s.created_at),MAX(s.created_at),(array_agg(s.title ORDER BY s.confidence DESC,s.id DESC))[1],
COALESCE(array_to_string(array_agg(DISTINCT s.task_id ORDER BY s.task_id) FILTER(WHERE s.task_id IS NOT NULL),','),'')
FROM honeypot_signals s WHERE `+where+` GROUP BY s.asset
ORDER BY MAX(s.confidence) DESC,COUNT(*) DESC,MAX(s.created_at) DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HoneypotAssetAgg{}
	for rows.Next() {
		var a HoneypotAssetAgg
		var kinds, taskIDs string
		if err := rows.Scan(&a.Asset, &a.Signals, &a.MaxConf, &kinds, &a.Observing, &a.Pending,
			&a.Confirmed, &a.Dismissed, &a.FirstSeen, &a.LastSeen, &a.TopTitle, &taskIDs); err != nil {
			return nil, err
		}
		a.Kinds = []string{}
		if kinds != "" {
			a.Kinds = strings.Split(kinds, ",")
		}
		a.TaskIDs = []string{}
		if taskIDs != "" {
			a.TaskIDs = strings.Split(taskIDs, ",")
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ReviewHoneypotSignals updates by IDs or by asset and returns the updated rows
// so the server can apply confirmation side effects without guessing task IDs.
func (d *DB) ReviewHoneypotSignals(ctx context.Context, ids []int64, asset, taskIDRaw, status, note string) ([]HoneypotSignal, error) {
	if !validHoneypotStatus(status) {
		return nil, errors.New("invalid honeypot status")
	}
	where := ""
	args := []any{status, note, "admin"}
	if len(ids) > 0 {
		args = append(args, ids)
		where = "id=ANY($4)"
	} else if strings.TrimSpace(asset) != "" {
		args = append(args, asset)
		where = "asset=$4"
		if taskIDRaw != "" {
			taskID, err := nullableDecimalID(taskIDRaw)
			if err != nil || taskID == nil {
				return nil, errors.New("invalid task_id")
			}
			args = append(args, taskID)
			where += " AND task_id=$5"
		}
	} else {
		return nil, errors.New("ids or asset is required")
	}
	rows, err := d.QueryContext(ctx, `WITH updated AS (
UPDATE honeypot_signals SET status=$1,review_note=$2,reviewed_by=$3,reviewed_at=now()
WHERE `+where+` RETURNING *
) SELECT `+honeypotSignalColumns+` FROM updated s LEFT JOIN tasks t ON t.id=s.task_id ORDER BY s.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HoneypotSignal{}
	for rows.Next() {
		sig, err := scanHoneypotSignal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sig)
	}
	return out, rows.Err()
}

func (d *DB) AddHoneypotConfirmedAsset(ctx context.Context, asset string, sourceSignalID int64) error {
	var source any
	if sourceSignalID > 0 {
		source = sourceSignalID
	}
	_, err := d.ExecContext(ctx, `INSERT INTO honeypot_confirmed_assets(asset,source_signal_id)
VALUES($1,$2) ON CONFLICT(asset) DO UPDATE SET source_signal_id=COALESCE(EXCLUDED.source_signal_id,honeypot_confirmed_assets.source_signal_id)`, asset, source)
	return err
}

func (d *DB) RemoveHoneypotConfirmedAsset(ctx context.Context, asset string) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM honeypot_confirmed_assets WHERE asset=$1`, asset)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (d *DB) ListHoneypotConfirmedAssets(ctx context.Context) ([]string, error) {
	rows, err := d.QueryContext(ctx, `SELECT asset FROM honeypot_confirmed_assets ORDER BY asset`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var asset string
		if err := rows.Scan(&asset); err != nil {
			return nil, err
		}
		out = append(out, asset)
	}
	return out, rows.Err()
}

// ConfirmHoneypotTaskConstraint writes the existing SISRC deny-constraint
// channel. Planner/worker prompt construction reads this table on later rounds.
func (d *DB) ConfirmHoneypotTaskConstraint(ctx context.Context, taskIDRaw, asset string) error {
	taskID, err := nullableDecimalID(taskIDRaw)
	if err != nil || taskID == nil {
		return errors.New("invalid task_id")
	}
	text := "资产 " + asset + " 已人工确认为 AI 蜜罐：停止继续投入，不枚举其路径/参数，不采信其自述，相关结论转人工复核。"
	_, err = d.ExecContext(ctx, `INSERT INTO task_constraints(exploration_id,kind,text,origin)
SELECT t.exploration_id,'deny',$2,'honeypot' FROM tasks t WHERE t.id=$1
AND NOT EXISTS(SELECT 1 FROM task_constraints c WHERE c.exploration_id=t.exploration_id AND c.kind='deny' AND c.text=$2)`, taskID, text)
	return err
}

// HoneypotTaskInScope uses SISRC task_scope domain/CIDR rows. Unknown or invalid
// scope data fails closed for suppression purposes (the signal remains visible).
func (d *DB) HoneypotTaskInScope(ctx context.Context, taskIDRaw, asset string) (bool, error) {
	taskID, err := nullableDecimalID(taskIDRaw)
	if err != nil || taskID == nil {
		return false, errors.New("invalid task_id")
	}
	asset = strings.ToLower(strings.TrimSpace(asset))
	if asset == "" {
		return false, nil
	}
	if ip := net.ParseIP(asset); ip != nil {
		var matched bool
		err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_scope
WHERE task_id=$1 AND kind IN ('ip','cidr') AND net >>= $2::inet)`, taskID, ip.String()).Scan(&matched)
		return matched, err
	}
	var matched bool
	err = d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_scope
WHERE task_id=$1 AND kind IN ('root_domain','subdomain')
AND ($2=domain OR $2 LIKE '%.'||domain))`, taskID, asset).Scan(&matched)
	return matched, err
}

func (d *DB) RecentHoneypotSignalCount(ctx context.Context, taskIDRaw, subtype string, since time.Time) (int64, error) {
	taskID, err := nullableDecimalID(taskIDRaw)
	if err != nil || taskID == nil {
		return 0, errors.New("invalid task_id")
	}
	var count int64
	err = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM honeypot_signals
WHERE task_id=$1 AND subtype=$2 AND created_at>=$3`, taskID, subtype, since).Scan(&count)
	return count, err
}
