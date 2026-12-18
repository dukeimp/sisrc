package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AssetFindJob is a persisted passive-discovery run. The database, rather than
// the goroutine that executes it, is the authoritative source for progress.
type AssetFindJob struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Targets    []string   `json:"targets"`
	Providers  []string   `json:"providers"`
	Status     string     `json:"status"`
	Phase      string     `json:"phase"`
	Total      int        `json:"total"`
	Done       int        `json:"done"`
	Warnings   []string   `json:"warnings"`
	LastError  string     `json:"last_error,omitempty"`
	ItemCount  int        `json:"item_count"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// AssetFindItem stores one deduplicated discovery result and all evidence
// observed for it. Evidence entries are intentionally JSON so provider-specific
// fields remain inspectable without weakening the common result model.
type AssetFindItem struct {
	ID         int64            `json:"id"`
	JobID      string           `json:"job_id"`
	Kind       string           `json:"kind"`
	Value      string           `json:"value"`
	Providers  []string         `json:"providers"`
	Evidence   []map[string]any `json:"evidence"`
	DNS        map[string]any   `json:"dns,omitempty"`
	HTTP       map[string]any   `json:"http,omitempty"`
	AssetID    *int64           `json:"asset_id,omitempty"`
	ImportedAt *time.Time       `json:"imported_at,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

type AssetFindItemFilter struct {
	Kind     string
	Query    string
	Provider string
	Imported *bool
	Limit    int
	Offset   int
}

const assetFindJobColumns = `id,name,array_to_json(targets)::text,array_to_json(providers)::text,
	status,phase,total,done,array_to_json(warnings)::text,last_error,created_at,started_at,finished_at`

func (d *DB) CreateAssetFindJob(ctx context.Context, job *AssetFindJob) error {
	if job == nil || strings.TrimSpace(job.ID) == "" || len(job.Targets) == 0 || len(job.Providers) == 0 {
		return fmt.Errorf("invalid asset discovery job")
	}
	if job.Warnings == nil {
		job.Warnings = []string{}
	}
	return d.QueryRowContext(ctx, `INSERT INTO assetfind_jobs(
		id,name,targets,providers,status,phase,total,done,warnings,last_error)
		VALUES($1,$2,$3::text[],$4::text[],$5,$6,$7,$8,$9::text[],'')
		RETURNING created_at`, job.ID, job.Name, marshalStringArray(job.Targets),
		marshalStringArray(job.Providers), job.Status, job.Phase, job.Total, job.Done,
		marshalStringArray(job.Warnings)).Scan(&job.CreatedAt)
}

func (d *DB) AssetFindJob(ctx context.Context, id string) (AssetFindJob, error) {
	row := d.QueryRowContext(ctx, `SELECT `+assetFindJobColumns+`,
		(SELECT count(*) FROM assetfind_items WHERE job_id=assetfind_jobs.id)
		FROM assetfind_jobs WHERE id=$1`, id)
	var job AssetFindJob
	var targets, providers, warnings string
	err := row.Scan(&job.ID, &job.Name, &targets, &providers, &job.Status, &job.Phase,
		&job.Total, &job.Done, &warnings, &job.LastError, &job.CreatedAt, &job.StartedAt,
		&job.FinishedAt, &job.ItemCount)
	if errors.Is(err, sql.ErrNoRows) {
		return job, sql.ErrNoRows
	}
	if err != nil {
		return job, err
	}
	job.Targets = decodeAssetFindStrings(targets)
	job.Providers = decodeAssetFindStrings(providers)
	job.Warnings = decodeAssetFindStrings(warnings)
	return job, nil
}

func (d *DB) ListAssetFindJobs(ctx context.Context, limit int) ([]AssetFindJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `SELECT `+assetFindJobColumns+`,
		(SELECT count(*) FROM assetfind_items WHERE job_id=assetfind_jobs.id)
		FROM assetfind_jobs ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := []AssetFindJob{}
	for rows.Next() {
		var job AssetFindJob
		var targets, providers, warnings string
		if err := rows.Scan(&job.ID, &job.Name, &targets, &providers, &job.Status, &job.Phase,
			&job.Total, &job.Done, &warnings, &job.LastError, &job.CreatedAt, &job.StartedAt,
			&job.FinishedAt, &job.ItemCount); err != nil {
			return nil, err
		}
		job.Targets = decodeAssetFindStrings(targets)
		job.Providers = decodeAssetFindStrings(providers)
		job.Warnings = decodeAssetFindStrings(warnings)
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

func (d *DB) UpdateAssetFindProgress(ctx context.Context, id, status, phase string, done int, warnings []string, lastError string, finished bool) error {
	if warnings == nil {
		warnings = []string{}
	}
	_, err := d.ExecContext(ctx, `UPDATE assetfind_jobs SET status=$2,phase=$3,done=$4,
		warnings=$5::text[],last_error=$6,started_at=CASE WHEN $2='running' THEN COALESCE(started_at,now()) ELSE started_at END,
		finished_at=CASE WHEN $7 THEN COALESCE(finished_at,now()) ELSE finished_at END WHERE id=$1`,
		id, status, phase, done, marshalStringArray(warnings), lastError, finished)
	return err
}

// RecoverAssetFindJobs marks work left by a previous process as interrupted.
// It deliberately does not replay provider requests or active Web probes.
func (d *DB) RecoverAssetFindJobs(ctx context.Context) (int64, error) {
	result, err := d.ExecContext(ctx, `UPDATE assetfind_jobs SET status='interrupted',phase='interrupted',
		last_error='服务重启，任务已标记中断；可新建任务继续发现',finished_at=COALESCE(finished_at,now())
		WHERE status IN ('queued','running') RETURNING id`)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (d *DB) DeleteAssetFindJob(ctx context.Context, id string) (bool, error) {
	result, err := d.ExecContext(ctx, `DELETE FROM assetfind_jobs WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

func (d *DB) UpsertAssetFindItem(ctx context.Context, item *AssetFindItem) error {
	if item == nil || item.JobID == "" || item.Value == "" {
		return fmt.Errorf("invalid asset discovery item")
	}
	if item.Providers == nil {
		item.Providers = []string{}
	}
	if item.Evidence == nil {
		item.Evidence = []map[string]any{}
	}
	if item.DNS == nil {
		item.DNS = map[string]any{}
	}
	if item.HTTP == nil {
		item.HTTP = map[string]any{}
	}
	return d.QueryRowContext(ctx, `INSERT INTO assetfind_items(
		job_id,kind,value,providers,evidence,dns,http)
		VALUES($1,$2,$3,$4::text[],$5::jsonb,$6::jsonb,$7::jsonb)
		ON CONFLICT(job_id,kind,value) DO UPDATE SET providers=excluded.providers,
		evidence=excluded.evidence,dns=excluded.dns,http=excluded.http,updated_at=now()
		RETURNING id,created_at,updated_at`, item.JobID, item.Kind, item.Value,
		marshalStringArray(item.Providers), mustJSON(item.Evidence), mustJSON(item.DNS),
		mustJSON(item.HTTP)).Scan(&item.ID, &item.CreatedAt, &item.UpdatedAt)
}

const assetFindItemColumns = `id,job_id,kind,value,array_to_json(providers)::text,evidence::text,
	dns::text,http::text,asset_id,imported_at,created_at,updated_at`

func scanAssetFindItem(scanner interface{ Scan(...any) error }) (AssetFindItem, error) {
	var item AssetFindItem
	var providers, evidence, dnsEvidence, httpEvidence string
	err := scanner.Scan(&item.ID, &item.JobID, &item.Kind, &item.Value, &providers, &evidence,
		&dnsEvidence, &httpEvidence, &item.AssetID, &item.ImportedAt, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return item, err
	}
	item.Providers = decodeAssetFindStrings(providers)
	item.Evidence = decodeAssetFindMaps(evidence)
	item.DNS = decodeAssetFindMap(dnsEvidence)
	item.HTTP = decodeAssetFindMap(httpEvidence)
	return item, nil
}

func (d *DB) ListAssetFindItems(ctx context.Context, jobID string, filter AssetFindItemFilter) ([]AssetFindItem, int, error) {
	where := `job_id=$1`
	args := []any{jobID}
	if filter.Kind != "" {
		args = append(args, filter.Kind)
		where += fmt.Sprintf(` AND kind=$%d`, len(args))
	}
	if filter.Provider != "" {
		args = append(args, filter.Provider)
		where += fmt.Sprintf(` AND $%d=ANY(providers)`, len(args))
	}
	if filter.Query != "" {
		args = append(args, "%"+strings.ToLower(strings.TrimSpace(filter.Query))+"%")
		where += fmt.Sprintf(` AND (lower(value) LIKE $%d OR evidence::text ILIKE $%d OR http::text ILIKE $%d)`, len(args), len(args), len(args))
	}
	if filter.Imported != nil {
		args = append(args, *filter.Imported)
		where += fmt.Sprintf(` AND (imported_at IS NOT NULL)=$%d`, len(args))
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM assetfind_items WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	offset := max(filter.Offset, 0)
	args = append(args, limit, offset)
	rows, err := d.QueryContext(ctx, `SELECT `+assetFindItemColumns+` FROM assetfind_items WHERE `+where+
		fmt.Sprintf(` ORDER BY kind,value,id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []AssetFindItem{}
	for rows.Next() {
		item, err := scanAssetFindItem(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (d *DB) AssetFindItemsByIDs(ctx context.Context, jobID string, ids []int64) ([]AssetFindItem, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+assetFindItemColumns+` FROM assetfind_items
		WHERE job_id=$1 AND id=ANY($2::bigint[]) ORDER BY id`, jobID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AssetFindItem{}
	for rows.Next() {
		item, err := scanAssetFindItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) MarkAssetFindItemImported(ctx context.Context, jobID string, itemID, assetID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE assetfind_items SET asset_id=$3,imported_at=COALESCE(imported_at,now()),updated_at=now()
		WHERE job_id=$1 AND id=$2`, jobID, itemID, assetID)
	return err
}

func decodeAssetFindStrings(raw string) []string {
	var out []string
	if json.Unmarshal([]byte(raw), &out) != nil || out == nil {
		return []string{}
	}
	return out
}

func decodeAssetFindMaps(raw string) []map[string]any {
	var out []map[string]any
	if json.Unmarshal([]byte(raw), &out) != nil || out == nil {
		return []map[string]any{}
	}
	return out
}

func decodeAssetFindMap(raw string) map[string]any {
	out := map[string]any{}
	if json.Unmarshal([]byte(raw), &out) != nil || out == nil {
		return map[string]any{}
	}
	return out
}
