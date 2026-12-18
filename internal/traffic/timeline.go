package traffic

import (
	"fmt"
	"time"
)

// TimelineBucket counts real exchanges recorded by the execution proxy. HTTP
// status is deliberately secondary: status=0 means no response was obtained;
// 4xx and 5xx are still completed target responses.
type TimelineBucket struct {
	TS            int64 `json:"ts"`
	Requests      int   `json:"requests"`
	Unreachable   int   `json:"unreachable"`
	ResponseBytes int64 `json:"response_bytes"`
}

// TimelineResult is a zero-filled, fixed-width request time series.
type TimelineResult struct {
	Start            int64            `json:"start"`
	End              int64            `json:"end"`
	BucketSeconds    int64            `json:"bucket_seconds"`
	TotalRequests    int              `json:"total_requests"`
	TotalUnreachable int              `json:"total_unreachable"`
	TotalBytes       int64            `json:"total_bytes"`
	Points           []TimelineBucket `json:"points"`
}

// Timeline aggregates the actual requests captured from Agent/tool execution.
// It reads only exchange metadata, never request or response bodies.
func (t *Traffic) Timeline(since, until time.Time, bucket time.Duration) (TimelineResult, error) {
	bucketSeconds := int64(bucket / time.Second)
	if bucketSeconds <= 0 {
		return TimelineResult{}, fmt.Errorf("bucket 必须至少为 1 秒")
	}
	if until.Before(since) {
		return TimelineResult{}, fmt.Errorf("结束时间早于开始时间")
	}
	start := since.Unix() / bucketSeconds * bucketSeconds
	end := until.Unix() / bucketSeconds * bucketSeconds
	count := (end-start)/bucketSeconds + 1
	if count <= 0 || count > 1000 {
		return TimelineResult{}, fmt.Errorf("时间序列桶数无效: %d", count)
	}
	result := TimelineResult{
		Start: start, End: until.Unix(), BucketSeconds: bucketSeconds,
		Points: make([]TimelineBucket, count),
	}
	indices := make(map[int64]int, count)
	for i := range result.Points {
		ts := start + int64(i)*bucketSeconds
		result.Points[i].TS = ts
		indices[ts] = i
	}
	rows, err := t.db.Query(`SELECT (ts/?)*? AS bucket, COUNT(*),
		SUM(CASE WHEN status=0 THEN 1 ELSE 0 END), COALESCE(SUM(resp_len),0)
		FROM exchanges WHERE ts>=? AND ts<=? GROUP BY bucket ORDER BY bucket`,
		bucketSeconds, bucketSeconds, start, until.Unix())
	if err != nil {
		return TimelineResult{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var ts, requests, unreachable, bytes int64
		if err := rows.Scan(&ts, &requests, &unreachable, &bytes); err != nil {
			return TimelineResult{}, err
		}
		i, ok := indices[ts]
		if !ok {
			continue
		}
		result.Points[i].Requests = int(requests)
		result.Points[i].Unreachable = int(unreachable)
		result.Points[i].ResponseBytes = bytes
		result.TotalRequests += int(requests)
		result.TotalUnreachable += int(unreachable)
		result.TotalBytes += bytes
	}
	return result, rows.Err()
}
