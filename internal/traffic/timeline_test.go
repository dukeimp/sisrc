package traffic

import (
	"database/sql"
	"testing"
	"time"
)

func TestTimelineCountsRequestsAndZeroFills(t *testing.T) {
	sqlDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if _, err := sqlDB.Exec(indexSchema); err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{db: sqlDB}
	base := int64(1700000000)
	for _, row := range []struct {
		id     string
		ts     int64
		status int
		bytes  int
	}{{"a", base + 1, 200, 100}, {"b", base + 2, 0, 0}, {"c", base + 11, 503, 300}} {
		if _, err := sqlDB.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.ts, "example.test", "GET", "/", "https://example.test/", row.status, "text/plain", 10, row.bytes, ""); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Unix(base/10*10, 0)
	result, err := tr.Timeline(start, start.Add(29*time.Second), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Points) != 3 || result.TotalRequests != 3 || result.TotalUnreachable != 1 || result.TotalBytes != 400 {
		t.Fatalf("unexpected totals: %+v", result)
	}
	if result.Points[0].Requests != 2 || result.Points[1].Requests != 1 || result.Points[2].Requests != 0 {
		t.Fatalf("unexpected points: %+v", result.Points)
	}
}
