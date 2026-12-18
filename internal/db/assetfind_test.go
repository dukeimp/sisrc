package db

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// This test is opt-in so normal unit runs never read a local configuration file.
func TestAssetFindPostgreSQLRoundTripAndRecovery(t *testing.T) {
	dsn := os.Getenv("SISRC_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SISRC_TEST_PG_DSN is not set")
	}
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Scheme != "postgres" || !strings.Contains(strings.ToLower(strings.Trim(parsed.Path, "/")), "test") {
		t.Fatal("SISRC_TEST_PG_DSN must identify an isolated PostgreSQL test database")
	}
	pg, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	ctx := context.Background()
	job := AssetFindJob{ID: "assetfind-test-" + time.Now().Format("150405.000000000"), Name: "roundtrip",
		Targets: []string{"example.test"}, Providers: []string{"fofa"}, Status: "queued", Phase: "queued", Total: 3, Warnings: []string{}}
	if err := pg.CreateAssetFindJob(ctx, &job); err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteAssetFindJob(context.Background(), job.ID) //nolint:errcheck
	item := AssetFindItem{JobID: job.ID, Kind: "subdomain", Value: "api.example.test", Providers: []string{"fofa"},
		Evidence: []map[string]any{{"type": "provider", "provider": "fofa"}}, DNS: map[string]any{}, HTTP: map[string]any{}}
	if err := pg.UpsertAssetFindItem(ctx, &item); err != nil {
		t.Fatal(err)
	}
	item.Providers = []string{"chaos", "fofa"}
	item.DNS = map[string]any{"addresses": []string{"192.0.2.1"}}
	if err := pg.UpsertAssetFindItem(ctx, &item); err != nil {
		t.Fatal(err)
	}
	items, total, err := pg.ListAssetFindItems(ctx, job.ID, AssetFindItemFilter{Provider: "fofa"})
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != item.ID {
		t.Fatalf("items=%v total=%d err=%v", items, total, err)
	}
	recovered, err := pg.RecoverAssetFindJobs(ctx)
	if err != nil || recovered == 0 {
		t.Fatalf("recovered=%d err=%v", recovered, err)
	}
	stored, err := pg.AssetFindJob(ctx, job.ID)
	if err != nil || stored.Status != "interrupted" || stored.ItemCount != 1 || stored.FinishedAt == nil {
		t.Fatalf("stored=%+v err=%v", stored, err)
	}
}
