package db

import (
	"strings"
	"testing"
)

func TestHoneypotFilterUsesSISRCStringTaskID(t *testing.T) {
	where, args, err := honeypotFilterWhere(HoneypotSignalFilter{Kind: "canary", Status: "pending", TaskID: "0042", Query: "decoy"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "s.task_id=") || !strings.Contains(where, "ILIKE") {
		t.Fatalf("missing filters: %s", where)
	}
	if len(args) != 4 || args[2] != int64(42) {
		t.Fatalf("task ID was not canonically bound as the current PG BIGINT: %#v", args)
	}
	if _, _, err := honeypotFilterWhere(HoneypotSignalFilter{TaskID: "not-a-task"}); err == nil {
		t.Fatal("invalid task ID must be rejected")
	}
}

func TestHoneypotSchemaIsPostgreSQLAndReviewable(t *testing.T) {
	for _, fragment := range []string{"CREATE TABLE IF NOT EXISTS honeypot_signals", "task_id       BIGINT", "REFERENCES tasks(id)", "JSONB", "'observing','pending','confirmed','dismissed'", "honeypot_confirmed_assets"} {
		if !strings.Contains(honeypotSchemaSQL, fragment) {
			t.Errorf("schema missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"AUTOINCREMENT", "tool_input_json text", "created_at double precision"} {
		if strings.Contains(strings.ToLower(honeypotSchemaSQL), strings.ToLower(forbidden)) {
			t.Errorf("schema contains non-SISRC/SQLite assumption %q", forbidden)
		}
	}
}
