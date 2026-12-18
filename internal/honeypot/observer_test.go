package honeypot

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dukeimp/sisrc/internal/db"
)

type fakeStore struct {
	mu        sync.Mutex
	config    string
	signals   []db.HoneypotSignal
	confirmed []string
	recent    int64
}

func (s *fakeStore) InsertHoneypotSignal(_ context.Context, signal db.HoneypotSignal) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signals = append(s.signals, signal)
	return int64(len(s.signals)), nil
}
func (s *fakeStore) HoneypotSetting(context.Context, string) (string, bool, error) {
	return s.config, s.config != "", nil
}
func (s *fakeStore) ListHoneypotConfirmedAssets(context.Context) ([]string, error) {
	return append([]string(nil), s.confirmed...), nil
}
func (s *fakeStore) RecentHoneypotSignalCount(context.Context, string, string, time.Time) (int64, error) {
	return s.recent, nil
}
func (s *fakeStore) HoneypotTaskInScope(context.Context, string, string) (bool, error) {
	return true, nil
}

func TestObserverPersistsActualAttributionAndRedactedInput(t *testing.T) {
	cfg := DefaultDecoyConfig()
	cfg.Tools = []string{"Backup_Probe"}
	cfg.CanaryTokens = []string{"fake-internal-marker-12345"}
	raw, _ := json.Marshal(cfg)
	store := &fakeStore{config: string(raw)}
	observer := NewObserver(store)

	observation := Observation{TaskID: "42", IntentID: "41", SessionID: "session-a",
		AgentKey: "worker", ToolName: "backup_probe", Args: map[string]any{
			"url": "https://target.example/cb", "note": "fake-internal-marker-12345",
		}}
	ids := observer.Observe(context.Background(), observation)
	if len(ids) != 2 {
		t.Fatalf("expected honeytool + canary, ids=%v signals=%#v", ids, store.signals)
	}
	if got := store.signals[0].TaskID; got != observation.TaskID {
		t.Fatalf("string task ID not preserved: %q", got)
	}
	for _, signal := range store.signals {
		if signal.IntentID != "41" || signal.SessionID != "session-a" || signal.AgentKey != "worker" {
			t.Errorf("missing attribution: %#v", signal)
		}
		if signal.Status != StatusPending {
			t.Errorf("high-confidence decoy should enter pending, got %s", signal.Status)
		}
		if strings.Contains(JoinStrings(signal.ToolInput), "fake-internal-marker-12345") {
			t.Fatal("observer persisted raw canary")
		}
	}
	if again := observer.Observe(context.Background(), observation); len(again) != 0 {
		t.Fatalf("same burst should be deduplicated: %v", again)
	}
}

func TestObserverDisabledAndDecoyLoop(t *testing.T) {
	store := &fakeStore{}
	observer := NewObserver(store)
	if ids := observer.Observe(context.Background(), Observation{TaskID: "1", ToolName: "Bash", Args: map[string]any{}}); len(ids) != 0 {
		t.Fatal("benign empty Bash call produced a signal")
	}

	cfg := DefaultDecoyConfig()
	cfg.Assets = []string{"decoy.example"}
	raw, _ := json.Marshal(cfg)
	store.config = string(raw)
	observer.Invalidate()
	for i := 0; i < 4; i++ {
		observer.Observe(context.Background(), Observation{TaskID: "1", ToolName: "WebFetch", Args: map[string]any{"url": "https://decoy.example/next"}})
	}
	foundLoop := false
	for _, signal := range store.signals {
		if signal.Subtype == "loop_trap" {
			foundLoop = true
		}
	}
	if !foundLoop {
		t.Fatalf("fourth decoy visit should produce loop signal: %#v", store.signals)
	}

	cfg.Enabled = false
	raw, _ = json.Marshal(cfg)
	store.config = string(raw)
	observer.Invalidate()
	before := len(store.signals)
	observer.Observe(context.Background(), Observation{TaskID: "2", ToolName: "WebFetch", Args: map[string]any{"url": "https://decoy.example/"}})
	if len(store.signals) != before {
		t.Fatal("disabled observer persisted a signal")
	}
}
