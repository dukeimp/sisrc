package proxyvpn

import (
	"errors"
	"testing"
	"time"
)

type memorySettings struct {
	values map[string]string
	err    error
}

func (m *memorySettings) GetSetting(key string) (string, bool, error) {
	if m.err != nil {
		return "", false, m.err
	}
	value, ok := m.values[key]
	return value, ok, nil
}

func (m *memorySettings) SetSetting(key, value string) error {
	if m.err != nil {
		return m.err
	}
	m.values[key] = value
	return nil
}

func TestStorePersistsNodesAndStableSelection(t *testing.T) {
	settings := &memorySettings{values: map[string]string{}}
	store := NewStore(settings)
	subscription, _, err := store.CreateSubscription("lab", "https://example.com/proxies", "")
	if err != nil {
		t.Fatal(err)
	}
	parsed := []ParsedNode{{Name: "one", Endpoint: Endpoint{Protocol: "http", Address: "192.0.2.1", Port: 8080}}}
	state, err := store.ReplaceNodes(subscription.ID, parsed, "")
	if err != nil || len(state.Nodes) != 1 {
		t.Fatalf("ReplaceNodes: state=%+v err=%v", state, err)
	}
	nodeID := state.Nodes[0].ID
	if _, err := store.SetSelected(nodeID); err != nil {
		t.Fatal(err)
	}

	// A new Store proves the data really round-tripped through settings rather
	// than living only in Store memory. Refresh preserves the endpoint's ID.
	reloaded := NewStore(settings)
	state, err = reloaded.ReplaceNodes(subscription.ID, parsed, "")
	if err != nil {
		t.Fatal(err)
	}
	if state.SelectedNodeID != nodeID || len(state.Nodes) != 1 || state.Nodes[0].ID != nodeID {
		t.Fatalf("selection did not survive refresh: %+v", state)
	}
	// Deleting the subscription cascades to its nodes and clears the selection
	// that pointed at them; the server re-syncs / disables switches afterwards.
	state, err = reloaded.DeleteSubscription(subscription.ID)
	if err != nil || len(state.Nodes) != 0 || len(state.Subscriptions) != 0 {
		t.Fatalf("cascade delete: state=%+v err=%v", state, err)
	}
	if state.SelectedNodeID != "" {
		t.Fatalf("deleting the selected node's subscription should clear selection: %+v", state)
	}
}

func TestDeleteSubscriptionPrunesProbesAndRotationCurrent(t *testing.T) {
	settings := &memorySettings{values: map[string]string{}}
	store := NewStore(settings)
	subscription, _, err := store.CreateSubscription("lab", "https://example.com/proxies", "")
	if err != nil {
		t.Fatal(err)
	}
	parsed := []ParsedNode{{Name: "one", Endpoint: Endpoint{Protocol: "http", Address: "192.0.2.1", Port: 8080}}}
	state, err := store.ReplaceNodes(subscription.ID, parsed, "")
	if err != nil || len(state.Nodes) != 1 {
		t.Fatalf("ReplaceNodes: state=%+v err=%v", state, err)
	}
	nodeID := state.Nodes[0].ID
	if err := store.RecordProbe(NodeProbeResult{
		NodeID: nodeID, OK: true, Status: "ok", ExitIP: "203.0.113.5", CheckedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateRotation(func(cfg *RotationConfig) error {
		cfg.CurrentNodeID = nodeID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	state, err = store.DeleteSubscription(subscription.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := state.Probes[nodeID]; leaked {
		t.Fatalf("deleted subscription's node probe leaked: %+v", state.Probes)
	}
	if state.Rotation.CurrentNodeID != "" {
		t.Fatalf("rotation current node should be cleared, got %q", state.Rotation.CurrentNodeID)
	}
}

func TestStoreFailedRefreshKeepsOldNodes(t *testing.T) {
	settings := &memorySettings{values: map[string]string{}}
	store := NewStore(settings)
	subscription, _, err := store.CreateSubscription("paste", "", "192.0.2.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	parsed := []ParsedNode{{Name: "one", Endpoint: Endpoint{Protocol: "http", Address: "192.0.2.1", Port: 8080}}}
	if _, err := store.ReplaceNodes(subscription.ID, parsed, ""); err != nil {
		t.Fatal(err)
	}
	state, err := store.ReplaceNodes(subscription.ID, nil, "network timeout")
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Nodes) != 1 || state.Subscriptions[0].LastError != "network timeout" || state.Subscriptions[0].LastFetchAt == 0 {
		t.Fatalf("failed refresh must retain nodes and record the error: %+v", state)
	}
}

func TestStoreErrorsAreNotHidden(t *testing.T) {
	store := NewStore(&memorySettings{values: map[string]string{}, err: errors.New("database offline")})
	if _, err := store.Snapshot(); err == nil {
		t.Fatal("expected settings error")
	}
}
