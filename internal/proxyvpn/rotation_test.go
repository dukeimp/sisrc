package proxyvpn

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func newRotationTestStore(t *testing.T) (*Store, State) {
	t.Helper()
	settings := &memorySettings{values: map[string]string{}}
	store := NewStore(settings)
	subscription, _, err := store.CreateSubscription("lab", "https://example.com/proxies", "")
	if err != nil {
		t.Fatal(err)
	}
	parsed := []ParsedNode{
		{Name: "one", Endpoint: Endpoint{Protocol: "http", Address: "192.0.2.1", Port: 8080}},
		{Name: "two", Endpoint: Endpoint{Protocol: "socks5", Address: "192.0.2.2", Port: 1080}},
		{Name: "three", Endpoint: Endpoint{Protocol: "http", Address: "192.0.2.3", Port: 3128}},
	}
	state, err := store.ReplaceNodes(subscription.ID, parsed, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, node := range state.Nodes {
		if err := store.RecordProbe(NodeProbeResult{
			NodeID: node.ID, OK: true, Status: "ok", ExitIP: "203.0.113.10", LatencyMS: 20, CheckedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	state, err = store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return store, state
}

func waitForSwitch(t *testing.T, rotator *Rotator, wantReason string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_, _, switches, _, err := rotator.Status()
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range switches {
			if event.Reason == wantReason && !event.SkipNoUsable {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("no switch event with reason %q within deadline", wantReason)
}

func TestRotatorSelectNodeWorksInManualMode(t *testing.T) {
	store, state := newRotationTestStore(t)
	rotator := NewRotator(store, func(context.Context, Node, string) NodeProbeResult {
		return NodeProbeResult{}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() { _ = rotator.StopLocal() }()

	if _, err := rotator.StartLocal(ctx); err != nil {
		t.Fatal(err)
	}
	if !rotator.Running() {
		t.Fatal("rotator should be running after StartLocal")
	}
	first := rotator.CurrentNodeID()
	if first == "" {
		t.Fatal("expected an initial usable node")
	}
	targetID := state.Nodes[1].ID
	result := rotator.SelectNode(context.Background(), targetID)
	if !result.OK {
		t.Fatalf("manual SelectNode failed: %+v", result)
	}
	if rotator.CurrentNodeID() != targetID {
		t.Fatalf("current node = %q, want %q", rotator.CurrentNodeID(), targetID)
	}
	_, _, switches, _, err := rotator.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(switches) == 0 || switches[0].Reason != "manual_select" || switches[0].ToNodeID != targetID {
		t.Fatalf("manual select switch event missing: %+v", switches)
	}
}

func TestRotatorCountModeSwitchesAtThreshold(t *testing.T) {
	store, _ := newRotationTestStore(t)
	rotator := NewRotator(store, func(context.Context, Node, string) NodeProbeResult {
		return NodeProbeResult{}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() { _ = rotator.StopLocal() }()

	cfg := DefaultRotationConfig()
	cfg.Mode = "count"
	cfg.RequestThreshold = 3
	if err := rotator.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := rotator.StartLocal(ctx); err != nil {
		t.Fatal(err)
	}
	startID := rotator.CurrentNodeID()
	if startID == "" {
		t.Fatal("expected an initial usable node")
	}
	rotator.NoteOutbound("target.example")
	rotator.NoteOutbound("target.example")
	rotator.NoteOutbound("target.example")
	waitForSwitch(t, rotator, "count")
	if rotator.CurrentNodeID() == startID {
		t.Fatal("count rotation did not move to another node")
	}
}

func TestRotatorWAFChallengeSwitchesInFailoverMode(t *testing.T) {
	store, _ := newRotationTestStore(t)
	rotator := NewRotator(store, func(context.Context, Node, string) NodeProbeResult {
		return NodeProbeResult{}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func() { _ = rotator.StopLocal() }()

	cfg := DefaultRotationConfig()
	cfg.Mode = "failover"
	cfg.WAFEnabled = true
	cfg.WAFThreshold = 1
	cfg.WAFWindowSec = 60
	cfg.CooldownSec = 0
	if err := rotator.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := rotator.StartLocal(ctx); err != nil {
		t.Fatal(err)
	}
	startID := rotator.CurrentNodeID()
	if startID == "" {
		t.Fatal("expected an initial usable node")
	}
	rotator.ObserveResponse("target.example", http.Header{"Cf-Mitigated": []string{"challenge"}})
	waitForSwitch(t, rotator, "waf_challenge")
	if rotator.CurrentNodeID() == startID {
		t.Fatal("WAF switch did not move to another node")
	}
}

func TestRotatorStartProbeScopePersistsAndFilters(t *testing.T) {
	store, state := newRotationTestStore(t)
	probed := make(chan string, 8)
	rotator := NewRotator(store, func(_ context.Context, node Node, _ string) NodeProbeResult {
		probed <- node.ID
		return NodeProbeResult{
			NodeID: node.ID, OK: true, Status: "ok", Reason: "真实出口探测成功",
			ExitIP: "198.51.100.7", LatencyMS: 15, CheckedAt: time.Now().Unix(),
		}
	})
	only := []string{state.Nodes[0].ID, state.Nodes[2].ID}
	if _, started, err := rotator.StartProbeScope(context.Background(), 3, 2, only, 1); err != nil {
		t.Fatal(err)
	} else if !started {
		t.Fatal("probe should have started")
	}
	seen := <-probed
	if seen == state.Nodes[1].ID {
		t.Fatalf("filtered-out node was probed: %s", seen)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, probe, _, snapshot, err := rotator.Status()
		if err != nil {
			t.Fatal(err)
		}
		if !probe.Running && probe.CheckedAt > 0 {
			if probe.Done != 1 || probe.OK != 1 {
				t.Fatalf("unexpected probe totals: %+v", probe)
			}
			if snapshot.Probes[seen].ExitIP != "198.51.100.7" {
				t.Fatalf("probe result was not persisted: %+v", snapshot.Probes[seen])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe did not finish in time: %+v", probe)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
