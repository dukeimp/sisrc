package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestCompletedToolObserverReceivesRealInputOutput(t *testing.T) {
	SetToolObserver(nil)
	t.Cleanup(func() { SetToolObserver(nil) })
	base := actool.Build(actool.Spec{Name: "WebFetch", Description: "fixture", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text("Cowrie banner"), nil
	}})
	var gotTool, gotOutput, gotInput string
	var gotRun RunInfo
	SetToolObserver(func(_ context.Context, run RunInfo, agentKey, toolName string, input json.RawMessage, output string) {
		if agentKey != "worker" {
			t.Errorf("agent = %q", agentKey)
		}
		gotRun, gotTool, gotInput, gotOutput = run, toolName, string(input), output
	})
	tools, _, cleanup := AugmentTools(context.Background(), "worker", []actool.CoreTool{base})
	defer cleanup()
	if len(tools) != 1 {
		t.Fatalf("tools = %d", len(tools))
	}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 7})
	result, err := tools[0].Call(ctx, json.RawMessage(`{"url":"https://decoy.example"}`), nil)
	if err != nil || !strings.Contains(result.Flatten(), "Cowrie") {
		t.Fatalf("real tool result changed: %v %q", err, result.Flatten())
	}
	if gotTool != "WebFetch" || gotRun.TaskID != 42 || gotRun.IntentID != 7 || !strings.Contains(gotInput, "decoy.example") || !strings.Contains(gotOutput, "Cowrie") {
		t.Fatalf("incomplete observation tool=%q run=%+v input=%q output=%q", gotTool, gotRun, gotInput, gotOutput)
	}
}

func TestObserverPanicDoesNotChangeToolResult(t *testing.T) {
	SetToolObserver(func(context.Context, RunInfo, string, string, json.RawMessage, string) { panic("observer fixture") })
	t.Cleanup(func() { SetToolObserver(nil) })
	base := actool.Build(actool.Spec{Name: "probe", Description: "fixture", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text("still successful"), nil
	}})
	tools, _, cleanup := AugmentTools(context.Background(), "worker", []actool.CoreTool{base})
	defer cleanup()
	result, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || result.Flatten() != "still successful" {
		t.Fatalf("observer affected tool: err=%v result=%q", err, result.Flatten())
	}
}
