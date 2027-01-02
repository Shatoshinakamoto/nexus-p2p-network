package waitboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestWaitDAGv2MCPToolsIsolationAndBounds(t *testing.T) {
	tools := MCPTools()
	if len(tools) != 8 {
		t.Fatalf("expected 8 MCP tools, got %d", len(tools))
	}
	want := map[string]bool{
		"nexus_wait_register": false,
		"nexus_wait_list":     false,
		"nexus_wait_cancel":   false,
		"nexus_wait_event":    false,
		"nexus_wait_ready":    false,
		"nexus_wait_dag_plan": false,
		"nexus_wait_dag_step": false,
		"nexus_wait_dag_wake": false,
	}
	for _, tl := range tools {
		if _, ok := want[tl.Name]; !ok {
			t.Fatalf("unexpected tool %q", tl.Name)
		}
		want[tl.Name] = true
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("missing tool %q", name)
		}
	}

	b := New(Options{})
	defer b.Close()

	// Plan enforcing non-interrupting branch selection (CCR-1).
	planRaw := json.RawMessage(`{
		"session_id": "sess-alpha",
		"timers": [
			{"timer_id":"t-ci","duration_secs":120,"remaining_secs":120,"wake_on":["ci_done"],"active":true}
		],
		"subtasks": [
			{"subtask_id":"sub-merge","kind":"p2p_map_merge","depends_on":[],"blocked_by_timers":["t-ci"],"priority":100,"interrupts_foreground":false,"completed":false},
			{"subtask_id":"sub-noisy","kind":"dag_route","depends_on":[],"blocked_by_timers":[],"priority":99,"interrupts_foreground":true,"completed":false},
			{"subtask_id":"sub-docs","kind":"dag_route","depends_on":[],"blocked_by_timers":[],"priority":50,"interrupts_foreground":false,"completed":false}
		]
	}`)
	planRes, err := b.DispatchMCPTool("tenant-a", "nexus_wait_dag_plan", planRaw)
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if planRes["interrupts_foreground"] != false {
		t.Fatalf("expected interrupts_foreground=false")
	}
	sched := planRes["schedule"].(WaitDAGScheduleResult)
	if sched.SelectedSubtaskID == nil || *sched.SelectedSubtaskID != "sub-docs" {
		t.Fatalf("expected sub-docs selected, got %v", sched.SelectedSubtaskID)
	}
	if sched.SkippedInterrupting != 1 {
		t.Fatalf("expected 1 skipped interrupting subtask, got %d", sched.SkippedInterrupting)
	}

	// Cross-tenant step and wake fail uniformly with ErrNotFound (CWE-639).
	if _, err := b.DispatchMCPTool("tenant-b", "nexus_wait_dag_step", json.RawMessage(`{"session_id":"sess-alpha","elapsed_secs":10}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-tenant step, got %v", err)
	}
	if _, err := b.DispatchMCPTool("tenant-b", "nexus_wait_dag_wake", json.RawMessage(`{"session_id":"sess-alpha","event_id":"ci_done"}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-tenant wake, got %v", err)
	}

	// Injected tenant field rejected by strict JSON decoding.
	if _, err := b.DispatchMCPTool("tenant-a", "nexus_wait_dag_wake", json.RawMessage(`{"session_id":"sess-alpha","event_id":"ci_done","tenant":"tenant-b"}`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on injected tenant, got %v", err)
	}

	// Step advances timer without expiring it yet.
	stepRes, err := b.DispatchMCPTool("tenant-a", "nexus_wait_dag_step", json.RawMessage(`{"session_id":"sess-alpha","elapsed_secs":30,"complete_subtask_id":"sub-docs"}`))
	if err != nil {
		t.Fatalf("step failed: %v", err)
	}
	if len(stepRes["expired_timer_ids"].([]string)) != 0 {
		t.Fatalf("expected no expired timers after 30s")
	}
	stepSched := stepRes["schedule"].(WaitDAGScheduleResult)
	if stepSched.SelectedSubtaskID != nil {
		t.Fatalf("expected no ready non-interrupting subtask while t-ci active, got %v", *stepSched.SelectedSubtaskID)
	}

	// Wake resolves t-ci and unblocks sub-merge.
	wakeRes, err := b.DispatchMCPTool("tenant-a", "nexus_wait_dag_wake", json.RawMessage(`{"session_id":"sess-alpha","event_id":"ci_done"}`))
	if err != nil {
		t.Fatalf("wake failed: %v", err)
	}
	if wakeRes["interrupts_foreground"] != false {
		t.Fatalf("expected interrupts_foreground=false")
	}
	wr := wakeRes["wake"].(WakeResult)
	if len(wr.WokenTimerIDs) != 1 || wr.WokenTimerIDs[0] != "t-ci" {
		t.Fatalf("unexpected woken timers: %v", wr.WokenTimerIDs)
	}
	ws := wakeRes["schedule"].(WaitDAGScheduleResult)
	if ws.SelectedSubtaskID == nil || *ws.SelectedSubtaskID != "sub-merge" {
		t.Fatalf("expected sub-merge selected after wake, got %v", ws.SelectedSubtaskID)
	}

	// Step expires timer deterministically too.
	_, err = b.DispatchMCPTool("tenant-a", "nexus_wait_dag_plan", json.RawMessage(`{
		"session_id":"sess-exp",
		"timers":[{"timer_id":"t-short","duration_secs":15,"remaining_secs":15,"wake_on":[],"active":true}],
		"subtasks":[{"subtask_id":"sub-after","kind":"dag_route","depends_on":[],"blocked_by_timers":["t-short"],"priority":10,"interrupts_foreground":false,"completed":false}]
	}`))
	if err != nil {
		t.Fatalf("plan sess-exp failed: %v", err)
	}
	expRes, err := b.DispatchMCPTool("tenant-a", "nexus_wait_dag_step", json.RawMessage(`{"session_id":"sess-exp","elapsed_secs":15}`))
	if err != nil {
		t.Fatalf("step sess-exp failed: %v", err)
	}
	expIDs := expRes["expired_timer_ids"].([]string)
	if len(expIDs) != 1 || expIDs[0] != "t-short" {
		t.Fatalf("expected t-short expired, got %v", expIDs)
	}

	// Bounds: duration > 900s rejected; > 32 active parallel timers rejected.
	if _, err := b.PlanWaitDAG("tenant-a", WaitDAGPlanRequest{
		SessionID: "sess-too-long",
		Timers:    []WaitTimerSpec{{TimerID: "t1", DurationSecs: 901, RemainingSecs: 901, Active: true}},
	}); !errors.Is(err, ErrDurationExceedsMax900s) {
		t.Fatalf("expected ErrDurationExceedsMax900s, got %v", err)
	}
	if _, err := b.PlanWaitDAG("tenant-a", WaitDAGPlanRequest{
		SessionID: "sess-zero",
		Timers:    []WaitTimerSpec{{TimerID: "t1", DurationSecs: 0, RemainingSecs: 0, Active: true}},
	}); !errors.Is(err, ErrDurationMustBePositive) {
		t.Fatalf("expected ErrDurationMustBePositive, got %v", err)
	}
	many := make([]WaitTimerSpec, MaxDAGTimersPerSession+1)
	for i := range many {
		many[i] = WaitTimerSpec{TimerID: fmt.Sprintf("t-%d", i), DurationSecs: 60, RemainingSecs: 60, Active: true}
	}
	if _, err := b.PlanWaitDAG("tenant-a", WaitDAGPlanRequest{SessionID: "sess-many", Timers: many}); !errors.Is(err, ErrParallelTimerLimitExceeded32) {
		t.Fatalf("expected ErrParallelTimerLimitExceeded32, got %v", err)
	}
	if _, err := b.StepWaitDAG("tenant-a", WaitDAGStepRequest{SessionID: "sess-alpha", ElapsedSecs: 901}); !errors.Is(err, ErrDurationExceedsMax900s) {
		t.Fatalf("expected step >900s rejection, got %v", err)
	}

	// Per-tenant session cap enforced (16 sessions).
	for i := 0; i < MaxDAGsPerTenant; i++ {
		if _, err := b.PlanWaitDAG("tenant-cap", WaitDAGPlanRequest{SessionID: fmt.Sprintf("s-%d", i)}); err != nil {
			t.Fatalf("session %d unexpected error: %v", i, err)
		}
	}
	if _, err := b.PlanWaitDAG("tenant-cap", WaitDAGPlanRequest{SessionID: "s-overflow"}); !errors.Is(err, ErrDAGLimitExceeded) {
		t.Fatalf("expected ErrDAGLimitExceeded at session 17, got %v", err)
	}
}
