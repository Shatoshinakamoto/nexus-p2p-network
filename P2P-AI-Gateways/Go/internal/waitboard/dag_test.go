package waitboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWaitDAGParallelSelectionWakeAndNonInterrupting(t *testing.T) {
	dag, err := NewWaitDAG("sess-alpha-01")
	if err != nil {
		t.Fatalf("NewWaitDAG failed: %v", err)
	}
	if err := dag.AddTimer(WaitTimerSpec{
		TimerID: "t-ci-build", DurationSecs: 300, RemainingSecs: 180, WakeOn: []string{"ci_build_done"}, Active: true,
	}); err != nil {
		t.Fatalf("add t-ci-build: %v", err)
	}
	if err := dag.AddTimer(WaitTimerSpec{
		TimerID: "t-mcp-scrape", DurationSecs: 900, RemainingSecs: 840, WakeOn: []string{"scrape_ready", "user_abort"}, Active: true,
	}); err != nil {
		t.Fatalf("add t-mcp-scrape: %v", err)
	}

	subtasks := []DAGSubtask{
		{SubtaskID: "sub-blocked-merge", Kind: SubtaskKindP2PMapMerge, DependsOn: []string{}, BlockedByTimers: []string{"t-ci-build"}, Priority: 100, InterruptsForeground: false},
		{SubtaskID: "sub-fg-noisy", Kind: SubtaskKindDAGRoute, DependsOn: []string{}, BlockedByTimers: []string{}, Priority: 99, InterruptsForeground: true},
		{SubtaskID: "sub-ready-docs", Kind: SubtaskKindDAGRoute, DependsOn: []string{}, BlockedByTimers: []string{}, Priority: 50, InterruptsForeground: false},
		{SubtaskID: "sub-after-merge", Kind: SubtaskKindDAGRoute, DependsOn: []string{"sub-blocked-merge"}, BlockedByTimers: []string{}, Priority: 200, InterruptsForeground: false},
	}
	for _, s := range subtasks {
		if err := dag.AddSubtask(s); err != nil {
			t.Fatalf("add subtask %s: %v", s.SubtaskID, err)
		}
	}

	res, err := dag.ScheduleNext()
	if err != nil {
		t.Fatalf("ScheduleNext before wake: %v", err)
	}
	if res.SelectedSubtaskID == nil || *res.SelectedSubtaskID != "sub-ready-docs" {
		t.Fatalf("expected sub-ready-docs while timers tick, got %v", res.SelectedSubtaskID)
	}
	if res.ActiveTimerCount != 2 {
		t.Fatalf("expected 2 active timers, got %d", res.ActiveTimerCount)
	}
	if res.SkippedInterrupting != 1 {
		t.Fatalf("expected 1 skipped interrupting subtask, got %d", res.SkippedInterrupting)
	}

	// Early wake_on event resolves t-ci-build and unblocks sub-blocked-merge immediately.
	wake, err := dag.TriggerWakeEvent("ci_build_done")
	if err != nil {
		t.Fatalf("TriggerWakeEvent: %v", err)
	}
	if len(wake.WokenTimerIDs) != 1 || wake.WokenTimerIDs[0] != "t-ci-build" {
		t.Fatalf("unexpected woken timers: %+v", wake.WokenTimerIDs)
	}
	if len(wake.UnblockedSubtaskIDs) != 1 || wake.UnblockedSubtaskIDs[0] != "sub-blocked-merge" {
		t.Fatalf("unexpected unblocked subtasks: %+v", wake.UnblockedSubtaskIDs)
	}

	after, err := dag.ScheduleNext()
	if err != nil {
		t.Fatalf("ScheduleNext after wake: %v", err)
	}
	if after.SelectedSubtaskID == nil || *after.SelectedSubtaskID != "sub-blocked-merge" {
		t.Fatalf("expected sub-blocked-merge after wake, got %v", after.SelectedSubtaskID)
	}
	if after.ActiveTimerCount != 1 {
		t.Fatalf("expected 1 remaining active timer, got %d", after.ActiveTimerCount)
	}

	// Completing sub-blocked-merge unlocks sub-after-merge.
	if err := dag.CompleteSubtask("sub-blocked-merge"); err != nil {
		t.Fatalf("CompleteSubtask: %v", err)
	}
	next, err := dag.ScheduleNext()
	if err != nil {
		t.Fatalf("ScheduleNext after complete: %v", err)
	}
	if next.SelectedSubtaskID == nil || *next.SelectedSubtaskID != "sub-after-merge" {
		t.Fatalf("expected sub-after-merge, got %v", next.SelectedSubtaskID)
	}

	// Tick expires remaining timer cleanly.
	expired, err := dag.Tick(840)
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(expired) != 1 || expired[0] != "t-mcp-scrape" {
		t.Fatalf("expected t-mcp-scrape to expire, got %v", expired)
	}
}

func TestWaitDAGLimitsCyclesAndStrictJSON(t *testing.T) {
	// Timer bounds: 0s and 901s fail with canonical errors.
	if err := ValidateDAGTimerSpec(WaitTimerSpec{TimerID: "t-zero", DurationSecs: 0, RemainingSecs: 0, Active: true}); !errors.Is(err, ErrDurationMustBePositive) {
		t.Fatalf("expected ErrDurationMustBePositive, got %v", err)
	}
	if err := ValidateDAGTimerSpec(WaitTimerSpec{TimerID: "t-long", DurationSecs: 901, RemainingSecs: 901, Active: true}); !errors.Is(err, ErrDurationExceedsMax900s) {
		t.Fatalf("expected ErrDurationExceedsMax900s, got %v", err)
	}

	// 32 parallel active timers allowed; 33rd fails closed.
	dag, err := NewWaitDAG("sess-limits")
	if err != nil {
		t.Fatalf("NewWaitDAG: %v", err)
	}
	for i := 0; i < MaxDAGTimersPerSession; i++ {
		if err := dag.AddTimer(WaitTimerSpec{
			TimerID: fmt.Sprintf("t-%02d", i), DurationSecs: 900, RemainingSecs: 900, Active: true,
		}); err != nil {
			t.Fatalf("timer %d failed: %v", i, err)
		}
	}
	if err := dag.AddTimer(WaitTimerSpec{
		TimerID: "t-32", DurationSecs: 60, RemainingSecs: 60, Active: true,
	}); !errors.Is(err, ErrParallelTimerLimitExceeded32) {
		t.Fatalf("expected ErrParallelTimerLimitExceeded32, got %v", err)
	}

	// 128 subtasks allowed; 129th fails closed.
	for i := 0; i < MaxDAGSubtasks; i++ {
		if err := dag.AddSubtask(DAGSubtask{
			SubtaskID: fmt.Sprintf("s-%03d", i), Kind: SubtaskKindDAGRoute, Priority: uint32(i),
		}); err != nil {
			t.Fatalf("subtask %d failed: %v", i, err)
		}
	}
	if err := dag.AddSubtask(DAGSubtask{
		SubtaskID: "s-128", Kind: SubtaskKindDAGRoute, Priority: 1,
	}); !errors.Is(err, ErrSubtaskLimitExceeded128) {
		t.Fatalf("expected ErrSubtaskLimitExceeded128, got %v", err)
	}

	// Export -> Marshal -> Import round-trip has zero null arrays.
	snap, err := dag.ExportSnapshot()
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	raw, err := MarshalWaitDAGSnapshot(snap)
	if err != nil {
		t.Fatalf("MarshalWaitDAGSnapshot: %v", err)
	}
	if bytes.Contains(raw, []byte("null")) {
		t.Fatalf("expected non-null arrays in serialized snapshot")
	}
	imported, err := ImportWaitDAGSnapshot(raw)
	if err != nil {
		t.Fatalf("ImportWaitDAGSnapshot: %v", err)
	}
	if _, err := imported.ScheduleNext(); err != nil {
		t.Fatalf("imported ScheduleNext: %v", err)
	}

	// Cycle detection and unknown references fail closed.
	cycleDAG, _ := NewWaitDAG("sess-cycle")
	_ = cycleDAG.AddSubtask(DAGSubtask{SubtaskID: "a", Kind: SubtaskKindDAGRoute, DependsOn: []string{"b"}})
	_ = cycleDAG.AddSubtask(DAGSubtask{SubtaskID: "b", Kind: SubtaskKindDAGRoute, DependsOn: []string{"a"}})
	if _, err := cycleDAG.ScheduleNext(); !errors.Is(err, ErrWaitDAGCycle) {
		t.Fatalf("expected ErrWaitDAGCycle, got %v", err)
	}

	danglingDAG, _ := NewWaitDAG("sess-dangling")
	_ = danglingDAG.AddSubtask(DAGSubtask{SubtaskID: "a", Kind: SubtaskKindP2PMapMerge, BlockedByTimers: []string{"missing"}})
	if _, err := danglingDAG.ScheduleNext(); !errors.Is(err, ErrUnknownDAGReference) {
		t.Fatalf("expected ErrUnknownDAGReference, got %v", err)
	}

	// Interrupting-only subtask returns nil selected and skipped=1.
	fgOnly, _ := NewWaitDAG("sess-fg")
	_ = fgOnly.AddSubtask(DAGSubtask{SubtaskID: "fg-only", Kind: SubtaskKindDAGRoute, Priority: 100, InterruptsForeground: true})
	fgRes, err := fgOnly.ScheduleNext()
	if err != nil {
		t.Fatalf("fgOnly ScheduleNext: %v", err)
	}
	if fgRes.SelectedSubtaskID != nil || fgRes.SkippedInterrupting != 1 {
		t.Fatalf("expected nil selected with skipped=1, got %+v", fgRes)
	}

	// Strict JSON rejects unknown fields and trailing data.
	valid := `{"schema":"nexus.wait_state.v1","session_id":"s1","timers":[],"subtasks":[]}`
	if _, err := UnmarshalWaitDAGSnapshot([]byte(valid)); err != nil {
		t.Fatalf("valid empty snapshot rejected: %v", err)
	}
	if _, err := UnmarshalWaitDAGSnapshot([]byte(strings.Replace(valid, `"subtasks":[]`, `"subtasks":[],"extra":true`, 1))); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for unknown field, got %v", err)
	}
	if _, err := UnmarshalWaitDAGSnapshot([]byte(valid + ` 123`)); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for trailing data, got %v", err)
	}
	if _, err := UnmarshalWaitDAGSnapshot([]byte(strings.Repeat(" ", MaxDAGEnvelopeBytes+1))); !errors.Is(err, ErrDAGLimitExceeded) {
		t.Fatalf("expected ErrDAGLimitExceeded for oversized payload, got %v", err)
	}
}

func TestWaitDAGCrossLanguageFixtureAndBoardImportExport(t *testing.T) {
	fixturePath := filepath.Join("testdata", "cross-language-contracts-v1.json")
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read vendored fixture %s: %v", fixturePath, err)
	}
	var doc struct {
		WaitStateV1 struct {
			Schema            string `json:"schema"`
			MaxTimerSecs      uint64 `json:"max_timer_secs"`
			MaxParallelTimers int    `json:"max_parallel_timers"`
			ValidParallelCase struct {
				SessionID                   string          `json:"session_id"`
				Timers                      []WaitTimerSpec `json:"timers"`
				Subtasks                    []DAGSubtask    `json:"subtasks"`
				ExpectedSelectedSubtaskID   string          `json:"expected_selected_subtask_id"`
				ExpectedSkippedInterrupting int             `json:"expected_skipped_interrupting"`
				EarlyWakeEvent              string          `json:"early_wake_event"`
				ExpectedSelectedAfterWake   string          `json:"expected_selected_after_wake"`
			} `json:"valid_parallel_case"`
			NegativeCases []struct {
				ID                          string         `json:"id"`
				Timer                       *WaitTimerSpec `json:"timer"`
				ActiveTimerCount            int            `json:"active_timer_count"`
				Subtasks                    []DAGSubtask   `json:"subtasks"`
				ExpectedError               string         `json:"expected_error"`
				ExpectedSelectedSubtaskID   *string        `json:"expected_selected_subtask_id"`
				ExpectedSkippedInterrupting int            `json:"expected_skipped_interrupting"`
			} `json:"negative_cases"`
		} `json:"wait_state_v1"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode vendored fixture: %v", err)
	}
	ws := doc.WaitStateV1
	if ws.Schema != WaitStateSchemaV1 || ws.MaxTimerSecs != MaxDAGTimerSecs || ws.MaxParallelTimers != MaxDAGTimersPerSession {
		t.Fatalf("fixture constants drift: %+v", ws)
	}

	vc := ws.ValidParallelCase
	snap := WaitDAGSnapshot{
		Schema:    ws.Schema,
		SessionID: vc.SessionID,
		Timers:    vc.Timers,
		Subtasks:  vc.Subtasks,
	}
	raw, err := MarshalWaitDAGSnapshot(snap)
	if err != nil {
		t.Fatalf("marshal valid fixture snapshot: %v", err)
	}

	b := New(Options{})
	defer b.Close()

	imp, err := b.ImportWaitDAG("tenant-a", raw)
	if err != nil {
		t.Fatalf("ImportWaitDAG: %v", err)
	}
	if imp.Schedule.SelectedSubtaskID == nil || *imp.Schedule.SelectedSubtaskID != vc.ExpectedSelectedSubtaskID {
		t.Fatalf("expected %s selected, got %v", vc.ExpectedSelectedSubtaskID, imp.Schedule.SelectedSubtaskID)
	}
	if imp.Schedule.SkippedInterrupting != vc.ExpectedSkippedInterrupting {
		t.Fatalf("expected %d skipped interrupting, got %d", vc.ExpectedSkippedInterrupting, imp.Schedule.SkippedInterrupting)
	}

	// Cross-tenant export fails uniformly with ErrNotFound; invalid session ID fails with ErrInvalidInput.
	if _, err := b.ExportWaitDAG("tenant-b", vc.SessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant export, got %v", err)
	}
	if _, err := b.ExportWaitDAG("tenant-a", "bad/session"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid session_id, got %v", err)
	}

	exported, err := b.ExportWaitDAG("tenant-a", vc.SessionID)
	if err != nil {
		t.Fatalf("ExportWaitDAG: %v", err)
	}
	reencoded, err := MarshalWaitDAGSnapshot(exported)
	if err != nil {
		t.Fatalf("re-marshal exported snapshot: %v", err)
	}
	if !bytes.Equal(raw, reencoded) {
		t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", reencoded, raw)
	}

	wakeRes, err := b.WakeWaitDAG("tenant-a", WaitDAGWakeRequest{SessionID: vc.SessionID, EventID: vc.EarlyWakeEvent})
	if err != nil {
		t.Fatalf("WakeWaitDAG: %v", err)
	}
	if wakeRes.Schedule.SelectedSubtaskID == nil || *wakeRes.Schedule.SelectedSubtaskID != vc.ExpectedSelectedAfterWake {
		t.Fatalf("expected %s after wake, got %v", vc.ExpectedSelectedAfterWake, wakeRes.Schedule.SelectedSubtaskID)
	}

	// Negative fixture cases.
	for _, nc := range ws.NegativeCases {
		switch nc.ID {
		case "timer_over_15m_cap":
			if err := ValidateDAGTimerSpec(*nc.Timer); !errors.Is(err, ErrDurationExceedsMax900s) {
				t.Fatalf("%s: expected ErrDurationExceedsMax900s, got %v", nc.ID, err)
			}
		case "timer_zero_duration":
			if err := ValidateDAGTimerSpec(*nc.Timer); !errors.Is(err, ErrDurationMustBePositive) {
				t.Fatalf("%s: expected ErrDurationMustBePositive, got %v", nc.ID, err)
			}
		case "too_many_parallel_timers":
			many := make([]WaitTimerSpec, nc.ActiveTimerCount)
			for i := range many {
				many[i] = WaitTimerSpec{TimerID: fmt.Sprintf("t-%02d", i), DurationSecs: 60, RemainingSecs: 60, Active: true}
			}
			err := ValidateWaitDAGSnapshot(WaitDAGSnapshot{Schema: WaitStateSchemaV1, SessionID: "s-many", Timers: many, Subtasks: []DAGSubtask{}})
			if !errors.Is(err, ErrParallelTimerLimitExceeded32) {
				t.Fatalf("%s: expected ErrParallelTimerLimitExceeded32, got %v", nc.ID, err)
			}
		case "interrupting_only_skipped":
			dag, err := NewWaitDAG("s-int-only")
			if err != nil {
				t.Fatal(err)
			}
			for _, st := range nc.Subtasks {
				if err := dag.AddSubtask(st); err != nil {
					t.Fatal(err)
				}
			}
			dec, err := dag.ScheduleNext()
			if err != nil {
				t.Fatal(err)
			}
			if dec.SelectedSubtaskID != nil || dec.SkippedInterrupting != nc.ExpectedSkippedInterrupting {
				t.Fatalf("%s: unexpected decision %+v", nc.ID, dec)
			}
		}
	}

	// Cycle rejected by ImportWaitDAG.
	cyclePayload := `{"schema":"nexus.wait_state.v1","session_id":"sess-cyc","timers":[],"subtasks":[{"subtask_id":"a","kind":"dag_route","depends_on":["b"],"blocked_by_timers":[],"priority":1,"interrupts_foreground":false,"completed":false},{"subtask_id":"b","kind":"dag_route","depends_on":["a"],"blocked_by_timers":[],"priority":1,"interrupts_foreground":false,"completed":false}]}`
	if _, err := b.ImportWaitDAG("tenant-a", []byte(cyclePayload)); !errors.Is(err, ErrWaitDAGCycle) {
		t.Fatalf("expected ErrWaitDAGCycle on cyclic import, got %v", err)
	}
}
