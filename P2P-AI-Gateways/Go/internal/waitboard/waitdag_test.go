package waitboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSelectNextSiblingBranchNonInterruptingAndCap(t *testing.T) {
	branches := []WaitBranch{
		{BranchID: "fg-blocker", State: BranchReady, Priority: 100, TimerRemainingSecs: 0, InterruptsForeground: true},
		{BranchID: "wait-timer", State: BranchWaiting, Priority: 50, TimerRemainingSecs: 120, InterruptsForeground: false},
		{BranchID: "bg-sibling-b", State: BranchReady, Priority: 10, TimerRemainingSecs: 0, InterruptsForeground: false},
		{BranchID: "bg-sibling-a", State: BranchReady, Priority: 10, TimerRemainingSecs: 0, InterruptsForeground: false},
		{BranchID: "running-1", State: BranchRunning, Priority: 99, TimerRemainingSecs: 5, InterruptsForeground: false},
	}
	dec, err := SelectNextSiblingBranch(branches)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dec.SelectedBranchID == nil || *dec.SelectedBranchID != "bg-sibling-a" {
		t.Fatalf("expected bg-sibling-a tie-break, got %v", dec.SelectedBranchID)
	}
	if dec.TickingWaitingBranches != 1 {
		t.Fatalf("expected 1 ticking waiting branch, got %d", dec.TickingWaitingBranches)
	}
	if dec.SkippedInterruptingBranches != 1 {
		t.Fatalf("expected 1 skipped interrupting branch, got %d", dec.SkippedInterruptingBranches)
	}

	// Reject > 900s timer cap (CWE-400 / WAIT-03..06).
	if _, err := SelectNextSiblingBranch([]WaitBranch{
		{BranchID: "too-long", State: BranchWaiting, Priority: 1, TimerRemainingSecs: MaxDAGTimerSecs + 1},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for >900s timer, got %v", err)
	}

	// Reject > 128 branches.
	many := make([]WaitBranch, MaxDAGBranches+1)
	for i := range many {
		many[i] = WaitBranch{BranchID: fmt.Sprintf("b-%03d", i), State: BranchWaiting}
	}
	if _, err := SelectNextSiblingBranch(many); !errors.Is(err, ErrDAGLimitExceeded) {
		t.Fatalf("expected ErrDAGLimitExceeded for 129 branches, got %v", err)
	}

	// Reject duplicate IDs and bad state.
	if _, err := SelectNextSiblingBranch([]WaitBranch{
		{BranchID: "dup", State: BranchReady},
		{BranchID: "dup", State: BranchWaiting},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for duplicate branch, got %v", err)
	}
	if _, err := SelectNextSiblingBranch([]WaitBranch{
		{BranchID: "bad-state", State: BranchState("paused")},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid state, got %v", err)
	}
}

func TestWaitDAGSession32TimersAndEnvelopeRoundTrip(t *testing.T) {
	sess, err := NewWaitDAGSession("sess-interop-1", 4)
	if err != nil {
		t.Fatalf("NewWaitDAGSession failed: %v", err)
	}
	for i := 0; i < MaxDAGTimersPerSession; i++ {
		err := sess.RegisterTimer(WaitTimerSpec{
			TimerID:       fmt.Sprintf("t-%02d", i),
			DurationSecs:  MaxDAGTimerSecs,
			RemainingSecs: 300,
			WakeOn:        []string{"ev-build"},
			Active:        true,
		})
		if err != nil {
			t.Fatalf("register timer %d failed: %v", i, err)
		}
	}
	if got := sess.ActiveCount(); got != 32 {
		t.Fatalf("expected 32 active timers, got %d", got)
	}
	// 33rd concurrent timer must fail closed.
	if err := sess.RegisterTimer(WaitTimerSpec{
		TimerID: "t-32", DurationSecs: 60, RemainingSecs: 60, Active: true,
	}); !errors.Is(err, ErrDAGLimitExceeded) {
		t.Fatalf("expected ErrDAGLimitExceeded at 33rd timer, got %v", err)
	}
	// Over 900s must fail closed.
	if err := sess.RegisterTimer(WaitTimerSpec{
		TimerID: "t-bad", DurationSecs: 901, RemainingSecs: 60, Active: true,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for 901s timer, got %v", err)
	}

	// Resolving one frees capacity for a sibling timer.
	if !sess.ResolveTimer("t-00") {
		t.Fatalf("expected ResolveTimer(t-00) to succeed")
	}
	if err := sess.RegisterTimer(WaitTimerSpec{
		TimerID: "t-replacement", DurationSecs: 120, RemainingSecs: 120, WakeOn: []string{}, Active: true,
	}); err != nil {
		t.Fatalf("replacement timer after resolve failed: %v", err)
	}

	env, err := sess.ExportEnvelope(1767267200000, []string{"p2p-merge-1", "dag-ready-2"})
	if err != nil {
		t.Fatalf("ExportEnvelope failed: %v", err)
	}
	raw, err := MarshalWaitStateEnvelope(env)
	if err != nil {
		t.Fatalf("MarshalWaitStateEnvelope failed: %v", err)
	}
	if bytes.Contains(raw, []byte("null")) {
		t.Fatalf("expected non-null arrays for Rust serde interop, got %s", string(raw))
	}

	decoded, err := UnmarshalWaitStateEnvelope(raw)
	if err != nil {
		t.Fatalf("UnmarshalWaitStateEnvelope failed: %v", err)
	}
	if decoded.Schema != WaitStateSchemaV1 || len(decoded.ActiveTimers) != 32 || decoded.StationWIPBound != 4 {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
	if len(decoded.ReadySubtaskIDs) != 2 || decoded.ReadySubtaskIDs[0] != "p2p-merge-1" {
		t.Fatalf("unexpected ready subtasks: %+v", decoded.ReadySubtaskIDs)
	}
}

func TestWaitStateEnvelopeValidationRejectsTampering(t *testing.T) {
	validJSON := `{"schema":"nexus.wait_state.v1","session_id":"s1","exported_at_ms":1,"max_timer_secs":900,"max_parallel_timers":32,"active_timers":[],"ready_subtask_ids":[],"station_wip_bound":4}`
	if _, err := UnmarshalWaitStateEnvelope([]byte(validJSON)); err != nil {
		t.Fatalf("expected valid empty envelope, got %v", err)
	}

	cases := []struct {
		name    string
		payload string
		wantErr error
	}{
		{"empty", "", ErrInvalidEnvelope},
		{"unknown_field", strings.Replace(validJSON, `"station_wip_bound":4`, `"station_wip_bound":4,"extra":1`, 1), ErrInvalidEnvelope},
		{"trailing_data", validJSON + ` {}`, ErrInvalidEnvelope},
		{"bad_schema", strings.Replace(validJSON, "nexus.wait_state.v1", "nexus.wait_state.v2", 1), ErrInvalidEnvelope},
		{"bad_max_timer", strings.Replace(validJSON, `"max_timer_secs":900`, `"max_timer_secs":1200`, 1), ErrInvalidEnvelope},
		{"bad_max_parallel", strings.Replace(validJSON, `"max_parallel_timers":32`, `"max_parallel_timers":64`, 1), ErrInvalidEnvelope},
		{"bad_wip_zero", strings.Replace(validJSON, `"station_wip_bound":4`, `"station_wip_bound":0`, 1), ErrInvalidEnvelope},
		{"oversized", strings.Repeat(" ", MaxDAGEnvelopeBytes+1), ErrDAGLimitExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UnmarshalWaitStateEnvelope([]byte(tc.payload)); !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}

	// Inactive timer inside active_timers must fail closed.
	badEnv := WaitStateEnvelopeV1{
		Schema:            WaitStateSchemaV1,
		SessionID:         "s1",
		MaxTimerSecs:      MaxDAGTimerSecs,
		MaxParallelTimers: MaxDAGTimersPerSession,
		ActiveTimers:      []WaitTimerSpec{{TimerID: "t1", DurationSecs: 60, RemainingSecs: 0, Active: false}},
		ReadySubtaskIDs:   []string{},
		StationWIPBound:   2,
	}
	raw, _ := json.Marshal(badEnv)
	if _, err := UnmarshalWaitStateEnvelope(raw); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for inactive timer in active_timers, got %v", err)
	}
}
