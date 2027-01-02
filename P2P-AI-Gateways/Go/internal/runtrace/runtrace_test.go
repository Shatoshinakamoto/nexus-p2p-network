package runtrace

import (
	"errors"
	"strings"
	"testing"
)

func baseSpan(runID, spanID, parentID string, stage Stage, ts, end int64) Span {
	return Span{
		RunID:        runID,
		SpanID:       spanID,
		ParentSpanID: parentID,
		Stage:        stage,
		Label:        "step-" + spanID,
		TimestampNS:  ts,
		EndNS:        end,
		Status:       StatusOK,
		Attrs:        map[string]string{"owner": "agent-1"},
	}
}

func TestChatPlanBuildSwarmFlowAndDigest(t *testing.T) {
	tr, err := New("run-001", DefaultConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	steps := []Span{
		baseSpan("run-001", "s1", "", StageChat, 100, 150),
		baseSpan("run-001", "s2", "s1", StagePlan, 160, 200),
		baseSpan("run-001", "s3", "s2", StagePlan, 210, 240),
		baseSpan("run-001", "s4", "s3", StageBuild, 250, 350),
		baseSpan("run-001", "s5", "s4", StageSwarm, 360, 500),
	}
	for _, s := range steps {
		if err := tr.Record(s); err != nil {
			t.Fatalf("Record %s: %v", s.SpanID, err)
		}
	}
	if tr.Len() != 5 || tr.RunID() != "run-001" || tr.LastTimestampNS() != 360 {
		t.Fatalf("unexpected trace metadata: len=%d id=%s last=%d", tr.Len(), tr.RunID(), tr.LastTimestampNS())
	}

	// Mutating caller map after Record must not alter snapshot.
	steps[0].Attrs["owner"] = "tampered"
	env := tr.Snapshot()
	if env.Spans[0].Attrs["owner"] != "agent-1" {
		t.Fatalf("snapshot mutated via caller map: %v", env.Spans[0].Attrs)
	}
	// Mutating snapshot must not alter internal trace state.
	env.Spans[0].Attrs["owner"] = "mutated-snap"
	env2 := tr.Snapshot()
	if env2.Spans[0].Attrs["owner"] != "agent-1" {
		t.Fatalf("trace mutated via snapshot: %v", env2.Spans[0].Attrs)
	}

	if err := ValidateEnvelope(env2, DefaultConfig()); err != nil {
		t.Fatalf("ValidateEnvelope: %v", err)
	}

	// Tampering with digest or field must fail validation.
	bad := env2
	bad.Spans = append([]Span(nil), env2.Spans...)
	bad.Spans[0].Label = "tampered"
	if err := ValidateEnvelope(bad, DefaultConfig()); !errors.Is(err, ErrInvalidDigest) {
		t.Fatalf("expected ErrInvalidDigest, got %v", err)
	}
}

func TestCycleAndTransitionRejection(t *testing.T) {
	tr, err := New("run-cyc", DefaultConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Self-parent cycle.
	self := baseSpan("run-cyc", "s1", "s1", StageChat, 10, 20)
	if err := tr.Record(self); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected self-parent ErrCycleDetected, got %v", err)
	}

	if err := tr.Record(baseSpan("run-cyc", "s1", "", StageChat, 10, 20)); err != nil {
		t.Fatalf("record s1: %v", err)
	}
	// Disallowed skip (chat -> swarm) when AllowStageSkip is false.
	if err := tr.Record(baseSpan("run-cyc", "s2", "s1", StageSwarm, 30, 40)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for skip, got %v", err)
	}
	if err := tr.Record(baseSpan("run-cyc", "s2", "s1", StagePlan, 30, 40)); err != nil {
		t.Fatalf("record s2: %v", err)
	}
	// Backward transition (plan -> chat) rejected.
	if err := tr.Record(baseSpan("run-cyc", "s3", "s2", StageChat, 50, 60)); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for backward edge, got %v", err)
	}
	// Non-monotonic timestamp rejected.
	if err := tr.Record(baseSpan("run-cyc", "s3", "s2", StageBuild, 29, 40)); !errors.Is(err, ErrNonMonotonicTime) {
		t.Fatalf("expected ErrNonMonotonicTime, got %v", err)
	}
	// End before start rejected.
	if err := tr.Record(baseSpan("run-cyc", "s3", "s2", StageBuild, 50, 45)); !errors.Is(err, ErrNonMonotonicTime) {
		t.Fatalf("expected ErrNonMonotonicTime for end<start, got %v", err)
	}
	// Missing parent rejected.
	if err := tr.Record(baseSpan("run-cyc", "s3", "missing", StageBuild, 50, 60)); !errors.Is(err, ErrParentNotFound) {
		t.Fatalf("expected ErrParentNotFound, got %v", err)
	}
	// RunID mismatch rejected.
	if err := tr.Record(baseSpan("other-run", "s3", "s2", StageBuild, 50, 60)); !errors.Is(err, ErrRunIDMismatch) {
		t.Fatalf("expected ErrRunIDMismatch, got %v", err)
	}
	// Duplicate span_id rejected.
	if err := tr.Record(baseSpan("run-cyc", "s2", "s1", StagePlan, 50, 60)); !errors.Is(err, ErrDuplicateSpan) {
		t.Fatalf("expected ErrDuplicateSpan, got %v", err)
	}

	// Mutual forward cycle (a -> b -> a) rejected by ValidateEnvelope.
	env := Envelope{
		RunID: "run-mutual",
		Spans: []Span{
			baseSpan("run-mutual", "a", "b", StageChat, 10, 20),
			baseSpan("run-mutual", "b", "a", StageChat, 20, 30),
		},
	}
	if err := ValidateEnvelope(env, DefaultConfig()); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected mutual ErrCycleDetected, got %v", err)
	}
}

func TestAllowStageSkipAndBounds(t *testing.T) {
	cfg := Config{MaxSpans: 2, AllowStageSkip: true}
	tr, err := New("run-skip", cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := tr.Record(baseSpan("run-skip", "s1", "", StageChat, 1, 2)); err != nil {
		t.Fatalf("record s1: %v", err)
	}
	if err := tr.Record(baseSpan("run-skip", "s2", "s1", StageSwarm, 3, 4)); err != nil {
		t.Fatalf("record s2 with skip: %v", err)
	}
	if err := tr.Record(baseSpan("run-skip", "s3", "s2", StageSwarm, 5, 6)); !errors.Is(err, ErrBufferFull) {
		t.Fatalf("expected ErrBufferFull, got %v", err)
	}

	if _, err := New("run-bad", Config{MaxSpans: 0}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for MaxSpans=0, got %v", err)
	}
	if _, err := New("run-bad", Config{MaxSpans: MaxSpans + 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for MaxSpans>Max, got %v", err)
	}
	if _, err := New("bad\nid", DefaultConfig()); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected ErrInvalidID for control char, got %v", err)
	}

	// Control chars and attr cap rejected.
	tr2, _ := New("run-attrs", DefaultConfig())
	s := baseSpan("run-attrs", "s1", "", StageChat, 1, 2)
	s.Label = "ok\nline"
	if err := tr2.Record(s); !errors.Is(err, ErrInvalidText) {
		t.Fatalf("expected ErrInvalidText, got %v", err)
	}
	s.Label = "clean"
	s.Attrs = make(map[string]string, MaxAttrs+1)
	for i := 0; i <= MaxAttrs; i++ {
		s.Attrs["k"+strings.Repeat("a", i)] = "v"
	}
	if err := tr2.Record(s); !errors.Is(err, ErrInvalidAttr) {
		t.Fatalf("expected ErrInvalidAttr, got %v", err)
	}
	s.Attrs = nil
	s.Status = "bogus"
	if err := tr2.Record(s); !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("expected ErrInvalidStatus, got %v", err)
	}
	s.Status = StatusOK
	s.Stage = Stage("unknown")
	if err := tr2.Record(s); !errors.Is(err, ErrInvalidStage) {
		t.Fatalf("expected ErrInvalidStage, got %v", err)
	}
}
