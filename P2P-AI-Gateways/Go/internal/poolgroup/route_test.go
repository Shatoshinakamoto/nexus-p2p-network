package poolgroup

import (
	"errors"
	"strings"
	"testing"
)

func threeStageGroup(id, model string, trust TrustLevel, tps float64) PoolGroup {
	members := []Member{
		{PeerID: "peer-a", LayerStart: 0, LayerEnd: 10, VRAMGB: 8, MaxConcurrency: 4, Trust: trust, Healthy: true, MeasuredTPS: tps},
		{PeerID: "peer-b", LayerStart: 10, LayerEnd: 20, VRAMGB: 8, MaxConcurrency: 2, Trust: trust, Healthy: true, MeasuredTPS: tps},
		{PeerID: "peer-c", LayerStart: 20, LayerEnd: 32, VRAMGB: 8, MaxConcurrency: 3, Trust: trust, Healthy: true, MeasuredTPS: tps},
	}
	rules := []TierRule{
		{Name: "mid", MinVRAMGB: 16, MinTPS: 5},
		{Name: "apex", MinVRAMGB: 24, MinTPS: 20},
	}
	g, err := Build(id, model, 32, members, rules)
	if err != nil {
		panic(err)
	}
	return g
}

func TestBuildStagePipelineMultiStage(t *testing.T) {
	g := threeStageGroup("pool-3", "qwen:32b", TrustPrivate, 25)
	pipe, err := BuildStagePipeline(g)
	if err != nil {
		t.Fatalf("BuildStagePipeline failed: %v", err)
	}
	if pipe.HeadPeerID != "peer-a" || pipe.TailPeerID != "peer-c" || len(pipe.Hops) != 3 {
		t.Fatalf("unexpected pipeline: %+v", pipe)
	}
	if !pipe.Hops[0].IsHead || pipe.Hops[0].IsTail {
		t.Fatalf("hop 0 head/tail flags wrong: %+v", pipe.Hops[0])
	}
	if pipe.Hops[1].IsHead || pipe.Hops[1].IsTail {
		t.Fatalf("hop 1 head/tail flags wrong: %+v", pipe.Hops[1])
	}
	if pipe.Hops[2].IsHead || !pipe.Hops[2].IsTail {
		t.Fatalf("hop 2 head/tail flags wrong: %+v", pipe.Hops[2])
	}

	// Single-member group cannot form a multi-stage pipeline.
	single := PoolGroup{
		ID:          "pool-1",
		Model:       "qwen:7b",
		TotalLayers: 16,
		Healthy:     true,
		Members:     []Member{{PeerID: "peer-a", LayerStart: 0, LayerEnd: 16, Healthy: true}},
	}
	if _, err := BuildStagePipeline(single); !errors.Is(err, ErrInvalidPipeline) {
		t.Fatalf("expected ErrInvalidPipeline for single member, got %v", err)
	}

	// Departed member fails fast.
	if err := g.RecordMemberDeparture("peer-b", "timeout"); err != nil {
		t.Fatalf("RecordMemberDeparture failed: %v", err)
	}
	if _, err := BuildStagePipeline(g); !errors.Is(err, ErrInvalidPipeline) {
		t.Fatalf("expected ErrInvalidPipeline after departure, got %v", err)
	}
}

func TestPlanGroupRouteSelectionAndTrustIsolation(t *testing.T) {
	mixedMembers := []Member{
		{PeerID: "peer-p", LayerStart: 0, LayerEnd: 16, VRAMGB: 8, MaxConcurrency: 4, Trust: TrustPrivate, Healthy: true, MeasuredTPS: 40},
		{PeerID: "peer-t", LayerStart: 16, LayerEnd: 32, VRAMGB: 8, MaxConcurrency: 4, Trust: TrustTrusted, Healthy: true, MeasuredTPS: 40},
	}
	mixed, err := Build("pool-mixed", "qwen:32b", 32, mixedMembers, nil)
	if err != nil {
		t.Fatalf("build mixed failed: %v", err)
	}
	departed := threeStageGroup("pool-gone", "qwen:32b", TrustPrivate, 99)
	if err := departed.RecordMemberDeparture("peer-a", "disconnect"); err != nil {
		t.Fatalf("departure failed: %v", err)
	}
	slow := threeStageGroup("pool-slow", "qwen:32b", TrustPrivate, 10)
	fast := threeStageGroup("pool-fast", "qwen:32b", TrustPrivate, 28)
	otherModel := threeStageGroup("pool-other", "llama:8b", TrustPrivate, 50)

	dec, err := PlanGroupRoute([]PoolGroup{mixed, departed, slow, fast, otherModel}, RouteRequest{
		RequestID: "req-1",
		Model:     "qwen:32b",
		NeedTrust: TrustPrivate,
		Stream:    true,
	})
	if err != nil {
		t.Fatalf("PlanGroupRoute failed: %v", err)
	}
	if dec.GroupID != "pool-fast" || dec.Lane != LaneNexusSlice || dec.StageCount != 3 || !dec.Stream {
		t.Fatalf("unexpected route decision: %+v", dec)
	}
	if dec.HeadPeerID != "peer-a" || dec.TailPeerID != "peer-c" || dec.Tier != "apex" {
		t.Fatalf("unexpected pipeline endpoints/tier: %+v", dec)
	}
	if len(dec.Rejections) != 3 {
		t.Fatalf("expected 3 rejections, got %+v", dec.Rejections)
	}

	// Private request with only mixed-trust group must fail closed.
	_, err = PlanGroupRoute([]PoolGroup{mixed}, RouteRequest{
		RequestID: "req-2",
		Model:     "qwen:32b",
		NeedTrust: TrustPrivate,
	})
	if !errors.Is(err, ErrNoEligibleGroup) {
		t.Fatalf("expected ErrNoEligibleGroup for mixed-trust private request, got %v", err)
	}

	// Unsupported lane must fail closed.
	_, err = PlanGroupRoute([]PoolGroup{fast}, RouteRequest{
		RequestID: "req-3",
		Model:     "qwen:32b",
		Lane:      "ollama-raw",
		NeedTrust: TrustPublic,
	})
	if !errors.Is(err, ErrInvalidRouteRequest) {
		t.Fatalf("expected ErrInvalidRouteRequest for bad lane, got %v", err)
	}
}

func TestStreamChunkValidationAndNetstringFraming(t *testing.T) {
	frame, err := EncodeStreamFrame(0, StreamChunk{GroupID: "pool-fast", Seq: 0, Payload: "hello", Done: false}, 64)
	if err != nil {
		t.Fatalf("EncodeStreamFrame failed: %v", err)
	}
	want := "15:NSR22-STREAM-V1,9:pool-fast,1:0,1:0,5:hello,"
	if frame != want {
		t.Fatalf("got frame %q, want %q", frame, want)
	}

	// Terminal chunk may carry empty payload.
	if err := ValidateStreamChunk(1, StreamChunk{GroupID: "pool-fast", Seq: 1, Payload: "", Done: true}, 64); err != nil {
		t.Fatalf("terminal empty chunk rejected: %v", err)
	}

	// Reject out-of-order sequence, empty non-terminal chunk, oversize, invalid UTF-8.
	badCases := []struct {
		name string
		seq  uint64
		c    StreamChunk
	}{
		{"seq_gap", 2, StreamChunk{GroupID: "pool-fast", Seq: 3, Payload: "hi"}},
		{"empty_mid", 0, StreamChunk{GroupID: "pool-fast", Seq: 0, Payload: "", Done: false}},
		{"oversize", 0, StreamChunk{GroupID: "pool-fast", Seq: 0, Payload: strings.Repeat("a", 65)}},
		{"bad_utf8", 0, StreamChunk{GroupID: "pool-fast", Seq: 0, Payload: string([]byte{0xff, 0xfe})}},
		{"bad_id", 0, StreamChunk{GroupID: "bad id!", Seq: 0, Payload: "hi"}},
	}
	for _, tc := range badCases {
		if err := ValidateStreamChunk(tc.seq, tc.c, 64); !errors.Is(err, ErrInvalidStreamFrame) {
			t.Errorf("%s: expected ErrInvalidStreamFrame, got %v", tc.name, err)
		}
	}
}
