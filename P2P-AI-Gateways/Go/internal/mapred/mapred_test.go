package mapred

import (
	"errors"
	"strings"
	"testing"
)

func TestPlanShardsDedupAndCitationPreservation(t *testing.T) {
	cfg := DefaultPlanConfig()
	cfg.MaxShardBytes = 128
	cfg.MaxShardTokens = 64
	cfg.TotalTokenBudget = 512

	chunks := []Chunk{
		{CitationID: "doc:1", Text: "alpha clause states deadline is May 1"},
		{CitationID: "doc:2", Text: "alpha clause states deadline is May 1"},
		{CitationID: "doc:3", Text: "beta clause states penalty is zero"},
	}

	planA, err := PlanShards(cfg, chunks)
	if err != nil {
		t.Fatalf("PlanShards(A) failed: %v", err)
	}
	planB, err := PlanShards(cfg, chunks)
	if err != nil {
		t.Fatalf("PlanShards(B) failed: %v", err)
	}
	if planA.UniqueChunks != 2 || planA.DeduplicatedChunks != 1 {
		t.Fatalf("unexpected dedup stats: unique=%d dedup=%d", planA.UniqueChunks, planA.DeduplicatedChunks)
	}
	if len(planA.AllCitations) != 3 {
		t.Fatalf("expected all 3 citations preserved, got %v", planA.AllCitations)
	}
	if planA.Shards[0].ID != planB.Shards[0].ID || planA.TotalEstimatedTokens != planB.TotalEstimatedTokens {
		t.Fatalf("plan not deterministic: %+v vs %+v", planA, planB)
	}
	// Alias doc:2 must appear inside shard citations.
	foundAlias := false
	for _, sh := range planA.Shards {
		for _, c := range sh.Citations {
			if c == "doc:2" {
				foundAlias = true
			}
		}
	}
	if !foundAlias {
		t.Fatalf("alias citation doc:2 was lost: %+v", planA.Shards)
	}
}

func TestPlanShardsEnforcesSplitsAndBudgets(t *testing.T) {
	cfg := PlanConfig{
		MaxShards:        4,
		MaxShardBytes:    80,
		MaxShardTokens:   40,
		TotalTokenBudget: 200,
		Deduplicate:      true,
	}
	longText := strings.Repeat("contract term line here\n", 10) // 240 bytes -> needs splitting
	plan, err := PlanShards(cfg, []Chunk{{CitationID: "c1", Text: longText}})
	if err != nil {
		t.Fatalf("expected valid split plan, got %v", err)
	}
	if len(plan.Shards) < 3 {
		t.Fatalf("expected >= 3 shards after splitting, got %d", len(plan.Shards))
	}
	for _, sh := range plan.Shards {
		if sh.Bytes > cfg.MaxShardBytes || sh.EstimatedTokens > cfg.MaxShardTokens {
			t.Fatalf("shard %s exceeded caps: bytes=%d tokens=%d", sh.ID, sh.Bytes, sh.EstimatedTokens)
		}
	}

	// Exceeding MaxShards fails closed.
	tightShards := cfg
	tightShards.MaxShards = 1
	if _, err := PlanShards(tightShards, []Chunk{{CitationID: "c1", Text: longText}}); !errors.Is(err, ErrShardLimitExceeded) {
		t.Fatalf("expected ErrShardLimitExceeded, got %v", err)
	}

	// Exceeding TotalTokenBudget fails closed.
	tightBudget := cfg
	tightBudget.TotalTokenBudget = 50
	if _, err := PlanShards(tightBudget, []Chunk{{CitationID: "c1", Text: longText}}); !errors.Is(err, ErrTokenBudgetExceeded) {
		t.Fatalf("expected ErrTokenBudgetExceeded, got %v", err)
	}
}

func TestSynthesizeDeterministicAndCitationEnforcement(t *testing.T) {
	cfg := PlanConfig{
		MaxShards:        4,
		MaxShardBytes:    64,
		MaxShardTokens:   32,
		TotalTokenBudget: 200,
		Deduplicate:      true,
	}
	chunks := []Chunk{
		{CitationID: "sec-1", Text: strings.Repeat("a", 50)},
		{CitationID: "sec-2", Text: strings.Repeat("b", 50)},
	}
	plan, err := PlanShards(cfg, chunks)
	if err != nil {
		t.Fatalf("PlanShards failed: %v", err)
	}
	if len(plan.Shards) != 2 {
		t.Fatalf("expected 2 shards, got %d", len(plan.Shards))
	}

	// Notes supplied in reverse order must synthesize identically to forward order.
	n1 := MapNote{ShardID: plan.Shards[0].ID, CitationIDs: []string{"sec-1"}, Summary: "First fact."}
	n2 := MapNote{ShardID: plan.Shards[1].ID, CitationIDs: []string{"sec-2"}, Summary: "Second fact."}

	synA, err := Synthesize(plan, []MapNote{n1, n2}, 100)
	if err != nil {
		t.Fatalf("Synthesize(A) failed: %v", err)
	}
	synB, err := Synthesize(plan, []MapNote{n2, n1}, 100)
	if err != nil {
		t.Fatalf("Synthesize(B) failed: %v", err)
	}
	if synA.Text != synB.Text || synA.Digest != synB.Digest {
		t.Fatalf("synthesis order not deterministic:\n%s\nvs\n%s", synA.Text, synB.Text)
	}
	if !strings.Contains(synA.Text, "[cite:sec-1]") || !strings.Contains(synA.Text, "[cite:sec-2]") {
		t.Fatalf("citations missing from synthesis: %q", synA.Text)
	}
	if len(synA.MissingCitationIDs) != 0 {
		t.Fatalf("expected no missing citations, got %v", synA.MissingCitationIDs)
	}

	// Cross-shard fabricated citation must fail closed.
	badCite := MapNote{ShardID: plan.Shards[0].ID, CitationIDs: []string{"sec-2"}, Summary: "Spoofed."}
	if _, err := Synthesize(plan, []MapNote{badCite, n2}, 100); !errors.Is(err, ErrMissingCitation) {
		t.Fatalf("expected ErrMissingCitation for cross-shard cite, got %v", err)
	}

	// Missing shard note fails closed.
	if _, err := Synthesize(plan, []MapNote{n1}, 100); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing shard note, got %v", err)
	}

	// Duplicate shard note fails closed.
	if _, err := Synthesize(plan, []MapNote{n1, n1}, 100); !errors.Is(err, ErrDuplicateShardID) {
		t.Fatalf("expected ErrDuplicateShardID, got %v", err)
	}

	// Apex token budget exceeded fails closed.
	if _, err := Synthesize(plan, []MapNote{n1, n2}, 5); !errors.Is(err, ErrTokenBudgetExceeded) {
		t.Fatalf("expected ErrTokenBudgetExceeded, got %v", err)
	}
}
