package gateway

import (
	"strings"
	"testing"
)

func TestCheckShardOutputDrift(t *testing.T) {
	// Clean on-topic answer passes.
	ok := CheckShardOutputDrift(
		"Explain how distributed pipeline stages exchange activation tensors safely",
		"Distributed pipeline stages exchange activation tensors over mutual TLS with strict size bounds.",
		ShardDriftConfig{MinPromptOverlap: 0.25},
	)
	if !ok.OK || ok.Reason != "" {
		t.Fatalf("expected clean pass, got %+v", ok)
	}

	// Empty / whitespace answer fails.
	if r := CheckShardOutputDrift("hello", "   \n\t ", ShardDriftConfig{}); r.OK || r.Reason != ReasonShardEmpty {
		t.Fatalf("expected shard_empty, got %+v", r)
	}

	// Control-character corruption fails.
	badCtrl := "abc" + strings.Repeat("\x00\x01\x02", 20)
	if r := CheckShardOutputDrift("hello", badCtrl, ShardDriftConfig{}); r.OK || r.Reason != ReasonShardControlChars {
		t.Fatalf("expected shard_control_chars, got %+v", r)
	}

	// Rune repetition collapse fails.
	if r := CheckShardOutputDrift("hello", strings.Repeat("z", 30), ShardDriftConfig{}); r.OK || r.Reason != ReasonShardRepetitionLoop {
		t.Fatalf("expected rune repetition loop, got %+v", r)
	}

	// Word repetition collapse fails.
	loop := strings.Repeat("spam ", 20)
	if r := CheckShardOutputDrift("hello", loop, ShardDriftConfig{}); r.OK || r.Reason != ReasonShardRepetitionLoop {
		t.Fatalf("expected word repetition loop, got %+v", r)
	}

	// Severe prompt drift fails when MinPromptOverlap is enabled.
	drift := CheckShardOutputDrift(
		"Summarize the Linux kernel memory allocator patch security risks",
		"Bananas are yellow tropical fruits grown in warm climates.",
		ShardDriftConfig{MinPromptOverlap: 0.25},
	)
	if drift.OK || drift.Reason != ReasonShardLowRelevance {
		t.Fatalf("expected shard_low_relevance, got %+v", drift)
	}

	// Short prompt skips overlap check (avoids false positives).
	short := CheckShardOutputDrift("Hi there", "Hello! How can I assist you today?", ShardDriftConfig{MinPromptOverlap: 0.5})
	if !short.OK {
		t.Fatalf("short prompt should not trigger overlap failure: %+v", short)
	}

	// Verify RecordShardDrift records a bounded strike only for fixed allow-listed reasons on public nodes.
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return 100 })
	r.repCfg = ReputationConfig{On: true, HalfLifeSec: 3600, Threshold: 0.2}
	n := &Node{ID: "node-drift-1", Name: "pub-drift", Kind: "gpu", VRAMGB: 12}
	n.SetTrust(TrustPublic)
	r.Nodes[n.ID] = n
	if RecordShardDrift(r, "pub-drift", ShardDriftResult{OK: true, Reason: ReasonShardEmpty}) {
		t.Fatal("OK result must never strike")
	}
	if RecordShardDrift(r, "pub-drift", ShardDriftResult{OK: false, Reason: "arbitrary_evil"}) {
		t.Fatal("unlisted reason must never strike")
	}
	if !RecordShardDrift(r, "pub-drift", drift) {
		t.Fatal("expected strike for shard_low_relevance")
	}
	if e := r.rep["pub-drift"]; e == nil || e.Strikes != 1 || e.LastWhy != ReasonShardLowRelevance {
		t.Fatalf("unexpected reputation entry: %+v", e)
	}
}
