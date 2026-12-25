package gateway

// shared_limits_test.go — PRC-F-30: HTTP-registered node limits (job_limit, rate_per_min)
// carried across Redis replicas on register and heartbeat, with strict fail-closed bounds.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

func TestSharedNodeLimitsAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	sa := sharedClient(t, mr)
	sb := sharedClient(t, mr)
	rule := nodeAddrRule{allowPrivate: true}

	clock := func() float64 { return 100 }
	ra := NewRegistry(DefaultConfig().Clusters, 30, clock)
	rb := NewRegistry(DefaultConfig().Clusters, 30, clock)
	ra.AttachShared(sa, rule)
	rb.AttachShared(sb, rule)

	sum := sha256.Sum256([]byte("tok-limits-test"))
	tokHash := hex.EncodeToString(sum[:])
	n := &Node{
		ID:         "0123456789abcdef",
		Name:       "http-limit-node",
		Kind:       "gpu",
		Endpoint:   "http://127.0.0.1:11434",
		TokenHash:  tokHash,
		VRAMGB:     12,
		RAMGB:      32,
		CPUCores:   8,
		Models:     []string{"llama3.2:1b"},
		JobLimit:   3,
		RatePerMin: 90,
	}
	if _, err := sa.RegisterNode(n, 100); err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	if err := rb.Sync(); err != nil {
		t.Fatalf("rb.Sync after register: %v", err)
	}
	gotB := rb.Nodes[n.ID]
	if gotB == nil || gotB.JobLimit != 3 || gotB.RatePerMin != 90 {
		t.Fatalf("replica B limits after register = %+v, want JobLimit=3 RatePerMin=90", gotB)
	}

	// Update limits via SetOwnLimits + Heartbeat on replica A; replica B sees updated values on Sync.
	ra.Nodes[n.ID] = n
	ra.SetOwnLimits(n, 2, 60)
	if err := ra.Heartbeat(n, nil); err != nil {
		t.Fatalf("ra.Heartbeat: %v", err)
	}
	if err := rb.Sync(); err != nil {
		t.Fatalf("rb.Sync after heartbeat: %v", err)
	}
	gotB = rb.Nodes[n.ID]
	if gotB == nil || gotB.JobLimit != 2 || gotB.RatePerMin != 60 {
		t.Fatalf("replica B limits after heartbeat = %+v, want JobLimit=2 RatePerMin=60", gotB)
	}

	// Direct HeartbeatNodeLimits rejects out-of-range inputs before writing Redis.
	if _, _, err := sa.HeartbeatNodeLimits(n.ID, nil, maxNodeJobLimit+1, 0); err == nil {
		t.Fatal("expected error for job_limit > maxNodeJobLimit")
	}
	if _, _, err := sa.HeartbeatNodeLimits(n.ID, nil, 0, 1.5); err == nil {
		t.Fatal("expected error for fractional rate_per_min")
	}
}

func TestDecodeSharedNodeRejectsBadLimits(t *testing.T) {
	rule := nodeAddrRule{allowPrivate: true}
	sum := sha256.Sum256([]byte("tok-bad-limits"))
	tokHash := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name string
		jl   int
		rpm  float64
	}{
		{"job_limit_neg", -1, 0},
		{"job_limit_high", maxNodeJobLimit + 1, 0},
		{"rate_neg", 0, -5},
		{"rate_high", 0, maxNodeRatePerMin + 1},
		{"rate_frac", 0, 12.5},
	} {
		raw, err := json.Marshal(nodeRecord{
			ID:         "fedcba9876543210",
			Name:       "bad-node",
			Kind:       "gpu",
			Endpoint:   "http://127.0.0.1:11434",
			TokenHash:  tokHash,
			VRAMGB:     12,
			RAMGB:      32,
			CPUCores:   8,
			Trust:      "trusted",
			JobLimit:   tc.jl,
			RatePerMin: tc.rpm,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeSharedNode("fedcba9876543210", string(raw), "[]", 1, "", rule); err == nil {
			t.Fatalf("%s: expected decodeSharedNode error", tc.name)
		}
	}
}
