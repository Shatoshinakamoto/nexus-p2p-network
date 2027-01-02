package clusterfleet

import (
	"errors"
	"strings"
	"testing"
)

const testNowMs int64 = 1_700_000_060_000
const testMaxStaleMs int64 = 30_000

func apexReq() WorkloadRequest {
	return WorkloadRequest{
		RequestID:           "req-apex-1",
		ModelSHA256:         strings.Repeat("f", 64),
		RequiredTier:        TierApex,
		RequiredVRAMGB:      48,
		RequireDigestPinned: true,
	}
}

func makeMember(id string, declared Tier, total, free, reserved float64, state MemberState) Member {
	return Member{
		MemberID:            id,
		Label:               id,
		DeclaredTier:        declared,
		VRAMTotalGB:         total,
		VRAMFreeGB:          free,
		VRAMReservedGB:      reserved,
		State:               state,
		FailureRate:         0.01,
		LastHeartbeatUnixMs: testNowMs - 5_000,
		DigestPinned:        true,
	}
}

func TestEvaluateFleet_ApexAdmissionAndDeterminism(t *testing.T) {
	p := DefaultPolicy()
	sub1 := makeMember("sub-32a", TierApex, 32, 32, 0, StateHealthy)
	sub2 := makeMember("sub-32b", TierApex, 32, 32, 0, StateHealthy)
	apex1 := makeMember("apex-80", TierApex, 80, 70, 10, StateHealthy)
	apex2 := makeMember("apex-64", TierApex, 64, 56, 8, StateHealthy)
	drained := makeMember("apex-drain", TierApex, 96, 90, 0, StateDrained)
	degraded := makeMember("apex-deg", TierApex, 80, 72, 0, StateDegraded)

	s1, err := EvaluateFleet([]Member{degraded, sub1, apex2, drained, apex1, sub2}, apexReq(), p, testNowMs, testMaxStaleMs)
	if err != nil {
		t.Fatalf("EvaluateFleet(s1) failed: %v", err)
	}
	s2, err := EvaluateFleet([]Member{apex1, drained, sub2, degraded, apex2, sub1}, apexReq(), p, testNowMs, testMaxStaleMs)
	if err != nil {
		t.Fatalf("EvaluateFleet(s2) failed: %v", err)
	}
	if s1.SnapshotDigest != s2.SnapshotDigest {
		t.Fatalf("digest not deterministic: %s vs %s", s1.SnapshotDigest, s2.SnapshotDigest)
	}
	if err := AdmitPlacement(s1); err != nil {
		t.Fatalf("expected admitted apex placement, got %v", err)
	}
	if s1.SelectedMemberID != "apex-80" {
		t.Fatalf("expected apex-80 selected, got %s", s1.SelectedMemberID)
	}
	if len(s1.RejectedApexIDs) != 2 {
		t.Fatalf("expected 2 sub-threshold apex claims rejected, got %v", s1.RejectedApexIDs)
	}
	if s1.Counts.Healthy != 4 || s1.Counts.Degraded != 1 || s1.Counts.Drained != 1 {
		t.Fatalf("unexpected health counts: %+v", s1.Counts)
	}
	if s1.Counts.ApexCapableHealthy != 2 || s1.Counts.ApexCapableDegraded != 1 || s1.Counts.ApexCapableDrained != 1 {
		t.Fatalf("unexpected apex health counts: %+v", s1.Counts)
	}
}

func TestEvaluateFleet_NeverSumsSubThresholdPoolsForApex(t *testing.T) {
	// Two 32 GB healthy peers total 64 GB cumulatively, but MUST NEVER form an apex pool.
	members := []Member{
		makeMember("node-a", TierApex, 32, 32, 0, StateHealthy),
		makeMember("node-b", TierApex, 32, 32, 0, StateHealthy),
	}
	snap, err := EvaluateFleet(members, apexReq(), DefaultPolicy(), testNowMs, testMaxStaleMs)
	if err != nil {
		t.Fatalf("EvaluateFleet failed: %v", err)
	}
	if snap.QuorumMet || snap.SelectedMemberID != "" {
		t.Fatalf("sub-threshold peers must never meet apex quorum: %+v", snap)
	}
	if err := AdmitPlacement(snap); !errors.Is(err, ErrQuorumNotMet) {
		t.Fatalf("expected ErrQuorumNotMet, got %v", err)
	}
	if len(snap.RejectedApexIDs) != 2 || snap.Counts.ApexCapableHealthy != 0 {
		t.Fatalf("expected both peers rejected from apex, got %+v", snap)
	}
}

func TestValidatePolicy_RefusesSub64GBApexThreshold(t *testing.T) {
	p := DefaultPolicy()
	p.ApexMinVRAMGB = 48
	if err := ValidatePolicy(p); !errors.Is(err, ErrSubThresholdApex) {
		t.Fatalf("expected ErrSubThresholdApex, got %v", err)
	}
}

func TestEvaluateFleet_StaleDegradedAndDuplicateHandling(t *testing.T) {
	p := DefaultPolicy()
	p.MinHealthyQuorum = 1
	p.MaxDegradedRatio = 0.4

	healthyStale := makeMember("apex-stale", TierApex, 80, 72, 0, StateHealthy)
	healthyStale.LastHeartbeatUnixMs = testNowMs - testMaxStaleMs - 1
	active := makeMember("apex-ok", TierApex, 80, 72, 0, StateHealthy)
	deg := makeMember("apex-deg", TierApex, 80, 72, 0, StateDegraded)

	snap, err := EvaluateFleet([]Member{healthyStale, active, deg}, apexReq(), p, testNowMs, testMaxStaleMs)
	if err != nil {
		t.Fatalf("EvaluateFleet failed: %v", err)
	}
	if snap.Counts.Stale != 1 {
		t.Fatalf("expected 1 stale member, got %d", snap.Counts.Stale)
	}
	// Active apex pool = 1 healthy + 1 degraded => ratio 0.5 > 0.4 -> quorum fails!
	if snap.QuorumMet {
		t.Fatalf("expected quorum failure due to degraded ratio 0.5 > 0.4: %+v", snap)
	}

	if _, err := EvaluateFleet([]Member{active, active}, apexReq(), DefaultPolicy(), testNowMs, testMaxStaleMs); !errors.Is(err, ErrDuplicateMember) {
		t.Fatalf("expected ErrDuplicateMember, got %v", err)
	}
}
