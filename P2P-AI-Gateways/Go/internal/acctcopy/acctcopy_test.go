package acctcopy

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestCheckQuotaDefaultsAndOverflow(t *testing.T) {
	pol := DefaultQuotaPolicy()
	if pol.MaxStorageBytes != 1<<30 || pol.MaxProjects != 50 {
		t.Fatalf("unexpected default quota: %+v", pol)
	}

	dec, err := CheckQuota(pol, 512, 10, 1024, 1)
	if err != nil || !dec.Allowed || dec.ProjectedBytes != 1536 || dec.ProjectedProjects != 11 {
		t.Fatalf("CheckQuota valid failed: dec=%+v err=%v", dec, err)
	}
	if _, err := CheckQuota(pol, pol.MaxStorageBytes-1, 1, 2, 0); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected storage ErrQuotaExceeded, got %v", err)
	}
	if _, err := CheckQuota(pol, 0, 50, 0, 1); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected project ErrQuotaExceeded, got %v", err)
	}
	if _, err := CheckQuota(pol, math.MaxUint64, 0, 1, 0); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected overflow ErrQuotaExceeded, got %v", err)
	}
	if _, err := CheckQuota(QuotaPolicy{}, 0, 0, 0, 0); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig, got %v", err)
	}
	if _, err := CheckQuota(pol, 0, -1, 0, 0); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative project count, got %v", err)
	}
}

func TestValidateCopyAdmissionDoubleOptIn(t *testing.T) {
	pol := DefaultCopyPolicy()
	if pol.PublicCopiesEnabled || pol.TTL != 24*time.Hour || pol.MaxTotalBytes != 2048<<20 {
		t.Fatalf("unexpected default copy policy: %+v", pol)
	}

	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustPrivate, KeyInMemory: true, EstimatedBytes: 1024}); err != nil {
		t.Fatalf("private gateway refused: %v", err)
	}
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustTrusted, KeyInMemory: true, EstimatedBytes: 1024}); err != nil {
		t.Fatalf("trusted gateway refused: %v", err)
	}
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustPublic, KeyInMemory: true, ProjectAllowsPublicCopy: true, EstimatedBytes: 1024}); !errors.Is(err, ErrPublicCopyDenied) {
		t.Fatalf("public gateway without operator opt-in must fail closed, got %v", err)
	}

	pol.PublicCopiesEnabled = true
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustPublic, KeyInMemory: true, ProjectAllowsPublicCopy: false, EstimatedBytes: 1024}); !errors.Is(err, ErrPublicCopyDenied) {
		t.Fatalf("public gateway without project owner opt-in must fail closed, got %v", err)
	}
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustPublic, KeyInMemory: true, ProjectAllowsPublicCopy: true, EstimatedBytes: 1024}); err != nil {
		t.Fatalf("public gateway with double opt-in refused: %v", err)
	}
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustPrivate, KeyInMemory: false, EstimatedBytes: 1024}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("non-memory copy key must be refused, got %v", err)
	}
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: "unknown", KeyInMemory: true, EstimatedBytes: 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unknown trust must be refused, got %v", err)
	}
	if err := ValidateCopyAdmission(pol, CopyRequest{GatewayTrust: TrustPrivate, KeyInMemory: true, EstimatedBytes: pol.MaxTotalBytes + 1}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("oversized copy must be refused, got %v", err)
	}
}

func TestPlanPurgesShreddedExpiredAndLRU(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	pol := CopyPolicy{MaxTotalBytes: 250, TTL: 24 * time.Hour, PublicCopiesEnabled: false}

	shredded := CopyRecord{CopyID: "c-shred", GatewayID: "gw-1", ProjectID: "prj-1", Bytes: 100, CreatedAt: now.Add(-1 * time.Hour), LastUsedAt: now.Add(-30 * time.Minute), KeyPresent: true}
	if err := DropSessionKey(&shredded); err != nil || shredded.KeyPresent {
		t.Fatalf("DropSessionKey failed: %v %+v", err, shredded)
	}

	records := []CopyRecord{
		{CopyID: "c-new", GatewayID: "gw-1", ProjectID: "prj-1", Bytes: 150, CreatedAt: now.Add(-1 * time.Hour), LastUsedAt: now.Add(-5 * time.Minute), KeyPresent: true},
		{CopyID: "c-old-lru", GatewayID: "gw-2", ProjectID: "prj-1", Bytes: 150, CreatedAt: now.Add(-2 * time.Hour), LastUsedAt: now.Add(-90 * time.Minute), KeyPresent: true},
		{CopyID: "c-expired", GatewayID: "gw-1", ProjectID: "prj-2", Bytes: 200, CreatedAt: now.Add(-25 * time.Hour), LastUsedAt: now.Add(-2 * time.Minute), KeyPresent: true},
		shredded,
	}

	purges, err := PlanPurges(pol, records, now)
	if err != nil {
		t.Fatalf("PlanPurges failed: %v", err)
	}
	if len(purges) != 3 {
		t.Fatalf("expected 3 purges, got %+v", purges)
	}
	if purges[0].CopyID != "c-shred" || purges[0].Reason != PurgeReasonShredded ||
		purges[1].CopyID != "c-expired" || purges[1].Reason != PurgeReasonExpired ||
		purges[2].CopyID != "c-old-lru" || purges[2].Reason != PurgeReasonLRU {
		t.Fatalf("unexpected purge plan ordering: %+v", purges)
	}
	if records[0].CopyID != "c-new" {
		t.Fatalf("PlanPurges mutated caller slice order")
	}

	// Duplicate ID rejected.
	if _, err := PlanPurges(pol, []CopyRecord{records[0], records[0]}, now); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("expected duplicate ErrInvalidID, got %v", err)
	}
	// Invalid timestamp rejected.
	if _, err := PlanPurges(pol, records, time.Time{}); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("expected ErrInvalidTime, got %v", err)
	}
	// Over MaxTrackedCopies rejected.
	tooMany := make([]CopyRecord, MaxTrackedCopies+1)
	if _, err := PlanPurges(pol, tooMany, now); !errors.Is(err, ErrTooManyCopies) {
		t.Fatalf("expected ErrTooManyCopies, got %v", err)
	}
}

func TestConflictBranchNameSanitization(t *testing.T) {
	ts := time.Date(2027, 1, 1, 12, 34, 56, 0, time.UTC)
	got, err := ConflictBranchName("gw-eu.01_a", ts)
	if err != nil || got != "visit/gw-eu.01_a/20270101T123456Z" {
		t.Fatalf("unexpected branch: %q err=%v", got, err)
	}
	for _, bad := range []string{"", "-flag", "gw/slash", "gw..dot", "gw.lock", "UPPER", "bad space", strings.Repeat("a", MaxGatewayIDLen+1)} {
		if _, err := ConflictBranchName(bad, ts); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("gateway %q should fail with ErrInvalidID, got %v", bad, err)
		}
	}
	if _, err := ConflictBranchName("gw-1", time.Unix(0, 0)); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("expected ErrInvalidTime for epoch 0, got %v", err)
	}
}
