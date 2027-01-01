package fairqueue

import (
	"errors"
	"strings"
	"testing"
)

func TestSchedulerDRRFairnessAndSessionIsolation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Quantum = 100
	cfg.MaxSessionsPerTenant = 2
	cfg.MaxQueuePerSession = 10
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if err := s.RegisterTenant("tenant-a", 1); err != nil {
		t.Fatalf("RegisterTenant a failed: %v", err)
	}
	if err := s.RegisterTenant("tenant-b", 2); err != nil {
		t.Fatalf("RegisterTenant b failed: %v", err)
	}

	// Tenant A floods two sessions; Tenant B submits moderate work.
	for i := 0; i < 6; i++ {
		if err := s.Enqueue(Task{ID: "a-s1-" + string(rune('0'+i)), TenantID: "tenant-a", SessionID: "s1", Cost: 100, EnqueuedAtMS: int64(i)}); err != nil {
			t.Fatalf("enqueue a-s1 failed: %v", err)
		}
		if err := s.Enqueue(Task{ID: "a-s2-" + string(rune('0'+i)), TenantID: "tenant-a", SessionID: "s2", Cost: 100, EnqueuedAtMS: int64(i)}); err != nil {
			t.Fatalf("enqueue a-s2 failed: %v", err)
		}
	}
	for i := 0; i < 6; i++ {
		if err := s.Enqueue(Task{ID: "b-s1-" + string(rune('0'+i)), TenantID: "tenant-b", SessionID: "s1", Cost: 100, EnqueuedAtMS: int64(i)}); err != nil {
			t.Fatalf("enqueue b-s1 failed: %v", err)
		}
	}

	// Session limit per tenant enforced.
	if err := s.Enqueue(Task{ID: "a-s3-0", TenantID: "tenant-a", SessionID: "s3", Cost: 50}); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("want ErrSessionLimit, got %v", err)
	}
	// Duplicate ID rejected.
	if err := s.Enqueue(Task{ID: "a-s1-0", TenantID: "tenant-b", SessionID: "s1", Cost: 50}); !errors.Is(err, ErrDuplicateTask) {
		t.Fatalf("want ErrDuplicateTask, got %v", err)
	}

	var firstSix []Task
	for i := 0; i < 6; i++ {
		tk, ok := s.Dequeue()
		if !ok {
			t.Fatalf("expected task at step %d", i)
		}
		firstSix = append(firstSix, tk)
	}
	var aCount, bCount, s1Seen, s2Seen int
	for _, tk := range firstSix {
		if tk.TenantID == "tenant-a" {
			aCount++
			if tk.SessionID == "s1" {
				s1Seen++
			}
			if tk.SessionID == "s2" {
				s2Seen++
			}
		} else if tk.TenantID == "tenant-b" {
			bCount++
		}
	}
	if aCount == 0 || bCount == 0 {
		t.Fatalf("expected both tenants served fairly in first 6 dequeues: a=%d b=%d", aCount, bCount)
	}
	if s1Seen == 0 || s2Seen == 0 {
		t.Fatalf("expected nested session fairness for tenant-a: s1=%d s2=%d", s1Seen, s2Seen)
	}

	// Foreign tenant cannot cancel tenant-a's session.
	if _, err := s.CancelSession("tenant-b", "s2"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("want ErrSessionNotFound for foreign cancel, got %v", err)
	}
	removed, err := s.CancelSession("tenant-a", "s2")
	if err != nil || removed == 0 {
		t.Fatalf("expected tenant-a cancel s2 success, got removed=%d err=%v", removed, err)
	}
	statsA, err := s.Stats("tenant-a")
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if statsA.ServedTasks == 0 {
		t.Fatal("expected positive served count for tenant-a")
	}
	g := s.GlobalStats()
	if g.ServedTasks != 6 || g.TenantCount != 2 {
		t.Fatalf("unexpected global stats: %+v", g)
	}
}

func TestSchedulerCostBounds(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Quantum = 100
	cfg.MaxDeficitMultiplier = 2
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	// Cost > weight*quantum*MaxDeficitMultiplier (1*100*2 = 200) must fail closed.
	if err := s.Enqueue(Task{ID: "huge-1", TenantID: "t1", SessionID: "s1", Cost: 201}); !errors.Is(err, ErrInvalidCost) {
		t.Fatalf("want ErrInvalidCost, got %v", err)
	}
	// Cost 180 accumulates deficit across two rounds and succeeds without starving.
	if err := s.Enqueue(Task{ID: "big-1", TenantID: "t1", SessionID: "s1", Cost: 180}); err != nil {
		t.Fatalf("enqueue big-1 failed: %v", err)
	}
	got, ok := s.Dequeue()
	if !ok || got.ID != "big-1" {
		t.Fatalf("expected big-1 to be dequeued via bounded deficit, got %+v ok=%v", got, ok)
	}
}

func TestValidateMigrationEnvelope(t *testing.T) {
	payload := []byte("kv-cache-stage-checkpoint-bytes")
	digest, size := SealPayload(payload)

	env := CheckpointEnvelope{
		EnvelopeID:    "env-001",
		TenantID:      "tenant-alpha",
		SessionID:     "sess-42",
		PlanID:        "plan-3stage-01",
		StageIndex:    1,
		SourcePeerID:  "peer-mid-old",
		TargetPeerID:  "peer-mid-new",
		Epoch:         2,
		Sequence:      10,
		LayerStart:    10,
		LayerEnd:      20,
		KVBytes:       size,
		Payload:       payload,
		PayloadSHA256: digest,
		CreatedAtMS:   1_000,
		ExpiresAtMS:   61_000,
	}
	ctx := MigrationContext{
		ExpectedTenantID:   "tenant-alpha",
		ExpectedSessionID:  "sess-42",
		ExpectedPlanID:     "plan-3stage-01",
		ExpectedStageIndex: 1,
		ExpectedLayerStart: 10,
		ExpectedLayerEnd:   20,
		MinEpoch:           1,
		LastSequence:       9,
		NowMS:              5_000,
		RevokedPeers:       []string{"peer-bad-01"},
	}
	limits := DefaultMigrationLimits()
	limits.RequirePayload = true

	if err := ValidateMigrationEnvelope(env, ctx, limits); err != nil {
		t.Fatalf("expected valid migration envelope, got: %v", err)
	}
	envDigest, err := ComputeEnvelopeDigest(env)
	if err != nil || len(envDigest) != 64 {
		t.Fatalf("unexpected envelope digest: %q err=%v", envDigest, err)
	}

	t.Run("tenant_isolation", func(t *testing.T) {
		e := env
		e.TenantID = "tenant-beta"
		if err := ValidateMigrationEnvelope(e, ctx, limits); !errors.Is(err, ErrTenantMismatch) {
			t.Fatalf("want ErrTenantMismatch, got %v", err)
		}
	})
	t.Run("stale_epoch", func(t *testing.T) {
		e := env
		e.Epoch = 1
		if err := ValidateMigrationEnvelope(e, ctx, limits); !errors.Is(err, ErrStaleEpoch) {
			t.Fatalf("want ErrStaleEpoch, got %v", err)
		}
	})
	t.Run("stale_sequence", func(t *testing.T) {
		e := env
		e.Sequence = 9
		if err := ValidateMigrationEnvelope(e, ctx, limits); !errors.Is(err, ErrStaleSequence) {
			t.Fatalf("want ErrStaleSequence, got %v", err)
		}
	})
	t.Run("revoked_target", func(t *testing.T) {
		c := ctx
		c.RevokedPeers = []string{"peer-mid-new"}
		if err := ValidateMigrationEnvelope(env, c, limits); !errors.Is(err, ErrPeerRevoked) {
			t.Fatalf("want ErrPeerRevoked, got %v", err)
		}
	})
	t.Run("corrupt_payload", func(t *testing.T) {
		e := env
		corrupt := append([]byte(nil), payload...)
		corrupt[0] ^= 0xff
		e.Payload = corrupt
		if err := ValidateMigrationEnvelope(e, ctx, limits); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("want ErrChecksumMismatch, got %v", err)
		}
	})
	t.Run("expired_envelope", func(t *testing.T) {
		c := ctx
		c.NowMS = 61_000
		if err := ValidateMigrationEnvelope(env, c, limits); !errors.Is(err, ErrEnvelopeExpired) {
			t.Fatalf("want ErrEnvelopeExpired, got %v", err)
		}
	})
	t.Run("bad_digest_format", func(t *testing.T) {
		e := env
		e.PayloadSHA256 = strings.Repeat("AB", 32)
		if err := ValidateMigrationEnvelope(e, ctx, limits); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("want ErrInvalidDigest, got %v", err)
		}
	})
}
