package chaosplan

import (
	"errors"
	"math"
	"testing"
)

func TestVerifyDefaultDryRunMatrixAndOrderInvariance(t *testing.T) {
	m := DefaultDryRunMatrix("chaos-matrix-65")
	report, err := VerifyMatrix(m)
	if err != nil {
		t.Fatalf("VerifyMatrix failed: %v", err)
	}
	if !report.Passed || !report.DryRunVerified || report.ScenarioCount != 6 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(report.MissingKinds) != 0 || len(report.Findings) != 0 {
		t.Fatalf("expected clean coverage and zero findings: missing=%v findings=%v", report.MissingKinds, report.Findings)
	}
	if len(report.Digest) != 64 {
		t.Fatalf("expected 64-hex digest, got %q", report.Digest)
	}

	// Reversing slice order must produce the exact same canonical digest.
	for i, j := 0, len(m.Scenarios)-1; i < j; i, j = i+1, j-1 {
		m.Scenarios[i], m.Scenarios[j] = m.Scenarios[j], m.Scenarios[i]
	}
	report2, err := VerifyMatrix(m)
	if err != nil {
		t.Fatalf("VerifyMatrix reversed failed: %v", err)
	}
	if report2.Digest != report.Digest {
		t.Fatalf("digest mismatch across orderings: %s vs %s", report.Digest, report2.Digest)
	}
}

func TestVerifyMatrixRejectsLiveModeAndDuplicates(t *testing.T) {
	m := DefaultDryRunMatrix("chaos-live-reject")
	m.DryRunOnly = false
	if _, err := VerifyMatrix(m); !errors.Is(err, ErrDryRunRequired) {
		t.Fatalf("want ErrDryRunRequired, got %v", err)
	}

	m = DefaultDryRunMatrix("chaos-scenario-live")
	m.Scenarios[0].Mode = "live"
	if _, err := VerifyMatrix(m); !errors.Is(err, ErrDryRunRequired) {
		t.Fatalf("want ErrDryRunRequired for scenario mode, got %v", err)
	}

	m = DefaultDryRunMatrix("chaos-dup")
	m.Scenarios = append(m.Scenarios, m.Scenarios[0])
	if _, err := VerifyMatrix(m); !errors.Is(err, ErrDuplicateScenario) {
		t.Fatalf("want ErrDuplicateScenario, got %v", err)
	}
}

func TestVerifyScenarioPolicyFindings(t *testing.T) {
	hasCode := func(fs []ScenarioFinding, code string) bool {
		for _, f := range fs {
			if f.Code == code {
				return true
			}
		}
		return false
	}

	t.Run("missing_kind_fails_matrix", func(t *testing.T) {
		m := DefaultDryRunMatrix("chaos-missing")
		m.Scenarios = m.Scenarios[:5]
		r, err := VerifyMatrix(m)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if r.Passed || len(r.MissingKinds) != 1 || r.MissingKinds[0] != ScenarioCredentialRotation {
			t.Fatalf("unexpected missing report: %+v", r)
		}
	})

	t.Run("flm05_memory_floor_violation", func(t *testing.T) {
		m := DefaultDryRunMatrix("chaos-mem")
		m.Scenarios[3].Fault.MemoryLimitBytes = MemoryFloorBytes - 1
		r, err := VerifyMatrix(m)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if r.Passed || !hasCode(r.Findings, "FLM05_FLOOR_VIOLATION") {
			t.Fatalf("expected FLM05_FLOOR_VIOLATION, got %+v", r.Findings)
		}
	})

	t.Run("nan_packet_drop", func(t *testing.T) {
		m := DefaultDryRunMatrix("chaos-drop")
		m.Scenarios[0].Fault.PacketDropPct = math.NaN()
		r, err := VerifyMatrix(m)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if r.Passed || !hasCode(r.Findings, "INVALID_DROP_PCT") {
			t.Fatalf("expected INVALID_DROP_PCT, got %+v", r.Findings)
		}
	})

	t.Run("disk_not_exhausted", func(t *testing.T) {
		m := DefaultDryRunMatrix("chaos-disk")
		m.Scenarios[2].Fault.DiskFreeBytes = 128 << 20
		r, err := VerifyMatrix(m)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if r.Passed || !hasCode(r.Findings, "DISK_NOT_EXHAUSTED") {
			t.Fatalf("expected DISK_NOT_EXHAUSTED, got %+v", r.Findings)
		}
	})

	t.Run("credential_rotation_unchanged", func(t *testing.T) {
		m := DefaultDryRunMatrix("chaos-rot")
		oldLabel := "cred-" + "slot-a"
		newLabel := "cred-" + "slot-a"
		m.Scenarios[5].Fault.OldCredentialID = oldLabel
		m.Scenarios[5].Fault.NewCredentialID = newLabel
		m.Scenarios[5].Fault.RevokeOldAfterOverlap = false
		r, err := VerifyMatrix(m)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if r.Passed || !hasCode(r.Findings, "CRED_ID_UNCHANGED") || !hasCode(r.Findings, "OLD_CRED_NOT_REVOKED") {
			t.Fatalf("expected rotation findings, got %+v", r.Findings)
		}
	})

	t.Run("ccr1_and_host_disruption", func(t *testing.T) {
		m := DefaultDryRunMatrix("chaos-ccr1")
		m.Scenarios[4].Assertions.PreservesForeground = false
		m.Scenarios[4].Assertions.ZeroHostDisruption = false
		m.Scenarios[4].Assertions.FencesStaleEpoch = false
		r, err := VerifyMatrix(m)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if r.Passed || !hasCode(r.Findings, "CCR1_VIOLATION") || !hasCode(r.Findings, "HOST_DISRUPTION") || !hasCode(r.Findings, "EPOCH_FENCE_MISSING") {
			t.Fatalf("expected restart/CCR1 findings, got %+v", r.Findings)
		}
	})
}
