// =============================================================================
// File: P2P-AI-Gateways/Go/internal/chaosplan/chaosplan.go
// Purpose: Deterministic dry-run fault-injection chaos matrix verifier covering
//          packet drop/reorder, disk-full, memory-cap (FLM-05 1 GiB floor),
//          daemon restart, and credential rotation assertions (NEXT_TODO.md:414).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/binary,
//            encoding/hex, errors, fmt, math, sort, strings)
//   - fails: ErrInvalidMatrix, ErrInvalidID, ErrDuplicateScenario,
//            ErrDryRunRequired, ErrInvalidScenarioKind
//   - provide: MemoryFloorBytes, ScenarioKind, ScenarioPacketDrop,
//              ScenarioPacketReorder, ScenarioDiskFull, ScenarioMemoryCap,
//              ScenarioDaemonRestart, ScenarioCredentialRotation, Mode,
//              ModeDryRun, FaultSpec, Assertions, Scenario, Matrix,
//              ScenarioFinding, MatrixReport, RequiredKinds,
//              DefaultDryRunMatrix, VerifyScenario, VerifyMatrix
//
// Security:
//   - Dry-run only: refuses any non-dry-run mode or scenario without
//     ZeroHostDisruption=true; performs zero real process, disk, or network I/O.
//   - CWE-20: strict ASCII allow-list for IDs, closed scenario enum, NaN/Inf
//     rejection on percentages, synthetic credential labels only.
//   - CWE-400 / FLM-05: enforces MaxScenarios, MaxReorderDepth, MaxDurationMS,
//     and the mandatory 1 GiB (MemoryFloorBytes) floor on memory-cap scenarios.
//   - CCR-1: requires PreservesForeground=true on every chaos scenario.
// =============================================================================

package chaosplan

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	matrixDigestDomain = "P2P-AI-CHAOSPLAN-V1"

	// MemoryFloorBytes enforces the FLM-05 1 GiB floor on memory-cap tests.
	MemoryFloorBytes int64 = 1 << 30
	// MaxScenarios caps scenarios per chaos matrix (CWE-400).
	MaxScenarios = 64
	// MaxReorderDepth caps simulated packet reorder window size.
	MaxReorderDepth = 1024
	// MaxReorderDelayMS caps simulated reorder/delay latency (60 s).
	MaxReorderDelayMS int64 = 60_000
	// MaxDurationMS caps single scenario duration (1 hour).
	MaxDurationMS int64 = 3_600_000
	// MaxCredentialOverlapMS caps rotation overlap window (24 hours).
	MaxCredentialOverlapMS int64 = 24 * 3_600_000
	// MaxIDLen caps identifier fields.
	MaxIDLen = 128
	// MaxTextLen caps target labels.
	MaxTextLen = 256
)

var (
	ErrInvalidMatrix       = errors.New("chaosplan: invalid matrix")
	ErrInvalidID           = errors.New("chaosplan: invalid identifier")
	ErrDuplicateScenario   = errors.New("chaosplan: duplicate scenario id")
	ErrDryRunRequired      = errors.New("chaosplan: dry-run mode required")
	ErrInvalidScenarioKind = errors.New("chaosplan: invalid scenario kind")
)

// ScenarioKind enumerates the required chaos matrix fault categories.
type ScenarioKind string

const (
	ScenarioPacketDrop         ScenarioKind = "packet_drop"
	ScenarioPacketReorder      ScenarioKind = "packet_reorder"
	ScenarioDiskFull           ScenarioKind = "disk_full"
	ScenarioMemoryCap          ScenarioKind = "memory_cap"
	ScenarioDaemonRestart      ScenarioKind = "daemon_restart"
	ScenarioCredentialRotation ScenarioKind = "credential_rotation"
)

// Mode restricts execution semantics. Only ModeDryRun is accepted.
type Mode string

const (
	ModeDryRun Mode = "dry_run"
)

// FaultSpec carries dry-run parameters specific to one ScenarioKind.
type FaultSpec struct {
	PacketDropPct         float64
	ReorderWindow         int
	DelayMS               int64
	DiskFreeBytes         int64
	DiskMinReserveBytes   int64
	MemoryLimitBytes      int64
	MemoryProjectedBytes  int64
	RestartGraceMS        int64
	ExpectStateRecovered  bool
	OldCredentialID       string
	NewCredentialID       string
	RotationOverlapMS     int64
	RevokeOldAfterOverlap bool
}

// Assertions captures the fail-closed invariants required of each scenario.
type Assertions struct {
	FailClosed                bool
	NoSilentDataLoss          bool
	BoundedRetry              bool
	NoPlaintextFallback       bool
	NoSecretLogged            bool
	PreservesForeground       bool
	ZeroHostDisruption        bool
	ObservedRecoveryMS        int64
	MaxRecoveryMS             int64
	RejectsStaleCredential    bool
	RejectsWriteWhenFull      bool
	FencesStaleEpoch          bool
	SequenceIntegrityVerified bool
	OOMGracefulRefusal        bool
}

// Scenario defines one deterministic dry-run fault-injection check.
type Scenario struct {
	ID         string
	Kind       ScenarioKind
	Target     string
	Mode       Mode
	DurationMS int64
	Fault      FaultSpec
	Assertions Assertions
}

// Matrix groups scenarios into a single verified dry-run chaos test plan.
type Matrix struct {
	MatrixID   string
	DryRunOnly bool
	Scenarios  []Scenario
}

// ScenarioFinding reports one deterministic policy violation in a scenario.
type ScenarioFinding struct {
	ScenarioID string
	Kind       ScenarioKind
	Code       string
	Message    string
}

// MatrixReport summarizes coverage, findings, pass/fail, and canonical digest.
type MatrixReport struct {
	MatrixID       string
	DryRunVerified bool
	ScenarioCount  int
	CoveredKinds   []ScenarioKind
	MissingKinds   []ScenarioKind
	Findings       []ScenarioFinding
	Passed         bool
	Digest         string
}

// RequiredKinds returns a fresh sorted slice of all required chaos scenario kinds.
func RequiredKinds() []ScenarioKind {
	return []ScenarioKind{
		ScenarioCredentialRotation,
		ScenarioDaemonRestart,
		ScenarioDiskFull,
		ScenarioMemoryCap,
		ScenarioPacketDrop,
		ScenarioPacketReorder,
	}
}

// DefaultDryRunMatrix returns a valid baseline dry-run matrix covering all 6 kinds.
func DefaultDryRunMatrix(matrixID string) Matrix {
	baseAssert := Assertions{
		FailClosed:          true,
		NoSilentDataLoss:    true,
		BoundedRetry:        true,
		NoPlaintextFallback: true,
		NoSecretLogged:      true,
		PreservesForeground: true,
		ZeroHostDisruption:  true,
		ObservedRecoveryMS:  250,
		MaxRecoveryMS:       5_000,
	}
	diskAssert := baseAssert
	diskAssert.RejectsWriteWhenFull = true
	memAssert := baseAssert
	memAssert.OOMGracefulRefusal = true
	restartAssert := baseAssert
	restartAssert.FencesStaleEpoch = true
	reorderAssert := baseAssert
	reorderAssert.SequenceIntegrityVerified = true
	rotAssert := baseAssert
	rotAssert.RejectsStaleCredential = true

	return Matrix{
		MatrixID:   matrixID,
		DryRunOnly: true,
		Scenarios: []Scenario{
			{
				ID:         "scn-packet-drop",
				Kind:       ScenarioPacketDrop,
				Target:     "stage-link-head-mid",
				Mode:       ModeDryRun,
				DurationMS: 10_000,
				Fault:      FaultSpec{PacketDropPct: 15.0},
				Assertions: baseAssert,
			},
			{
				ID:         "scn-packet-reorder",
				Kind:       ScenarioPacketReorder,
				Target:     "stage-link-mid-tail",
				Mode:       ModeDryRun,
				DurationMS: 10_000,
				Fault:      FaultSpec{ReorderWindow: 8, DelayMS: 250},
				Assertions: reorderAssert,
			},
			{
				ID:         "scn-disk-full",
				Kind:       ScenarioDiskFull,
				Target:     "checkpoint-store",
				Mode:       ModeDryRun,
				DurationMS: 10_000,
				Fault:      FaultSpec{DiskFreeBytes: 0, DiskMinReserveBytes: 64 << 20},
				Assertions: diskAssert,
			},
			{
				ID:         "scn-memory-cap",
				Kind:       ScenarioMemoryCap,
				Target:     "stage-worker-sandbox",
				Mode:       ModeDryRun,
				DurationMS: 10_000,
				Fault:      FaultSpec{MemoryLimitBytes: MemoryFloorBytes, MemoryProjectedBytes: MemoryFloorBytes + (128 << 20)},
				Assertions: memAssert,
			},
			{
				ID:         "scn-daemon-restart",
				Kind:       ScenarioDaemonRestart,
				Target:     "container-runtime-daemon",
				Mode:       ModeDryRun,
				DurationMS: 15_000,
				Fault:      FaultSpec{RestartGraceMS: 5_000, ExpectStateRecovered: true},
				Assertions: restartAssert,
			},
			{
				ID:         "scn-credential-rotation",
				Kind:       ScenarioCredentialRotation,
				Target:     "gateway-mtls-slot",
				Mode:       ModeDryRun,
				DurationMS: 15_000,
				Fault: FaultSpec{
					OldCredentialID:       "slot-prev",
					NewCredentialID:       "slot-next",
					RotationOverlapMS:     60_000,
					RevokeOldAfterOverlap: true,
				},
				Assertions: rotAssert,
			},
		},
	}
}

// VerifyScenario validates one dry-run scenario and returns deterministic findings.
func VerifyScenario(s Scenario) ([]ScenarioFinding, error) {
	if err := validateID(s.ID); err != nil {
		return nil, err
	}
	if !validKind(s.Kind) {
		return nil, ErrInvalidScenarioKind
	}
	if err := validateText(s.Target); err != nil {
		return nil, err
	}
	if s.Mode != ModeDryRun {
		return nil, ErrDryRunRequired
	}
	if s.DurationMS <= 0 || s.DurationMS > MaxDurationMS {
		return nil, fmt.Errorf("%w: duration out of range", ErrInvalidMatrix)
	}

	var findings []ScenarioFinding
	add := func(code, msg string) {
		findings = append(findings, ScenarioFinding{
			ScenarioID: s.ID,
			Kind:       s.Kind,
			Code:       code,
			Message:    msg,
		})
	}

	a := s.Assertions
	if !a.ZeroHostDisruption {
		add("HOST_DISRUPTION", "dry-run scenario must declare ZeroHostDisruption=true")
	}
	if !a.FailClosed {
		add("NOT_FAIL_CLOSED", "scenario must fail closed")
	}
	if !a.NoSilentDataLoss {
		add("DATA_LOSS_ALLOWED", "scenario must assert NoSilentDataLoss=true")
	}
	if !a.BoundedRetry {
		add("UNBOUNDED_RETRY", "scenario must assert BoundedRetry=true")
	}
	if !a.NoSecretLogged {
		add("SECRET_LOGGING", "scenario must assert NoSecretLogged=true")
	}
	if !a.PreservesForeground {
		add("CCR1_VIOLATION", "scenario must assert PreservesForeground=true (CCR-1)")
	}
	if a.MaxRecoveryMS <= 0 || a.MaxRecoveryMS > MaxDurationMS {
		add("INVALID_RECOVERY_CAP", "MaxRecoveryMS must be in (0, MaxDurationMS]")
	} else if a.ObservedRecoveryMS < 0 || a.ObservedRecoveryMS > a.MaxRecoveryMS {
		add("RECOVERY_BUDGET_EXCEEDED", "ObservedRecoveryMS exceeds MaxRecoveryMS")
	}

	f := s.Fault
	switch s.Kind {
	case ScenarioPacketDrop:
		if math.IsNaN(f.PacketDropPct) || math.IsInf(f.PacketDropPct, 0) || f.PacketDropPct <= 0 || f.PacketDropPct > 100 {
			add("INVALID_DROP_PCT", "PacketDropPct must be finite and in (0, 100]")
		}
		if !a.NoPlaintextFallback {
			add("PLAINTEXT_FALLBACK", "packet drop scenario must forbid plaintext fallback")
		}

	case ScenarioPacketReorder:
		if f.ReorderWindow < 2 || f.ReorderWindow > MaxReorderDepth {
			add("INVALID_REORDER_WINDOW", "ReorderWindow must be in [2, MaxReorderDepth]")
		}
		if f.DelayMS < 0 || f.DelayMS > MaxReorderDelayMS {
			add("INVALID_DELAY", "DelayMS must be in [0, MaxReorderDelayMS]")
		}
		if !a.NoPlaintextFallback {
			add("PLAINTEXT_FALLBACK", "packet reorder scenario must forbid plaintext fallback")
		}
		if !a.SequenceIntegrityVerified {
			add("SEQ_INTEGRITY_MISSING", "packet reorder scenario must verify sequence integrity")
		}

	case ScenarioDiskFull:
		if f.DiskFreeBytes < 0 || f.DiskMinReserveBytes <= 0 {
			add("INVALID_DISK_BOUNDS", "DiskFreeBytes must be >= 0 and DiskMinReserveBytes > 0")
		}
		if f.DiskFreeBytes >= f.DiskMinReserveBytes {
			add("DISK_NOT_EXHAUSTED", "DiskFreeBytes must be below DiskMinReserveBytes to exercise disk-full")
		}
		if !a.RejectsWriteWhenFull {
			add("WRITE_ON_FULL_DISK", "disk-full scenario must assert RejectsWriteWhenFull=true")
		}

	case ScenarioMemoryCap:
		if f.MemoryLimitBytes < MemoryFloorBytes {
			add("FLM05_FLOOR_VIOLATION", "MemoryLimitBytes must meet FLM-05 1 GiB floor")
		}
		if f.MemoryProjectedBytes < 0 {
			add("INVALID_MEMORY_PROJECTION", "MemoryProjectedBytes must be >= 0")
		}
		if !a.OOMGracefulRefusal {
			add("NO_OOM_REFUSAL", "memory-cap scenario must assert OOMGracefulRefusal=true")
		}

	case ScenarioDaemonRestart:
		if f.RestartGraceMS <= 0 || f.RestartGraceMS > MaxDurationMS {
			add("INVALID_RESTART_GRACE", "RestartGraceMS must be in (0, MaxDurationMS]")
		}
		if !f.ExpectStateRecovered {
			add("STATE_RECOVERY_MISSING", "daemon restart must assert ExpectStateRecovered=true")
		}
		if !a.FencesStaleEpoch {
			add("EPOCH_FENCE_MISSING", "daemon restart must assert FencesStaleEpoch=true")
		}

	case ScenarioCredentialRotation:
		if err := validateID(f.OldCredentialID); err != nil {
			add("INVALID_OLD_CRED_ID", "OldCredentialID must be a valid synthetic identifier")
		}
		if err := validateID(f.NewCredentialID); err != nil {
			add("INVALID_NEW_CRED_ID", "NewCredentialID must be a valid synthetic identifier")
		}
		if f.OldCredentialID != "" && f.OldCredentialID == f.NewCredentialID {
			add("CRED_ID_UNCHANGED", "rotation must transition to a distinct credential slot")
		}
		if f.RotationOverlapMS < 0 || f.RotationOverlapMS > MaxCredentialOverlapMS {
			add("INVALID_ROTATION_OVERLAP", "RotationOverlapMS out of bounds")
		}
		if !f.RevokeOldAfterOverlap {
			add("OLD_CRED_NOT_REVOKED", "old credential slot must be revoked after overlap")
		}
		if !a.RejectsStaleCredential {
			add("STALE_CRED_ACCEPTED", "credential rotation must assert RejectsStaleCredential=true")
		}
		if !a.NoPlaintextFallback {
			add("PLAINTEXT_FALLBACK", "credential rotation must forbid plaintext fallback")
		}
	}
	return findings, nil
}

// VerifyMatrix evaluates all scenarios deterministically (sorted by ID), checks
// coverage of all 6 required chaos kinds, and computes a canonical SHA-256 digest.
func VerifyMatrix(m Matrix) (MatrixReport, error) {
	if err := validateID(m.MatrixID); err != nil {
		return MatrixReport{}, err
	}
	if !m.DryRunOnly {
		return MatrixReport{}, ErrDryRunRequired
	}
	if len(m.Scenarios) == 0 || len(m.Scenarios) > MaxScenarios {
		return MatrixReport{}, fmt.Errorf("%w: scenario count out of bounds", ErrInvalidMatrix)
	}

	sorted := make([]Scenario, len(m.Scenarios))
	copy(sorted, m.Scenarios)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})

	seenIDs := make(map[string]struct{}, len(sorted))
	coveredMap := make(map[ScenarioKind]bool, 6)
	var allFindings []ScenarioFinding

	for _, s := range sorted {
		if _, dup := seenIDs[s.ID]; dup {
			return MatrixReport{}, ErrDuplicateScenario
		}
		seenIDs[s.ID] = struct{}{}
		findings, err := VerifyScenario(s)
		if err != nil {
			return MatrixReport{}, err
		}
		coveredMap[s.Kind] = true
		allFindings = append(allFindings, findings...)
	}

	required := RequiredKinds()
	covered := make([]ScenarioKind, 0, len(required))
	missing := make([]ScenarioKind, 0)
	for _, k := range required {
		if coveredMap[k] {
			covered = append(covered, k)
		} else {
			missing = append(missing, k)
		}
	}

	passed := len(missing) == 0 && len(allFindings) == 0
	digest := computeMatrixDigest(m.MatrixID, m.DryRunOnly, sorted, allFindings, passed)

	return MatrixReport{
		MatrixID:       m.MatrixID,
		DryRunVerified: true,
		ScenarioCount:  len(sorted),
		CoveredKinds:   covered,
		MissingKinds:   missing,
		Findings:       allFindings,
		Passed:         passed,
		Digest:         digest,
	}, nil
}

func computeMatrixDigest(matrixID string, dryRun bool, sorted []Scenario, findings []ScenarioFinding, passed bool) string {
	h := sha256.New()
	writeLP(h, matrixDigestDomain)
	writeLP(h, matrixID)
	writeBool(h, dryRun)
	writeBool(h, passed)
	writeI64(h, int64(len(sorted)))
	for _, s := range sorted {
		writeLP(h, s.ID)
		writeLP(h, string(s.Kind))
		writeLP(h, s.Target)
		writeLP(h, string(s.Mode))
		writeI64(h, s.DurationMS)
		writeF64(h, s.Fault.PacketDropPct)
		writeI64(h, int64(s.Fault.ReorderWindow))
		writeI64(h, s.Fault.DelayMS)
		writeI64(h, s.Fault.DiskFreeBytes)
		writeI64(h, s.Fault.DiskMinReserveBytes)
		writeI64(h, s.Fault.MemoryLimitBytes)
		writeI64(h, s.Fault.MemoryProjectedBytes)
		writeI64(h, s.Fault.RestartGraceMS)
		writeBool(h, s.Fault.ExpectStateRecovered)
		writeLP(h, s.Fault.OldCredentialID)
		writeLP(h, s.Fault.NewCredentialID)
		writeI64(h, s.Fault.RotationOverlapMS)
		writeBool(h, s.Fault.RevokeOldAfterOverlap)
		writeBool(h, s.Assertions.FailClosed)
		writeBool(h, s.Assertions.NoSilentDataLoss)
		writeBool(h, s.Assertions.BoundedRetry)
		writeBool(h, s.Assertions.NoPlaintextFallback)
		writeBool(h, s.Assertions.NoSecretLogged)
		writeBool(h, s.Assertions.PreservesForeground)
		writeBool(h, s.Assertions.ZeroHostDisruption)
		writeI64(h, s.Assertions.ObservedRecoveryMS)
		writeI64(h, s.Assertions.MaxRecoveryMS)
		writeBool(h, s.Assertions.RejectsStaleCredential)
		writeBool(h, s.Assertions.RejectsWriteWhenFull)
		writeBool(h, s.Assertions.FencesStaleEpoch)
		writeBool(h, s.Assertions.SequenceIntegrityVerified)
		writeBool(h, s.Assertions.OOMGracefulRefusal)
	}
	writeI64(h, int64(len(findings)))
	for _, f := range findings {
		writeLP(h, f.ScenarioID)
		writeLP(h, string(f.Kind))
		writeLP(h, f.Code)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func validKind(k ScenarioKind) bool {
	switch k {
	case ScenarioPacketDrop, ScenarioPacketReorder, ScenarioDiskFull, ScenarioMemoryCap, ScenarioDaemonRestart, ScenarioCredentialRotation:
		return true
	default:
		return false
	}
}

func validateID(s string) error {
	if len(s) == 0 || len(s) > MaxIDLen || strings.TrimSpace(s) != s {
		return ErrInvalidID
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return ErrInvalidID
		}
	}
	return nil
}

func validateText(s string) error {
	if len(strings.TrimSpace(s)) == 0 || len(s) > MaxTextLen {
		return ErrInvalidID
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return ErrInvalidID
		}
	}
	return nil
}

func writeLP(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func writeI64(h interface{ Write([]byte) (int, error) }, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	_, _ = h.Write(buf[:])
}

func writeF64(h interface{ Write([]byte) (int, error) }, v float64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], math.Float64bits(v))
	_, _ = h.Write(buf[:])
}

func writeBool(h interface{ Write([]byte) (int, error) }, v bool) {
	if v {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
}
