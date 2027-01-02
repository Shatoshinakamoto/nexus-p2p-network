// Package stageckpt implements checkpoint/restart envelopes, stage replacement
// fencing, and session migration validation (`NEXT_TODO.md:397`).
//
// Security controls:
//   - Fencing tokens / anti-stale writes (CWE-362, NIST SC-8): every checkpoint
//     and stage replacement carries a strictly monotonic epoch and sequence
//     number; older or duplicate epochs fail closed.
//   - Integrity verification (CWE-345, NIST SI-7): state snapshots require a
//     64-hex SHA-256 digest and bounded byte length before restore is allowed.
//   - Input bounds (CWE-400): layer counts, stage counts, and snapshot sizes
//     are strictly capped.
//
// Dependencies: Go standard library only.
package stageckpt

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

const (
	// MaxSnapshotBytes caps a single serialized stage checkpoint (512 MiB).
	MaxSnapshotBytes int64 = 512 << 20
	// MaxStages caps pipeline stage count per session.
	MaxStages = 64
)

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// StageCheckpoint records the state needed to restart or migrate one stage.
type StageCheckpoint struct {
	SessionID     string
	Epoch         uint64
	Seq           uint64
	StageIndex    int
	LayerStart    int // inclusive
	LayerEnd      int // exclusive
	TotalLayers   int
	PeerID        string
	SnapshotBytes int64
	SnapshotSHA   string
}

var (
	// ErrInvalidCheckpoint indicates malformed fields, bad bounds, or invalid digest.
	ErrInvalidCheckpoint = errors.New("invalid stage checkpoint")
	// ErrStaleEpoch indicates an out-of-order epoch or replayed sequence number.
	ErrStaleEpoch = errors.New("stale checkpoint epoch or sequence")
	// ErrDigestMismatch indicates restored bytes did not match SnapshotSHA.
	ErrDigestMismatch = errors.New("checkpoint snapshot SHA-256 mismatch")
	// ErrLayerMismatch indicates a replacement stage changed the layer range.
	ErrLayerMismatch = errors.New("replacement stage layer range mismatch")
)

// Validate checks structural, bound, and digest invariants on cp.
func Validate(cp StageCheckpoint) error {
	if cp.SessionID == "" || cp.PeerID == "" || cp.Epoch == 0 {
		return ErrInvalidCheckpoint
	}
	if cp.TotalLayers <= 0 || cp.StageIndex < 0 || cp.StageIndex >= MaxStages {
		return ErrInvalidCheckpoint
	}
	if cp.LayerStart < 0 || cp.LayerEnd <= cp.LayerStart || cp.LayerEnd > cp.TotalLayers {
		return ErrInvalidCheckpoint
	}
	if cp.SnapshotBytes < 0 || cp.SnapshotBytes > MaxSnapshotBytes {
		return ErrInvalidCheckpoint
	}
	if !sha256HexRe.MatchString(cp.SnapshotSHA) {
		return ErrInvalidCheckpoint
	}
	return nil
}

// VerifyBytes validates cp and verifies raw payload length + SHA-256 digest.
func VerifyBytes(cp StageCheckpoint, payload []byte) error {
	if err := Validate(cp); err != nil {
		return err
	}
	if int64(len(payload)) != cp.SnapshotBytes {
		return ErrDigestMismatch
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != cp.SnapshotSHA {
		return ErrDigestMismatch
	}
	return nil
}

// AuthorizeMigration validates migrating/replacing a stage from prev to next.
// SECURITY: requires strictly newer Epoch (or same Epoch + strictly higher Seq)
// and identical contiguous layer range so stale peers cannot overwrite state.
func AuthorizeMigration(prev, next StageCheckpoint) error {
	if err := Validate(prev); err != nil {
		return err
	}
	if err := Validate(next); err != nil {
		return err
	}
	if prev.SessionID != next.SessionID || prev.StageIndex != next.StageIndex || prev.TotalLayers != next.TotalLayers {
		return ErrInvalidCheckpoint
	}
	if prev.LayerStart != next.LayerStart || prev.LayerEnd != next.LayerEnd {
		return ErrLayerMismatch
	}
	if next.Epoch < prev.Epoch {
		return ErrStaleEpoch
	}
	if next.Epoch == prev.Epoch && next.Seq <= prev.Seq {
		return ErrStaleEpoch
	}
	return nil
}
