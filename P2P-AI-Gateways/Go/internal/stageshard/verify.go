// =============================================================================
// File: P2P-AI-Gateways/Go/internal/stageshard/verify.go
// Purpose: Verifies that pipeline workers share an identical model SHA-256 and
//          load strictly their assigned tensor slice (NEXT_TODO.md:374).
// Security:
//   - CWE-345 / CWE-494: rejects mismatched model digests, malformed hex, or
//     extra/unassigned tensors fail-closed.
//   - CWE-20: enforces 64-char lowercase hex SHA-256 and non-empty assignments.
// =============================================================================

package stageshard

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidManifest is returned for malformed digests or empty assignments.
	ErrInvalidManifest = errors.New("stageshard: invalid shard manifest")
	// ErrModelDigestMismatch is returned when two workers do not hold the exact same model SHA-256.
	ErrModelDigestMismatch = errors.New("stageshard: model SHA-256 mismatch")
	// ErrTensorScopeViolation is returned when a worker loads unassigned or misses assigned tensors.
	ErrTensorScopeViolation = errors.New("stageshard: tensor assignment violation")
)

// WorkerReport declares the model digest and loaded tensors observed on one peer.
type WorkerReport struct {
	PeerID          string
	ModelSHA256     string
	AssignedTensors []string
	LoadedTensors   []string
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// VerifyPair ensures both peers hold identical expectedSHA256 model files and loaded
// exactly their assigned tensor slices (no missing, no extra, no overlap).
func VerifyPair(expectedSHA256 string, a, b WorkerReport) error {
	exp := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if !isHexSHA256(exp) {
		return fmt.Errorf("%w: invalid expected SHA-256", ErrInvalidManifest)
	}
	if a.PeerID == "" || b.PeerID == "" || a.PeerID == b.PeerID {
		return fmt.Errorf("%w: distinct peer IDs required", ErrInvalidManifest)
	}
	for _, w := range []WorkerReport{a, b} {
		got := strings.ToLower(strings.TrimSpace(w.ModelSHA256))
		if !isHexSHA256(got) {
			return fmt.Errorf("%w: invalid worker SHA-256 for %s", ErrInvalidManifest, w.PeerID)
		}
		if subtle.ConstantTimeCompare([]byte(exp), []byte(got)) != 1 {
			return fmt.Errorf("%w: peer %s digest differs", ErrModelDigestMismatch, w.PeerID)
		}
		if err := checkExactSet(w.PeerID, w.AssignedTensors, w.LoadedTensors); err != nil {
			return err
		}
	}
	// Ensure assigned tensor ownership is disjoint between the two workers.
	setA := make(map[string]struct{}, len(a.AssignedTensors))
	for _, t := range a.AssignedTensors {
		setA[t] = struct{}{}
	}
	for _, t := range b.AssignedTensors {
		if _, dup := setA[t]; dup {
			return fmt.Errorf("%w: tensor %q assigned to both peers", ErrTensorScopeViolation, t)
		}
	}
	return nil
}

func checkExactSet(peerID string, assigned, loaded []string) error {
	if len(assigned) == 0 || len(loaded) == 0 {
		return fmt.Errorf("%w: peer %s must have non-empty assigned and loaded tensors", ErrInvalidManifest, peerID)
	}
	want := make(map[string]struct{}, len(assigned))
	for _, t := range assigned {
		if strings.TrimSpace(t) == "" {
			return fmt.Errorf("%w: empty tensor name", ErrInvalidManifest)
		}
		want[t] = struct{}{}
	}
	seen := make(map[string]struct{}, len(loaded))
	for _, t := range loaded {
		if _, ok := want[t]; !ok {
			return fmt.Errorf("%w: peer %s loaded unassigned tensor %q", ErrTensorScopeViolation, peerID, t)
		}
		seen[t] = struct{}{}
	}
	if len(seen) != len(want) {
		return fmt.Errorf("%w: peer %s missing assigned tensors", ErrTensorScopeViolation, peerID)
	}
	return nil
}
