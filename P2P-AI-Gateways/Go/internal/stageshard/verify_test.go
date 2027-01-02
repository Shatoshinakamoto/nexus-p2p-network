package stageshard

import (
	"errors"
	"strings"
	"testing"
)

func TestVerifyPairAcceptsExactMatch(t *testing.T) {
	sha := strings.Repeat("a", 64)
	a := WorkerReport{PeerID: "peer-a", ModelSHA256: sha, AssignedTensors: []string{"blk.0", "blk.1"}, LoadedTensors: []string{"blk.1", "blk.0"}}
	b := WorkerReport{PeerID: "peer-b", ModelSHA256: sha, AssignedTensors: []string{"blk.2", "blk.3"}, LoadedTensors: []string{"blk.2", "blk.3"}}
	if err := VerifyPair(sha, a, b); err != nil {
		t.Fatalf("expected valid shard pair, got %v", err)
	}
}

func TestVerifyPairRejectsMismatchExtraAndOverlap(t *testing.T) {
	sha := strings.Repeat("a", 64)
	badSHA := strings.Repeat("b", 64)
	a := WorkerReport{PeerID: "peer-a", ModelSHA256: sha, AssignedTensors: []string{"blk.0"}, LoadedTensors: []string{"blk.0"}}
	b := WorkerReport{PeerID: "peer-b", ModelSHA256: badSHA, AssignedTensors: []string{"blk.1"}, LoadedTensors: []string{"blk.1"}}
	if err := VerifyPair(sha, a, b); !errors.Is(err, ErrModelDigestMismatch) {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
	b.ModelSHA256 = sha
	b.LoadedTensors = []string{"blk.1", "blk.0"}
	if err := VerifyPair(sha, a, b); !errors.Is(err, ErrTensorScopeViolation) {
		t.Fatalf("expected unassigned tensor error, got %v", err)
	}
	b.AssignedTensors = []string{"blk.0"}
	b.LoadedTensors = []string{"blk.0"}
	if err := VerifyPair(sha, a, b); !errors.Is(err, ErrTensorScopeViolation) {
		t.Fatalf("expected overlapping tensor error, got %v", err)
	}
}
