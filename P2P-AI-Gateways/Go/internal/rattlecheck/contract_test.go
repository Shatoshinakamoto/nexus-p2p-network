package rattlecheck

import (
	"errors"
	"testing"
)

func TestValidateSpec(t *testing.T) {
	ok := ContractSpec{
		ModulePath: "internal/mpagate/approval.go",
		Function:   "Verify",
		Requires:   []string{"required_count >= 2", "now_unix > 0"},
		Ensures:    []string{"distinct_valid_signers >= required_count"},
		ProofKind:  "unit_vector",
		WitnessRef: "internal/mpagate/approval_test.go::TestVerifyQuorumAndReplayDefenses",
	}
	if err := ValidateSpec(ok); err != nil {
		t.Fatalf("expected valid spec, got %v", err)
	}

	bad := ok
	bad.ProofKind = "trust_me"
	if err := ValidateSpec(bad); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for bad proof_kind, got %v", err)
	}

	trav := ok
	trav.ModulePath = "../secret.go"
	if err := ValidateSpec(trav); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for traversal, got %v", err)
	}
}
