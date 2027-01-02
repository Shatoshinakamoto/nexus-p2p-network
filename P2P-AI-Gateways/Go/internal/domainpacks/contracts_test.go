package domainpacks

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

func TestCapabilityContractAndManifestSignature(t *testing.T) {
	okContract := CapabilityContract{
		ToolID:      "core-fs.read",
		Needs:       []string{"fs.workspace.ro", "net.none"},
		Fails:       []string{"not_found", "permission_denied"},
		HasDryRun:   true,
		ProvideMock: "mock-fs-ro",
	}
	if err := ValidateCapabilityContract(okContract); err != nil {
		t.Fatalf("expected valid contract, got %v", err)
	}

	// Wildcard capability rejected.
	bad := okContract
	bad.Needs = []string{"fs.*"}
	if err := ValidateCapabilityContract(bad); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("expected ErrInvalidContract for wildcard, got %v", err)
	}

	// Conflicting net.none + net.loopback rejected.
	conflict := okContract
	conflict.Needs = []string{"net.none", "net.loopback"}
	if err := ValidateCapabilityContract(conflict); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("expected ErrInvalidContract for net conflict, got %v", err)
	}

	// Detached Ed25519 manifest signature check.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema":"nexus.custom-domain-packs.v1","packs":[]}`)
	msg := append([]byte(PackSignatureDomain), raw...)
	sig := hex.EncodeToString(ed25519.Sign(priv, msg))
	if err := VerifyManifestSignature(raw, hex.EncodeToString(pub), sig); err != nil {
		t.Fatalf("expected valid sig, got %v", err)
	}
	if err := VerifyManifestSignature(append(raw, ' '), hex.EncodeToString(pub), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature on tampered bytes, got %v", err)
	}
}
