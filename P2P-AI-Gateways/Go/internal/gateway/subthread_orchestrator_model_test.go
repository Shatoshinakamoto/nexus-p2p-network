package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestOrchestratorModelSpecAndSignedSandboxRecipe(t *testing.T) {
	spec := DefaultOrchestratorModelSpec()
	if err := spec.Validate(); err != nil {
		t.Fatalf("DefaultOrchestratorModelSpec.Validate: %v", err)
	}
	if spec.AllowSelfGrowthSync {
		t.Fatal("expected AllowSelfGrowthSync to default to false (CCR-2)")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	trusted := map[string]ed25519.PublicKey{"peer-1": pub}
	payload := []byte("recipe-rust-postgres-compose-v1")
	sum := sha256.Sum256(payload)
	sig := ed25519.Sign(priv, payload)

	rec := SignedSandboxRecipe{
		RecipeID:     "rcp-1",
		PeerID:       "peer-1",
		Spec:         SandboxTemplateSpec{TemplateID: "tpl-1", Kind: SandboxKindPodmanCompose, Runtime: "rust+pg", ReqRAMMB: 1024},
		AllowShare:   false,
		Payload:      payload,
		DigestSHA256: hex.EncodeToString(sum[:]),
		SignatureHex: hex.EncodeToString(sig),
	}
	if err := VerifySandboxRecipe(rec, trusted); err == nil {
		t.Fatal("expected opt-in check to refuse AllowShare=false")
	}
	rec.AllowShare = true
	if err := VerifySandboxRecipe(rec, trusted); err != nil {
		t.Fatalf("expected valid signed recipe to pass: %v", err)
	}
}
