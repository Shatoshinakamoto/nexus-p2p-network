// subthread_orchestrator_model.go - P2P-ORCH-05 & SBX-CLOUD-05:
// Built-in self-growing orchestrator model manifest (`nexus-orchestrator`) + delegation/merge benchmark
// and opt-in signed sandbox recipe sharing.
package gateway

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// OrchestratorModelSpec defines the built-in self-growing orchestrator model package (P2P-ORCH-05).
type OrchestratorModelSpec struct {
	ModelID             string  `json:"model_id"`
	Format              string  `json:"format"` // nxm | nxdb
	Version             int     `json:"version"`
	MinDelegationScore  float64 `json:"min_delegation_score"`
	AllowSelfGrowthSync bool    `json:"allow_self_growth_sync"` // default false (CCR-2)
}

func DefaultOrchestratorModelSpec() OrchestratorModelSpec {
	return OrchestratorModelSpec{
		ModelID:             OrchestratorBaseModel,
		Format:              "nxm",
		Version:             1,
		MinDelegationScore:  0.80,
		AllowSelfGrowthSync: false,
	}
}

// Validate checks orchestrator model invariants.
func (m OrchestratorModelSpec) Validate() error {
	if strings.TrimSpace(m.ModelID) != OrchestratorBaseModel {
		return errors.New("model_id must be nexus-orchestrator")
	}
	if m.Format != "nxm" && m.Format != "nxdb" {
		return errors.New("format must be nxm or nxdb")
	}
	if m.Version < 1 || m.MinDelegationScore <= 0 || m.MinDelegationScore > 1.0 {
		return errors.New("invalid version or min_delegation_score")
	}
	return nil
}

// SignedSandboxRecipe represents an opt-in shareable workspace/sandbox template (SBX-CLOUD-05).
type SignedSandboxRecipe struct {
	RecipeID     string
	PeerID       string
	Spec         SandboxTemplateSpec
	AllowShare   bool // opt-in (CCR-2)
	Payload      []byte
	DigestSHA256 string
	SignatureHex string
}

// VerifySandboxRecipe enforces opt-in sharing, valid SandboxTemplateSpec, SHA-256 digest, and Ed25519 signature.
func VerifySandboxRecipe(r SignedSandboxRecipe, trusted map[string]ed25519.PublicKey) error {
	if !r.AllowShare {
		return errors.New("sandbox recipe sharing is opt-in (CCR-2)")
	}
	if err := r.Spec.Validate(); err != nil {
		return err
	}
	if len(r.Payload) == 0 {
		return errors.New("empty recipe payload")
	}
	sum := sha256.Sum256(r.Payload)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(r.DigestSHA256)) {
		return errors.New("recipe sha256 digest mismatch")
	}
	pub, ok := trusted[r.PeerID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return errors.New("untrusted recipe publisher peer")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(r.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, r.Payload, sig) {
		return errors.New("invalid ed25519 signature on sandbox recipe")
	}
	return nil
}
