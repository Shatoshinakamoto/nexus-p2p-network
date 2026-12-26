package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestOrchestratorDeltaVerificationAndPoisonRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	trusted := map[string]ed25519.PublicKey{"peer-good": pub}

	validPayload := []byte("nxu-orchestrator-routing-delta-v1")
	sum := sha256.Sum256(validPayload)
	validSig := ed25519.Sign(priv, validPayload)

	good := OrchestratorDelta{
		DeltaID:       "d-valid",
		PeerID:        "peer-good",
		BaseModel:     OrchestratorBaseModel,
		TrainingRound: 1,
		SampleCount:   64,
		RoutingGain:   0.04,
		DigestSHA256:  hex.EncodeToString(sum[:]),
		SignatureHex:  hex.EncodeToString(validSig),
	}

	unsigned := good
	unsigned.DeltaID = "d-unsigned"
	unsigned.SignatureHex = ""

	poisoned := good
	poisoned.DeltaID = "d-poison"
	poisoned.RoutingGain = -0.5

	tampered := good
	tampered.DeltaID = "d-tampered"

	payloads := map[string][]byte{
		"d-valid":    validPayload,
		"d-unsigned": validPayload,
		"d-poison":   validPayload,
		"d-tampered": []byte("tampered-weights"),
	}

	accepted, rejected := AggregateValidDeltas(
		[]OrchestratorDelta{good, unsigned, poisoned, tampered},
		payloads,
		trusted,
	)
	if len(accepted) != 1 || accepted[0].DeltaID != "d-valid" {
		t.Fatalf("expected only d-valid accepted, got %+v", accepted)
	}
	if len(rejected) != 3 {
		t.Fatalf("expected 3 rejected deltas, got %v", rejected)
	}
}
