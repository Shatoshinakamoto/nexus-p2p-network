// subthread_nxu.go - P2P-ORCH-05, P2P-ORCH-06: Federated .nxu orchestrator delta verification & aggregation.
// Security: refuses unsigned, untrusted, tampered, or poisoned deltas (CWE-345, CWE-20).
package gateway

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const OrchestratorBaseModel = "nexus-orchestrator"

// OrchestratorDelta describes a peer-contributed .nxu training/routing update for the shared orchestrator model.
type OrchestratorDelta struct {
	DeltaID       string  `json:"delta_id"`
	PeerID        string  `json:"peer_id"`
	BaseModel     string  `json:"base_model"`
	TrainingRound int     `json:"training_round"`
	SampleCount   int     `json:"sample_count"`
	RoutingGain   float64 `json:"routing_gain"`
	DigestSHA256  string  `json:"digest_sha256"`
	SignatureHex  string  `json:"signature_hex"`
}

// VerifyOrchestratorDelta verifies integrity, Ed25519 peer signature, and sanity bounds before federation aggregation.
func VerifyOrchestratorDelta(d OrchestratorDelta, payload []byte, trusted map[string]ed25519.PublicKey) error {
	if strings.TrimSpace(d.DeltaID) == "" || strings.TrimSpace(d.PeerID) == "" {
		return errors.New("delta_id and peer_id are required")
	}
	if d.BaseModel != OrchestratorBaseModel {
		return fmt.Errorf("unexpected base_model %q", d.BaseModel)
	}
	if d.SampleCount <= 0 || d.RoutingGain <= 0 {
		return errors.New("poisoned or empty delta: sample_count and routing_gain must be positive")
	}
	if len(payload) == 0 {
		return errors.New("empty delta payload")
	}
	sum := sha256.Sum256(payload)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(d.DigestSHA256)) {
		return errors.New("delta sha256 digest mismatch")
	}
	pub, ok := trusted[d.PeerID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("untrusted peer %q", d.PeerID)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(d.SignatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("missing or malformed ed25519 signature")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

// AggregateValidDeltas filters peer deltas, keeping only verified updates and recording rejected delta IDs.
func AggregateValidDeltas(
	deltas []OrchestratorDelta,
	payloads map[string][]byte,
	trusted map[string]ed25519.PublicKey,
) (accepted []OrchestratorDelta, rejected []string) {
	for _, d := range deltas {
		if err := VerifyOrchestratorDelta(d, payloads[d.DeltaID], trusted); err != nil {
			rejected = append(rejected, d.DeltaID)
			continue
		}
		accepted = append(accepted, d)
	}
	return accepted, rejected
}
