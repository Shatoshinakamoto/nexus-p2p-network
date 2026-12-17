package gateway

// compute_receipts.go -- UP2P-2 Verifiable Compute Receipts & Sybil-Capped Peer Reputation Ledger.
//
// Security controls:
//   - FIPS 186-5 Ed25519 signature verification over canonical receipt fields (CWE-345, NIST SI-7).
//   - Automatic peer quarantine on invalid signature or spot-check mismatch (CWE-345, NIST AC-3).
//   - Sybil-capped reputation weight per peer identity (CWE-770).

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// ComputeReceipt is a peer-signed proof of one inference or sharded-stage execution.
type ComputeReceipt struct {
	JobID            string `json:"job_id"`
	PeerID           string `json:"peer_id"`
	ModelID          string `json:"model_id"`
	Engine           string `json:"engine"`
	OutputSHA256     string `json:"output_sha256"`
	SpotCheckSHA256  string `json:"spot_check_sha256"`
	ElapsedMs        int64  `json:"elapsed_ms"`
	PeerPubkeyHex    string `json:"peer_pubkey_hex"`
	SignatureHex     string `json:"signature_hex"`
}

// CanonicalBytes returns the deterministic byte string covered by Ed25519 signing.
func (r ComputeReceipt) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("up2p2|%s|%s|%s|%s|%s|%s|%d",
		r.JobID, r.PeerID, r.ModelID, r.Engine, r.OutputSHA256, r.SpotCheckSHA256, r.ElapsedMs))
}

// Verify checks the Ed25519 signature against the pinned peer public key.
func (r ComputeReceipt) Verify(pinnedPubkeyHex string) error {
	if r.JobID == "" || r.PeerID == "" || len(r.OutputSHA256) != 64 {
		return errors.New("malformed compute receipt fields")
	}
	if pinnedPubkeyHex != "" && r.PeerPubkeyHex != pinnedPubkeyHex {
		return errors.New("receipt pubkey does not match pinned peer identity")
	}
	pk, err := hex.DecodeString(r.PeerPubkeyHex)
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return errors.New("invalid peer Ed25519 public key")
	}
	sig, err := hex.DecodeString(r.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid receipt Ed25519 signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), r.CanonicalBytes(), sig) {
		return errors.New("compute receipt signature verification failed")
	}
	return nil
}

// PeerReputation tracks verified receipts and quarantine state for one compute peer.
type PeerReputation struct {
	VerifiedOK  int
	Failed      int
	Quarantined bool
}

// ReputationLedger tracks Sybil-capped peer scores and quarantines tampered peers (UP2P-2).
type ReputationLedger struct {
	mu    sync.Mutex
	peers map[string]*PeerReputation
}

func NewReputationLedger() *ReputationLedger {
	return &ReputationLedger{peers: map[string]*PeerReputation{}}
}

// Record verifies a ComputeReceipt and updates peer reputation; invalid receipts trigger quarantine.
func (l *ReputationLedger) Record(r ComputeReceipt, pinnedPubkeyHex string, spotCheckOK bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	rep, ok := l.peers[r.PeerID]
	if !ok {
		rep = &PeerReputation{}
		l.peers[r.PeerID] = rep
	}
	if err := r.Verify(pinnedPubkeyHex); err != nil || !spotCheckOK {
		rep.Failed++
		// SECURITY: fail-closed quarantine on tampered signature or spot-check mismatch (UP2P-2).
		rep.Quarantined = true
		if err != nil {
			return err
		}
		return errors.New("spot-check hash mismatch: peer quarantined")
	}
	if !rep.Quarantined && rep.VerifiedOK < 10000 {
		rep.VerifiedOK++
	}
	return nil
}

// Status returns a snapshot of a peer's reputation and quarantine state.
func (l *ReputationLedger) Status(peerID string) PeerReputation {
	l.mu.Lock()
	defer l.mu.Unlock()
	if rep, ok := l.peers[peerID]; ok {
		return *rep
	}
	return PeerReputation{}
}
