// File: executor.go — scored executors (ENW-22): a remote-hands provider may show, with proof, which benchmarked
// model its executor falls back to when a replayed skill does not cover a step.
//
// Why: the ENW-10 study measured that the fallback model decides a large share of success on such steps
// (hybrid 88 % with a 3B model, 71 % with a 1.5B one), so a requester may want to ask for a minimum score.
//
// Inputs: a benchmark host bundle file (docs/files/bench-host-bundle.md, written by `p2pbench host-card
// --node-id <hands node id>`), and the hands node's Ed25519 seed. Output: the `executor_score` part of an advert.
// Trust boundary: the bundle is the owner's own file but is still verified here before it is sent (a damaged or
// foreign file is refused early); the gateway verifies everything again and trusts nothing in it.
//
// Security controls:
//   - The bundle's proof is signed by the benchmark key and names this hands node id and the model tag, so a
//     card cannot be copied to another node (CWE-345); the record verifier is sharepkg's (shared with
//     nexus-engine through test vectors), never a second implementation (CWE-347).
//   - NodeSig is the hands node key's own signature over a domain-prefixed text, proving the advert's sender
//     holds the node key for this card (CWE-294: a bundle seen elsewhere cannot be re-advertised).
//   - Sizes bounded before any signature work (CWE-400).
//
// Dependencies: Go standard library and this module's sharepkg.
package embodiedhands

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	executorDomain = "P2P-EMBODIED-EXECUTOR-V1"
	// MaxExecutorBundleBytes and MaxExecutorResults bound one executor score in an advert (the gateway keeps one
	// per provider, so the caps are tighter than a chat node's bundle).
	MaxExecutorBundleBytes = 128 << 10
	MaxExecutorResults     = 4
)

// ExecutorScore is the `executor_score` part of an advert: a benchmark host bundle plus the node's own signature.
type ExecutorScore struct {
	Model   string   `json:"model"`
	Card    string   `json:"card"`
	Results []string `json:"results"`
	Proof   string   `json:"proof"`
	NodeSig string   `json:"node_sig"`
}

// HandsNodeID is the 40-hex id a benchmark host bundle names for a hands node: the first 20 bytes of SHA-256 of
// the node's Ed25519 public key. nodeKeyHex must be 64 lowercase hex characters; anything else gives "".
// It is what `p2pbench host-card --node-id` takes for a hands node (`p2phands node-id` prints it).
func HandsNodeID(nodeKeyHex string) string {
	pub, err := hex.DecodeString(nodeKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:20])
}

// ExecutorSigText is what the hands node key signs. The parts cannot contain a line break (hex, an allow-listed
// tag, a CID), so two different claims never read the same.
func ExecutorSigText(nodeKeyHex, model, cardCID string) []byte {
	return []byte(executorDomain + "\n" + nodeKeyHex + "\n" + model + "\n" + cardCID)
}

// NewExecutorScore turns a bundle file's bytes into an advert part for the node whose seed is given.
//
// Parameters: bundle = bytes of a host bundle file; seed = the hands node's 32-byte Ed25519 seed.
// Errors (fixed words): `bad_seed`, `too_big`, `too_many_results`, or a sharepkg code such as `bad_format`,
// `bad_proof` (the bundle was made for another node id or tag) or `card_not_live`-class verifier codes.
// Security: verifies the bundle for THIS node before signing, so the node never vouches for a card it does not own.
func NewExecutorScore(bundle []byte, seed []byte) (*ExecutorScore, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("bad_seed")
	}
	if len(bundle) > 2*MaxExecutorBundleBytes {
		return nil, errors.New("too_big")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	node := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	h, err := sharepkg.ParseHostBundle(bundle)
	if err != nil {
		return nil, err
	}
	size := len(h.Card)
	for _, r := range h.Results {
		size += len(r)
	}
	switch {
	case len(h.Results) > MaxExecutorResults:
		return nil, errors.New("too_many_results")
	case size > MaxExecutorBundleBytes:
		return nil, errors.New("too_big")
	}
	if _, _, err := h.Verify(HandsNodeID(node), sharepkg.PolicyFromEnv()); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, ExecutorSigText(node, h.Model, sharepkg.CIDOf([]byte(h.Card))))
	return &ExecutorScore{Model: h.Model, Card: h.Card, Results: h.Results, Proof: h.Proof, NodeSig: hex.EncodeToString(sig)}, nil
}
