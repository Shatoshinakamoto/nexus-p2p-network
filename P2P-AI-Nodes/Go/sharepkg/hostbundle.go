// File: P2P-AI-Nodes/Go/sharepkg/hostbundle.go
// Purpose: the file that carries a provider's own benchmark scores from p2pbench to its node, and from the node to a
// gateway (NBS-45/46, docs/features/minimum-score-routing.md). One bundle = one served model tag on one node:
//
//	{"format":"nexus-bench-host-bundle-v1","model":"<tag>","card":"<nexus-bench-host-v1 text>",
//	 "results":["<record text>"...],"proof":"<128 hex>"}
//
// The proof is the benchmark key's Ed25519 signature over HostProofText. It ties the card to one node id and one tag.
//
// Inputs / trust boundary: bundle files and node capabilities are UNTRUSTED and verified whole. Outputs: verified
// cards, or fixed refusal codes that never contain input text (CWE-209).
//
// Security controls: CWE-347 / NIST SI-7 (card, results and proof signatures), CWE-345 / CWE-294 (a card can't be
// shown by another node), CWE-20 (exact keys, allow-listed tag), CWE-400 (bounded counts and sizes before any
// signature work), CWE-200 (a bundle holds scores, hashes and public keys only).
//
// Dependencies: Go standard library only.
package sharepkg

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"time"
)

const (
	// HostBundleFormat is the bundle file's format id.
	HostBundleFormat = "nexus-bench-host-bundle-v1"
	// MaxHostBundleResults is how many result records (one per benchmark) a bundle may carry.
	MaxHostBundleResults = 8
	// MaxHostBundleBytes caps the card and all result texts of one node together, and one bundle file.
	MaxHostBundleBytes = 1 << 20

	hostProofDomain = "NEXUS-BENCH-HOST-PROOF-v1"
)

var (
	hostTagRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`) // same rule as the gateway's model tags
	hostPeerRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// HostProofText is what the benchmark key signs to say "this card belongs to node peerID for its model tag". The
// parts cannot contain a line break (hex, an allow-listed tag, a CID), so two different claims never read the same.
func HostProofText(peerID, model, cardCID string) []byte {
	return []byte(hostProofDomain + "\n" + peerID + "\n" + model + "\n" + cardCID)
}

// HostBundle is a bundle as sent and stored.
type HostBundle struct {
	Format  string   `json:"format,omitempty"` // only in files
	Model   string   `json:"model"`
	Card    string   `json:"card"`
	Results []string `json:"results"`
	Proof   string   `json:"proof"`
}

// Verify checks the bundle for node peerID and returns the card with its results. Results for another model are left
// out. Refusal codes: `bad_model`, `bad_peer`, `too_many_results`, `too_big`, `bad_proof`, and those of VerifyHostCard
// and VerifyHostResult.
//
// Security: the caller must know peerID from the node's own key (gateway: the attach handshake), never from the bundle.
func (h *HostBundle) Verify(peerID string, pol Policy) (*HostCard, []*HostResult, error) {
	size := len(h.Card)
	for _, r := range h.Results {
		size += len(r)
	}
	switch { // cheap rules first (CWE-400)
	case !hostTagRe.MatchString(h.Model):
		return nil, nil, errors.New("bad_model")
	case !hostPeerRe.MatchString(peerID):
		return nil, nil, errors.New("bad_peer")
	case len(h.Results) > MaxHostBundleResults:
		return nil, nil, errors.New("too_many_results")
	case size > MaxHostBundleBytes:
		return nil, nil, errors.New("too_big")
	}
	sig, err := hex.DecodeString(h.Proof)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, errors.New("bad_proof")
	}
	card, err := VerifyHostCard([]byte(h.Card), pol)
	if err != nil {
		return nil, nil, err
	}
	pub, err := hex.DecodeString(card.NodeKey)
	// SECURITY: the owner of the benchmark key says this card is for this node and tag (CWE-345).
	if err != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, HostProofText(peerID, h.Model, CIDOf([]byte(h.Card))), sig) {
		return nil, nil, errors.New("bad_proof")
	}
	var out []*HostResult
	for _, text := range h.Results {
		r, err := VerifyHostResult([]byte(text), pol)
		if err != nil {
			return nil, nil, err
		}
		if r.ModelCID == card.ModelCID {
			out = append(out, r)
		}
	}
	return card, out, nil
}

// ParseHostBundle reads a bundle file's bytes strictly (exact keys, nothing after the object). It does not check
// signatures: call Verify.
func ParseHostBundle(b []byte) (*HostBundle, error) {
	if len(b) > MaxHostBundleBytes*2 { // JSON escapes of the quoted records at most double them
		return nil, errors.New("too_big")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var h HostBundle
	if d.Decode(&h) != nil || h.Format != HostBundleFormat {
		return nil, errors.New("bad_format")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("bad_format")
	}
	return &h, nil
}

// MakeHostBundle signs a card over the provider's own result records and binds it to node peerID and tag.
//
// Parameters: records are result record bytes, all signed by ed, for one model on one hardware class; valid is the
// card's life (1 minute to 30 days). Only the newest record per benchmark is listed, which is the one that counts.
// Returns the bundle file's bytes.
//
// Errors: `no_results`, `foreign_result` (another key signed it), `mixed_results` (more than one model or hardware),
// `too_many_results`, `bad_validity`, or a verifier's code.
//
// Security: the output is verified before it is returned, so a bundle this function makes is one a gateway accepts
// (NIST SI-7). The key is only used in memory (CWE-522).
func MakeHostBundle(records [][]byte, tag, peerID string, ed ed25519.PrivateKey, now time.Time, valid time.Duration) ([]byte, error) {
	if len(records) == 0 {
		return nil, errors.New("no_results")
	}
	if valid < time.Minute || valid > benchHostMaxSecs*time.Second {
		return nil, errors.New("bad_validity")
	}
	key := hex.EncodeToString(ed.Public().(ed25519.PublicKey))
	type kept struct {
		*HostResult
		text string
		at   int64
	}
	best := map[string]kept{}
	var model, hardware string
	for _, b := range records {
		r, err := VerifyHostResult(b, Policy{})
		if err != nil {
			return nil, err
		}
		at, ok := benchUnix(r.CreatedAt)
		switch {
		case r.ProducerKey != key:
			return nil, errors.New("foreign_result")
		case !ok:
			return nil, errors.New("bad_created_at")
		case model != "" && (r.ModelCID != model || r.Hardware != hardware):
			return nil, errors.New("mixed_results")
		}
		model, hardware = r.ModelCID, r.Hardware
		k := kept{r, string(b), at}
		if old, has := best[r.Benchmark]; !has || resultCounts(k.HostResult, k.at, old.HostResult, old.at) {
			best[r.Benchmark] = k
		}
	}
	if len(best) > MaxHostBundleResults {
		return nil, errors.New("too_many_results")
	}
	h := HostBundle{Format: HostBundleFormat, Model: tag}
	var cids []string
	for _, k := range best {
		cids = append(cids, k.CID)
		h.Results = append(h.Results, k.text)
	}
	slices.Sort(cids)
	slices.Sort(h.Results) // one spelling, whatever the input order
	list := make([]any, len(cids))
	for i, c := range cids {
		list[i] = c
	}
	const layout = "2006-01-02T15:04:05Z"
	card, err := SignRecord(map[string]any{"format": BenchHostFormat, "node_key": key, "model_cid": model,
		"hardware": hardware, "results": list, "issued_at": now.UTC().Format(layout),
		"expires_at": now.UTC().Add(valid).Format(layout)}, ed, now.Unix())
	if err != nil {
		return nil, err
	}
	h.Card = string(card)
	h.Proof = hex.EncodeToString(ed25519.Sign(ed, HostProofText(peerID, tag, CIDOf(card))))
	if _, _, err := h.Verify(peerID, Policy{}); err != nil {
		return nil, err
	}
	return json.Marshal(h)
}
