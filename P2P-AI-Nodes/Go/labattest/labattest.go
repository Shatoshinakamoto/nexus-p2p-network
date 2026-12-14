// Package labattest holds the offline-security-lab attestation format shared by the sandbox runner
// (which signs) and the gateway (which verifies) (ADR-063, docs/features/offline-security-lab.md).
// It is a public package because the gateway is a separate module and cannot import the node's
// internal sandbox package.
//
// Security: domain-separated signatures (a fixed prefix, CWE-347); Ed25519 (NIST SC-13); the record
// is bounded before it is parsed (CWE-400). Dependencies: Go standard library.
package labattest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// Entry is the only program a lab job runs as a step (the lab driver, cmd/p2plab).
const Entry = "p2plab"

// AttestPrefix is the domain-separation prefix of every signed attestation, so a lab signature can
// never be replayed as another kind of signed message (CWE-347).
const AttestPrefix = "P2P-LAB-ATTEST-V1\n"

// Attestation is the signed record of one lab (design section 5.3).
type Attestation struct {
	V            int      `json:"v"`
	JobID        string   `json:"job_id"`
	Pubkey       string   `json:"runner_pubkey"`
	Backend      string   `json:"backend"`
	Image        string   `json:"image"`
	Engine       string   `json:"engine"`
	Inputs       []string `json:"target_inputs"`
	Profile      string   `json:"isolation_profile"`
	PreOK        bool     `json:"preflight_ok"`
	PreCanaries  string   `json:"preflight_canaries"`
	PostOK       bool     `json:"postflight_ok"`
	PostCanaries string   `json:"postflight_canaries"`
	Status       string   `json:"status"`
	Started      string   `json:"started"`
	Ended        string   `json:"ended"`
	// ApprovedTools are the per-run tool approvals the runner passed to the lab engine (sorted; omitted when
	// none, so records without approvals keep their earlier shape). The gateway compares them with what the
	// owner approved (NIST AU-10: the signed record says which gated tools could run).
	ApprovedTools []string `json:"approved_tools,omitempty"`
	// RequireApproval are the tools the gateway operator made per-run for this lab (GATEWAY_OFFLINE_LAB_
	// REQUIRE_APPROVAL), as the runner passed them to the lab engine (sorted; omitted when none). The gateway
	// compares them with its setting, so the signed record proves the extra gates were in force (NIST AU-10).
	RequireApproval []string `json:"require_approval,omitempty"`
}

// Sign returns {"record_b64", "sig"}: the canonical JSON of a and its Ed25519 signature (hex) over
// AttestPrefix + JSON.
func Sign(key ed25519.PrivateKey, a Attestation) map[string]any {
	b, _ := json.Marshal(a)
	sig := ed25519.Sign(key, append([]byte(AttestPrefix), b...))
	return map[string]any{"record_b64": base64.StdEncoding.EncodeToString(b), "sig": hex.EncodeToString(sig)}
}

// Verify checks a signed attestation against a pinned public key (hex) and returns the record.
func Verify(pubHex string, signed map[string]any) (*Attestation, error) {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("bad public key")
	}
	rb, _ := signed["record_b64"].(string)
	sh, _ := signed["sig"].(string)
	rec, err := base64.StdEncoding.DecodeString(rb)
	if err != nil || len(rec) > 64<<10 {
		return nil, errors.New("bad record")
	}
	sig, err := hex.DecodeString(sh)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), append([]byte(AttestPrefix), rec...), sig) {
		return nil, errors.New("bad signature")
	}
	var a Attestation
	if err := json.Unmarshal(rec, &a); err != nil {
		return nil, errors.New("bad record")
	}
	return &a, nil
}
