package fleet

// ask.go — a signed question from one device of a fleet to a carrier (plan row SHP-N6, "Smart dispatch across my
// fleet"; docs/features/fleet-dispatch.md). A fleet op changes membership; an ask changes nothing. It proves that
// the question comes from a device that is a live member of the fleet, so a carrier answers fleet questions only
// to the fleet's own member keys.
//
// Inputs / trust boundaries: an ask arrives from the network and is untrusted until Check passes. Check proves
// format, freshness and the signature only; whether the signer is a live member is the caller's check against its
// verified log.
// Outputs: none (verification only).
//
// Security controls:
//   - CWE-347, CWE-345: Ed25519 over AskDomain and every field. The domain differs from the fleet op domain and
//     from every other signature a node key makes, so an ask can't be replayed as an op and an op not as an ask.
//   - CWE-294: an ask names its fleet, carries a random nonce and is valid for AskWindow around issued_at; the
//     carrier remembers nonces for that long (fleet_dispatch.go).
//   - CWE-20: every field has an allow-list and a bound, and none can hold 0x00, so the signed bytes are unambiguous.
//
// Dependencies: Go standard library only.

import (
	"crypto/ed25519"
	"encoding/hex"
	"strconv"
	"time"
)

const (
	// AskDomain separates an ask signature from every other signature a device key makes (CWE-347).
	AskDomain = "P2P-AI-FLEET-ASK-v1"
	// AskWindow is how far an ask's issued_at may be from the carrier's clock, either way (CWE-294).
	AskWindow = 2 * time.Minute
	// AskDispatch is the only question so far: "where should this run?".
	AskDispatch = "dispatch"
	// MaxAskVRAMGB bounds the min_vram_gb field.
	MaxAskVRAMGB = 4096
	maxAskModel  = 128
)

// Ask is one signed question. JSON names are the wire format of POST /v1/fleet/dispatch.
type Ask struct {
	V         int    `json:"v"`
	What      string `json:"what"`                  // AskDispatch
	Fleet     string `json:"fleet"`                 // fleet id (64 hex)
	Signer    string `json:"signer"`                // the asking device's public key (64 hex)
	Model     string `json:"model,omitempty"`       // the model the job needs, or ""
	Label     string `json:"label,omitempty"`       // only machines with this label, or ""
	MinVRAMGB int    `json:"min_vram_gb,omitempty"` // only machines that report at least this much GPU memory
	IssuedAt  int64  `json:"issued_at"`             // unix seconds
	Nonce     string `json:"nonce"`                 // 32 hex, random per ask
	Sig       string `json:"sig"`                   // 128 hex
}

// validAskModel reports whether m is "" or a model tag of [A-Za-z0-9._+:/-], at most 128 characters.
func validAskModel(m string) bool {
	if len(m) > maxAskModel {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '+' || c == ':' || c == '/' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// SignedBytes is the exact message the device signs: AskDomain and every field except Sig, joined by 0x00, in the
// order of the struct. Every field is allow-listed, so none can contain 0x00.
func (a Ask) SignedBytes() []byte {
	parts := []string{AskDomain, strconv.Itoa(a.V), a.What, a.Fleet, a.Signer, a.Model, a.Label,
		strconv.Itoa(a.MinVRAMGB), strconv.FormatInt(a.IssuedAt, 10), a.Nonce}
	n := 0
	for _, p := range parts {
		n += len(p) + 1
	}
	b := make([]byte, 0, n)
	for i, p := range parts {
		if i > 0 {
			b = append(b, 0)
		}
		b = append(b, p...)
	}
	return b
}

// SignAsk fills Signer and Sig with priv.
func SignAsk(a Ask, priv ed25519.PrivateKey) Ask {
	a.Signer = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	a.Sig = hex.EncodeToString(ed25519.Sign(priv, a.SignedBytes()))
	return a
}

// Check verifies an ask's format, freshness and signature. It does not check membership.
//
// Security: every field against its allow-list first (CWE-20), then the time window (CWE-294), then the signature
// (CWE-347). Errors carry a fixed code (ErrCode) and never echo input.
func (a Ask) Check(now time.Time) error {
	if a.V != Version {
		return fail("bad_format", "unsupported version")
	}
	if a.What != AskDispatch {
		return fail("bad_format", "unknown question")
	}
	if !isHex(a.Fleet, 64) || !isHex(a.Signer, 64) || !isHex(a.Nonce, 32) || !isHex(a.Sig, 128) {
		return fail("bad_format", "fleet, signer, nonce and sig must be lowercase hex of the right length")
	}
	if !validAskModel(a.Model) {
		return fail("bad_format", "model has characters outside [A-Za-z0-9._+:/-] or is too long")
	}
	if !ValidLabel(a.Label) {
		return fail("bad_label", "label is not in the allow-list")
	}
	if a.MinVRAMGB < 0 || a.MinVRAMGB > MaxAskVRAMGB {
		return fail("bad_format", "min_vram_gb out of range")
	}
	d := now.Unix() - a.IssuedAt
	if d > int64(AskWindow/time.Second) || d < -int64(AskWindow/time.Second) {
		return fail("bad_time", "issued_at is too far from this carrier's clock")
	}
	pub, _ := hex.DecodeString(a.Signer)
	sig, _ := hex.DecodeString(a.Sig)
	// SECURITY: CWE-347; the ask is untrusted until this check passes.
	if !ed25519.Verify(ed25519.PublicKey(pub), a.SignedBytes(), sig) {
		return fail("bad_signature", "signature does not verify")
	}
	return nil
}
