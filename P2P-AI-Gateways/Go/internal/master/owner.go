package master

// owner.go (moved from package gateway master_owner.go by ADR-051 R-3 step 3, 2026-12-12; no behaviour change) --
// the pure, Gateway-free half of NR-13 RS-6: the signed opt-in builder and the released-profile verifier.
//
// Purpose: package master is the master-side trust line of the gateway split. It holds only functions of their
// arguments (keys, bytes, ids); the HTTP handlers, the admin-key check and the config stay in package gateway
// (master_owner.go), which calls in here. Canonical JSON (canonJSON, discovery_advertise.go) is passed in as a
// function so this package imports nothing from the gateway.
// Formats: byte for byte those documented in master_owner.go (shared vector testdata/master-owner/vector.json).
// Inputs / trust boundaries: a released document from the master (untrusted until the Ed25519 signature by a
// pinned key verifies); the gateway's own private key for opt-ins.
// Security controls: pinned keys only (CWE-347); gateway id must match (CWE-863); profile hash recomputed (CWE-345,
// NIST SI-7); approver differs from applier (NIST AC-5); floats refused (CWE-1286); fixed domain prefixes so one
// signature cannot be replayed as the other document (CWE-347).
// Dependencies: Go standard library only.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

const (
	// OptinDomain and ApprovedDomain are the signed-text prefixes of the two documents.
	OptinDomain    = "P2P-AI-MASTER-OPTIN-V1\n"
	ApprovedDomain = "P2P-AI-MASTER-APPROVED-PROFILE-V1\n"
	// ReleasedMax caps a released document (CWE-400).
	ReleasedMax = 32 << 10
	// Origin is the signed command origin of work sent by the P2P-AI master gateway (ADR-032 M5). It is separate
	// from the public-network origin, so a node can serve the master but not strangers' open hubs.
	Origin = "master"
	// UnlimitedTokens is the monthly token cap of master work when the operator sets none (decision M2).
	UnlimitedTokens = int64(1e15)
)

// OptinGatewayRe is the gateway id shape the master accepts in an opt-in (optin.ts GATEWAY_RE).
var OptinGatewayRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Canon turns a value into canonical JSON text (the gateway passes canonJSON).
type Canon func(any) (string, error)

// SignOptin builds the signed opt-in text (split out for the shared-vector test).
func SignOptin(canonJSON Canon, priv ed25519.PrivateKey, gatewayID, api, masterKey string, scopes []string, issued, expires int64) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	sc := make([]any, 0, len(scopes))
	for _, s := range scopes {
		sc = append(sc, s)
	}
	doc := map[string]any{
		"v": 1, "kind": "master_optin", "discovery_id": hex.EncodeToString(sum[:])[:40],
		"public_key": base64.StdEncoding.EncodeToString(pub), "gateway": gatewayID, "api_url": api,
		"master_grant_key": masterKey, "scopes": sc, "issued_at": issued, "expires_at": expires,
	}
	c, err := canonJSON(doc)
	if err != nil {
		return "", err
	}
	doc["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(OptinDomain+c)))
	out, err := json.Marshal(doc)
	return string(out), err
}

// handleMasterOwner serves the two owner routes. adminGuard already checked the key; the role is checked again.

// ToCanon converts a json.Number-decoded value into what canonJSON writes; floats are refused (CWE-1286).
func ToCanon(v any, depth int) (any, error) {
	if depth > 6 {
		return nil, errors.New("too deep")
	}
	switch x := v.(type) {
	case nil, bool, string:
		return x, nil
	case json.Number:
		if strings.ContainsAny(x.String(), ".eE") {
			return nil, errors.New("only integers")
		}
		i, err := x.Int64()
		if err != nil || i > 1<<53-1 || i < -(1<<53-1) {
			return nil, errors.New("only safe integers")
		}
		return i, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			c, err := ToCanon(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			c, err := ToCanon(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	}
	return nil, errors.New("unsupported")
}

// VerifyReleased checks a released document against the pinned keys and this gateway's id.
func VerifyReleased(canonJSON Canon, raw []byte, keys []ed25519.PublicKey, gatewayID string) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if dec.Decode(&doc) != nil || dec.More() || doc == nil {
		return nil, false
	}
	sigHex, _ := doc["sig"].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, false
	}
	delete(doc, "sig")
	cv, err := ToCanon(doc, 0)
	if err != nil {
		return nil, false
	}
	c, err := canonJSON(cv)
	if err != nil {
		return nil, false
	}
	ok := false
	for _, k := range keys {
		if ed25519.Verify(k, []byte(ApprovedDomain+c), sig) { // SECURITY: pinned keys only (CWE-347)
			ok = true
			break
		}
	}
	m := cv.(map[string]any)
	if !ok || m["kind"] != "master_approved_profile" || m["gateway"] != gatewayID || m["v"] != int64(1) {
		return nil, false
	}
	// SECURITY: the profile must hash to the approved hash (CWE-345); the approver differs from the applier (AC-5).
	pc, err := canonJSON(m["profile"])
	sum := sha256.Sum256([]byte(pc))
	if err != nil || m["profile_hash"] != hex.EncodeToString(sum[:]) || m["approver"] == m["applier"] {
		return nil, false
	}
	return m, true
}
