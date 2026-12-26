// File: master_list.go
// Purpose: the Go node's check of a list signed by the master registry (ADR-032 two-level keys), used for the
// master-signed verified-hub list GET /v1/adverts/verified (ADR-039 follow-up, docs/features/dev-orchestrator.md
// section 2.9). It replaces the node's trust in a directory's unsigned "operator_verified" field when the node pins
// the master's root keys (config master_root_keys).
//
// Document format (the private master repository, master/registry/src/signed.ts, verifyMasterList; the desktop's master_list.rs reads
// the same bytes):
//
//	{ "list": {"v":1,"kind":K,"issued_at":N,"expires_at":N,"items":[...]},
//	  "sig":  base64 Ed25519 by the ONLINE key over "P2PMASTER-LIST-V1\n" + canonical(list),
//	  "cert": {"v":1,"kind":"online_key_cert","online_public_key":b64,"not_before":N,"not_after":N},
//	  "cert_sig": base64 Ed25519 by a pinned ROOT key over "P2PMASTER-CERT-V1\n" + canonical(cert) }
//
// Inputs and trust boundaries: the registry's answer is untrusted until verifyMasterList accepts it; the root keys
// come from the node owner's config.
// Security controls:
//   - CWE-345 / CWE-347: two signatures, each with a domain prefix, over canonical JSON (canonJSON, the same encoder
//     the advert check uses); the list kind is inside the signed bytes and must be the one asked for.
//   - NIST SP 800-57: only pinned ROOT keys are trusted; they vouch for an online key for at most 120 days.
//   - CWE-294: a list lives at most one hour and is refused once expired or when issued in the future (5 min skew).
//   - CWE-694 / CWE-20: strict parse (duplicate keys, floats, unsafe integers and trailing data refused), exact field
//     sets, canonical base64 of exact length; fails closed on anything else (CWE-636).
//   - CWE-400: the caller reads at most discMaxListBytes.
//
// Dependencies: Go standard library only (crypto/ed25519).
package node

import (
	"crypto/ed25519"
	"errors"
	"fmt"
)

const (
	// masterCertPrefix and masterListPrefix are the domain prefixes of the master's signatures (signed.ts).
	masterCertPrefix = "P2PMASTER-CERT-V1\n"
	masterListPrefix = "P2PMASTER-LIST-V1\n"
	// masterMaxCertS is the longest online-key certificate (120 days); masterListLifeS the longest list (1 hour).
	masterMaxCertS  = 120 * 86400
	masterListLifeS = 3600
	// masterKindVerified is the list kind of GET /v1/adverts/verified.
	masterKindVerified = "verified_adverts_list"
	// masterMaxRootKeys: one root key, two during a root rotation.
	masterMaxRootKeys = 2
)

// parseMasterRootKeys decodes the configured root keys (canonical base64, 32 bytes each, at most two, no repeats).
// Security: one malformed key voids the setting with an error, so the node never runs with fewer keys than its
// owner meant (fail closed, CWE-636).
func parseMasterRootKeys(keys []string) ([]ed25519.PublicKey, error) {
	if len(keys) > masterMaxRootKeys {
		return nil, fmt.Errorf("master_root_keys: at most %d keys", masterMaxRootKeys)
	}
	out := make([]ed25519.PublicKey, 0, len(keys))
	seen := map[string]bool{}
	for _, k := range keys {
		b, ok := canonicalB64(k, ed25519.PublicKeySize)
		if !ok || seen[k] {
			return nil, errors.New("master_root_keys: each key is the base64 of 32 bytes, listed once")
		}
		seen[k] = true
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

// masterObj returns m[k] as an object whose keys are exactly want (no more, no fewer).
func masterObj(m map[string]any, k string, want ...string) (map[string]any, bool) {
	o, ok := m[k].(map[string]any)
	if !ok || len(o) != len(want) {
		return nil, false
	}
	for _, w := range want {
		if _, ok := o[w]; !ok {
			return nil, false
		}
	}
	return o, true
}

// verifyMasterList checks a master-signed list document the way signed.ts verifyMasterList does and returns its
// items, or a short error code (never document text): "malformed", "bad_cert", "cert_expired", "bad_sig",
// "wrong_kind" or "list_expired".
// Parameters: text the answer body (untrusted); roots the pinned root keys; kind the expected list kind; now unix s.
// Security: see the file header. The signatures are checked before the times, so a stranger cannot learn anything
// about the timing rules without a valid signature.
func verifyMasterList(text string, roots []ed25519.PublicKey, kind string, now int64) ([]any, string) {
	if len(text) > discMaxListBytes {
		return nil, "malformed"
	}
	raw, err := parseStrictJSON(text)
	d, isMap := raw.(map[string]any)
	if err != nil || !isMap || len(d) != 4 {
		return nil, "malformed"
	}
	c, okC := masterObj(d, "cert", "v", "kind", "online_public_key", "not_before", "not_after")
	l, okL := masterObj(d, "list", "v", "kind", "issued_at", "expires_at", "items")
	sigS, okS := d["sig"].(string)
	certSigS, okCS := d["cert_sig"].(string)
	if !okC || !okL || !okS || !okCS {
		return nil, "malformed"
	}
	cv, _ := c["v"].(int64)
	ck, _ := c["kind"].(string)
	nb, okNB := c["not_before"].(int64)
	na, okNA := c["not_after"].(int64)
	lv, _ := l["v"].(int64)
	lk, okLK := l["kind"].(string)
	ia, okIA := l["issued_at"].(int64)
	ea, okEA := l["expires_at"].(int64)
	items, okIt := l["items"].([]any)
	onlineS, _ := c["online_public_key"].(string)
	if cv != 1 || ck != "online_key_cert" || !okNB || !okNA || lv != 1 || !okLK || !okIA || !okEA || !okIt {
		return nil, "malformed"
	}
	online, ok1 := canonicalB64(onlineS, ed25519.PublicKeySize)
	certSig, ok2 := canonicalB64(certSigS, ed25519.SignatureSize)
	sig, ok3 := canonicalB64(sigS, ed25519.SignatureSize)
	if !ok1 || !ok2 || !ok3 {
		return nil, "malformed"
	}
	certCanon, err1 := canonJSON(c)
	listCanon, err2 := canonJSON(l)
	if err1 != nil || err2 != nil {
		return nil, "malformed"
	}
	// SECURITY: the certificate must carry a pinned root's signature (NIST SP 800-57 two-level keys, CWE-347).
	certOK := false
	for _, r := range roots {
		if ed25519.Verify(r, []byte(masterCertPrefix+certCanon), certSig) {
			certOK = true
			break
		}
	}
	if !certOK {
		return nil, "bad_cert"
	}
	if now < nb || now >= na || na-nb > masterMaxCertS {
		return nil, "cert_expired"
	}
	if !ed25519.Verify(ed25519.PublicKey(online), []byte(masterListPrefix+listCanon), sig) {
		return nil, "bad_sig"
	}
	// SECURITY: the kind is signed; a list of another kind never passes as this one (CWE-345).
	if lk != kind {
		return nil, "wrong_kind"
	}
	// SECURITY: expired, future-dated or over-long lists are refused (replay, CWE-294).
	if now >= ea || ia > now+300 || ea-ia > masterListLifeS {
		return nil, "list_expired"
	}
	return items, ""
}

// verifiedFromMaster fetches GET <directory>/v1/adverts/verified and returns the advert ids of a valid, master-signed
// verified list (ADR-039 follow-up). code is "" on success, else a short reason for the rejected map.
// Security: bounded read (getLimited, CWE-400); every id must be 40 lowercase hex and the list at most
// discMaxAdverts long; one bad id voids the whole list (fail closed, CWE-636), since a signed list with a bad entry
// means a broken or hostile signer.
func verifiedFromMaster(body []byte, roots []ed25519.PublicKey, now int64) (map[string]bool, string) {
	items, code := verifyMasterList(string(body), roots, masterKindVerified, now)
	if code != "" {
		return nil, code
	}
	if len(items) > discMaxAdverts {
		return nil, "too many ids"
	}
	out := make(map[string]bool, len(items))
	for _, it := range items {
		id, ok := it.(string)
		if !ok || !advertIDRe.MatchString(id) {
			return nil, "bad id"
		}
		out[id] = true
	}
	return out, ""
}
