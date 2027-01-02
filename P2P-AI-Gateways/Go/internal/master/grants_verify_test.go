package master

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func signTestGrant(t *testing.T, priv ed25519.PrivateKey, payload map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, append([]byte(GrantDomain), raw...))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + hex.EncodeToString(sig)
}

func TestVerifyGrantAndRequestProof(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	sPub, sPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := int64(1_700_000_000)

	base := map[string]any{
		"v":           1,
		"id":          "g-0123456789abcdef",
		"gateway":     "gw-alpha",
		"scope":       "observe",
		"session_key": hex.EncodeToString(sPub),
		"not_before":  now - 10,
		"expires":     now + 3600,
	}
	validHdr := signTestGrant(t, priv, base)
	gr, ok := VerifyGrant(validHdr, []ed25519.PublicKey{pub})
	if !ok || gr.ID != "g-0123456789abcdef" || gr.Scope != "observe" {
		t.Fatalf("expected valid grant, got ok=%v gr=%+v", ok, gr)
	}

	// Wrong signer, unknown field, forbidden apply scope, too-long lifetime, oversized header.
	if _, ok := VerifyGrant(signTestGrant(t, otherPriv, base), []ed25519.PublicKey{pub}); ok {
		t.Fatal("unpinned signer must fail")
	}
	bad := map[string]any{"v": 1, "id": "g-0123456789abcdef", "gateway": "gw-alpha", "scope": "apply",
		"session_key": hex.EncodeToString(sPub), "not_before": now - 10, "expires": now + 3600}
	if _, ok := VerifyGrant(signTestGrant(t, priv, bad), []ed25519.PublicKey{pub}); ok {
		t.Fatal("apply scope must fail")
	}
	bad["scope"] = "propose"
	bad["extra"] = true
	if _, ok := VerifyGrant(signTestGrant(t, priv, bad), []ed25519.PublicKey{pub}); ok {
		t.Fatal("unknown field must fail")
	}
	delete(bad, "extra")
	bad["expires"] = now + GrantMaxLife + 100
	if _, ok := VerifyGrant(signTestGrant(t, priv, bad), []ed25519.PublicKey{pub}); ok {
		t.Fatal("lifetime over GrantMaxLife must fail")
	}
	if _, ok := VerifyGrant(strings.Repeat("a", GrantHeaderMaxLen+1)+".bb", []ed25519.PublicKey{pub}); ok {
		t.Fatal("oversized header must fail")
	}

	// Valid request proof vs. drifted timestamp, wrong body, wrong method.
	body := []byte(`{"dry_run":true}`)
	nonce := "0123456789abcdef0123456789abcdef"
	sum := sha256.Sum256(body)
	msg := RequestDomain + "GET\n/v1/admin/health\n" + strconv.FormatInt(now, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]) + "\n" + gr.ID
	reqHdr := strconv.FormatInt(now, 10) + "." + nonce + "." + hex.EncodeToString(ed25519.Sign(sPriv, []byte(msg)))

	ts, gotNonce, ok := VerifyRequestProof(gr, reqHdr, "GET", "/v1/admin/health", body, now)
	if !ok || ts != now || gotNonce != nonce {
		t.Fatalf("expected valid proof, got ok=%v ts=%d nonce=%s", ok, ts, gotNonce)
	}
	if _, _, ok := VerifyRequestProof(gr, reqHdr, "POST", "/v1/admin/health", body, now); ok {
		t.Fatal("method mismatch must fail")
	}
	if _, _, ok := VerifyRequestProof(gr, reqHdr, "GET", "/v1/admin/health", []byte("tampered"), now); ok {
		t.Fatal("body mismatch must fail")
	}
	if _, _, ok := VerifyRequestProof(gr, reqHdr, "GET", "/v1/admin/health", body, now+ReqWindow+1); ok {
		t.Fatal("expired timestamp window must fail")
	}
}
