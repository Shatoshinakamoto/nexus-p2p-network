package federation

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func testBuildMsg(tag []byte, gwID string, issued, expires int64, nonce, payload []byte) []byte {
	var out []byte
	out = append(out, tag...)
	out = append(out, gwID...)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(issued))
	out = append(out, b[:]...)
	binary.BigEndian.PutUint64(b[:], uint64(expires))
	out = append(out, b[:]...)
	out = append(out, nonce...)
	out = append(out, payload...)
	return out
}

func TestVerifierAcceptsValidAndBlocksReplayAndBadHub(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pubHex := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	tag := []byte("P2PFED-CMD-V1")
	v, err := NewVerifier([]string{pubHex}, VerifierConfig{
		MaxBytes: 4096, MaxTTL: 300, MaxSkew: 30, ReplayCap: 16, CmdTag: tag, BuildMessage: testBuildMsg,
	})
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}
	nonce := make([]byte, 16)
	nonce[0] = 7
	payload := []byte(`{"command_id":"c1","type":"fed_cancel"}`)
	sig := ed25519.Sign(priv, testBuildMsg(tag, "hub-1", 1000, 1120, nonce, payload))
	raw, _ := json.Marshal(map[string]any{
		"gateway_id":      "hub-1",
		"command_id":      "c1",
		"issued_at_unix":  1000,
		"expires_at_unix": 1120,
		"nonce_hex":       hex.EncodeToString(nonce),
		"payload_b64":     base64.StdEncoding.EncodeToString(payload),
		"signature_hex":   hex.EncodeToString(sig),
	})
	if _, code := v.Verify(raw, "other-hub", 1010); code != "untrusted_hub" {
		t.Fatalf("expected untrusted_hub, got %q", code)
	}
	cmd, code := v.Verify(raw, "hub-1", 1010)
	if code != "" || cmd["command_id"] != "c1" {
		t.Fatalf("expected ok, got cmd=%v code=%q", cmd, code)
	}
	if _, code := v.Verify(raw, "hub-1", 1010); code != "replay" {
		t.Fatalf("expected replay, got %q", code)
	}
}
