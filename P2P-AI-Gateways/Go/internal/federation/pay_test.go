package federation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestPaySignAndVerify(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	pubHex := hex.EncodeToString(pub)
	sum := sha256.Sum256(pub)
	mid := hex.EncodeToString(sum[:])[:40]
	nonce := strings.Repeat("a", 32)
	nonceRe := regexp.MustCompile(`^[0-9a-f]{32}$`)
	jobRe := regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	canon := func(reqID, n, md string, k int, csum string) []byte {
		return []byte(fmt.Sprintf("TEST\x00%s\x00%s\x00%s\x00%d\x00%s", reqID, n, md, k, csum))
	}
	sig := PaySign(priv, canon, "req-1", nonce, "m:7b", 12, "hello")
	att := PayVerify(canon, nonceRe, jobRe, mid, pubHex, "req-1", nonce, "m:7b", 12, "hello", sig)
	if att == nil || att["peer_id"] != mid || att["tokens"] != 12 {
		t.Fatalf("expected valid attestation, got %v", att)
	}
	if PayVerify(canon, nonceRe, jobRe, mid, pubHex, "req-1", nonce, "m:7b", 13, "hello", sig) != nil {
		t.Fatal("expected token tamper to fail verification")
	}
	if PayVerify(canon, nonceRe, jobRe, strings.Repeat("0", 40), pubHex, "req-1", nonce, "m:7b", 12, "hello", sig) != nil {
		t.Fatal("expected memberID mismatch to fail verification")
	}
}
