// Tests for embodiedbody: certs and signals round-trip; tampering, outsiders, stale times, non-canonical text and
// wrong pull keys are refused (CWE-347, CWE-294, NIST AC-3).
package embodiedbody

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func key() (string, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return hex.EncodeToString(pub), priv
}

func TestCertAndSignal(t *testing.T) {
	now := time.Now()
	_, owner := key()
	pcHex, pc := key()
	phoneHex, _ := key()
	outHex, out := key()
	sc, err := SignCert([]string{phoneHex, pcHex}, now, now.Add(24*time.Hour), owner)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCert(sc, now)
	if err != nil || !c.Has(pcHex) || c.Has(outHex) {
		t.Fatalf("cert: %v", err)
	}
	if _, err := ParseCert(Signed{Text: strings.Replace(sc.Text, `"v":1`, `"v":1 `, 1), Sig: sc.Sig}, now); err == nil {
		t.Fatal("non-canonical cert accepted")
	}
	if _, err := ParseCert(sc, now.Add(25*time.Hour)); err != ErrStale {
		t.Fatalf("expired cert: %v", err)
	}
	_, other := key()
	forged := Signed{Text: sc.Text, Sig: hex.EncodeToString(ed25519.Sign(other, []byte(CertPrefix+sc.Text)))}
	if _, err := ParseCert(forged, now); err != ErrSignature {
		t.Fatalf("forged cert: %v", err)
	}
	if _, err := SignCert([]string{pcHex}, now, now.Add(500*24*time.Hour), owner); err == nil {
		t.Fatal("over-long cert accepted")
	}
	nonce := strings.Repeat("ab", 16)
	ss, err := SignSignal(c.Owner, "build.finished", strings.Repeat("c", 64), nonce, now, pc)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := VerifySignal(c, ss, now)
	if err != nil || sg.Event != "build.finished" || sg.From != pcHex {
		t.Fatalf("signal: %v", err)
	}
	if _, err := VerifySignal(c, ss, now.Add(2*time.Minute)); err != ErrStale {
		t.Fatalf("stale signal: %v", err)
	}
	so, _ := SignSignal(c.Owner, "build.finished", "", nonce, now, out)
	if _, err := VerifySignal(c, so, now); err != ErrNotMember {
		t.Fatalf("outsider signal: %v", err)
	}
	tampered := Signed{Text: strings.Replace(ss.Text, "build.finished", "door.unlock", 1), Sig: ss.Sig}
	if _, err := VerifySignal(c, tampered, now); err != ErrSignature {
		t.Fatalf("tampered signal: %v", err)
	}
	if _, err := SignSignal(c.Owner, "Build finished at 5pm!", "", nonce, now, pc); err == nil {
		t.Fatal("free-text event accepted")
	}
	ts, sig := PullProof("hp_0123456789abcdef", now, pc)
	if VerifyPull(pcHex, "hp_0123456789abcdef", ts, sig, now) != nil {
		t.Fatal("pull proof")
	}
	if VerifyPull(phoneHex, "hp_0123456789abcdef", ts, sig, now) == nil || VerifyPull(pcHex, "hp_fedcba9876543210", ts, sig, now) == nil {
		t.Fatal("pull proof for another node or provider accepted")
	}
}
