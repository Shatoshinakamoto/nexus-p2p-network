// Tests for embodiedwitness: hostile criteria are refused, statements round-trip, tampering breaks the signature,
// and the canonical bytes are pinned so other languages can match them.
package embodiedwitness

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func good() Statement {
	return Statement{Task: "ht_0123456789abcdef", Receipt: strings.Repeat("a", 64), Verdict: Confirmed,
		Criterion: Criterion{Kind: KindPageContains, URL: "https://example.org/status", Value: "Order <saved> & \"ok\""}}
}

func TestCriterionRefusesHostile(t *testing.T) {
	bad := []Criterion{
		{Kind: KindURLSHA256, URL: "http://example.org/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://127.0.0.1/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://[::1]/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://localhost/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://printer.local/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://intranet/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://user:pw@example.org/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://example.org:8443/x", Value: strings.Repeat("a", 64)},
		{Kind: KindURLSHA256, URL: "https://example.org/x", Value: "abc"},
		{Kind: KindPageContains, URL: "https://example.org/x", Value: ""},
		{Kind: KindPageContains, URL: "https://example.org/x", Value: "line\nbreak"},
		{Kind: KindPageContains, URL: "https://example.org/x", Value: strings.Repeat("x", 201)},
		{Kind: "screen_state", URL: "https://example.org/x", Value: "x"},
	}
	for i, c := range bad {
		if c.Check() == nil {
			t.Fatalf("case %d accepted: %+v", i, c)
		}
	}
	if err := good().Criterion.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestSignVerifyAndTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	s := good()
	sig, err := Sign(s, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(s, hex.EncodeToString(pub), sig); err != nil {
		t.Fatal(err)
	}
	s2 := s
	s2.Verdict = Rejected
	if Verify(s2, hex.EncodeToString(pub), sig) != ErrSignature {
		t.Fatal("verdict flip not caught")
	}
	s3 := s
	s3.Receipt = strings.Repeat("b", 64)
	if Verify(s3, hex.EncodeToString(pub), sig) != ErrSignature {
		t.Fatal("receipt swap not caught")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if Verify(s, hex.EncodeToString(other), sig) != ErrSignature {
		t.Fatal("wrong key not caught")
	}
}

func TestCanonicalPinned(t *testing.T) {
	c, err := good().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"criterion":{"kind":"page_contains","url":"https://example.org/status","value":"Order \u003csaved\u003e \u0026 \"ok\""},"receipt":"` +
		strings.Repeat("a", 64) + `","task":"ht_0123456789abcdef","verdict":"confirmed"}`
	if string(c) != want {
		t.Fatalf("canonical changed:\n%s\n%s", c, want)
	}
}

func TestRehearsal(t *testing.T) {
	if (Rehearsal{Sim: "mujoco", Run: strings.Repeat("c", 64), Result: "pass"}).Check() != nil {
		t.Fatal("good rehearsal refused")
	}
	for _, r := range []Rehearsal{{Sim: "", Run: strings.Repeat("c", 64), Result: "pass"}, {Sim: "Mu Joco", Run: strings.Repeat("c", 64), Result: "pass"},
		{Sim: "mujoco", Run: "x", Result: "pass"}, {Sim: "mujoco", Run: strings.Repeat("c", 64), Result: "ok"}} {
		if r.Check() == nil {
			t.Fatalf("bad rehearsal accepted: %+v", r)
		}
	}
	if !IsPhysical("robot.move") || IsPhysical("desktop.app") {
		t.Fatal("physical list wrong")
	}
}
