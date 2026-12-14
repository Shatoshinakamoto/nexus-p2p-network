// v2_test.go — tests of format v2 (v2.go): the Rust-written vector verifies (head, Merkle, app fingerprints,
// consent signature), v1 heads with v2 fields are refused, recipe value guard, consent rules, strict keys.
package embodiedpack

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func loadV2(t *testing.T) *Verified {
	t.Helper()
	raw, err := os.ReadFile("testdata/pack-v2-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := Parse(raw, 0, time.UnixMilli(1796000000000))
	if err != nil {
		t.Fatalf("v2 vector must verify: %v", err)
	}
	return v
}

func TestV2VectorVerifies(t *testing.T) {
	v := loadV2(t)
	if v.Head.Format != FormatV2 || len(v.Head.AppFPs) != 2 || v.Head.AppFPs[1].Kind != "package-id" {
		t.Fatalf("head: %+v", v.Head)
	}
	c, err := CheckContent(v, time.UnixMilli(1796000000000))
	if err != nil {
		t.Fatalf("content: %v", err)
	}
	if c != (Counts{Recipes: 1, Sounds: 1, Vocal: 1}) {
		t.Fatalf("counts %+v", c)
	}
	rs, _ := Recipes(v)
	if len(rs) != 1 || rs[0].Name != "renew-library-card" || !rs[0].Steps[2].Checkpoint {
		t.Fatalf("recipes %+v", rs)
	}
	// The consent in the vector expires in 2100; at that time it no longer counts.
	if _, err := CheckContent(v, time.UnixMilli(4102444800001)); err != ErrConsentExpired {
		t.Fatalf("expired consent: %v", err)
	}
}

func TestV2SegmentsOnV1Refused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now().UnixMilli()
	if _, err := Sign(priv, now, []string{"forms"}, map[string]string{"recipes": `{"recipes":[]}`}); err == nil {
		t.Fatal("v1 pack with a recipes segment must be refused")
	}
	fps := []AppFP{{App: "forms", VersionLabel: "3.1", Kind: "package-id", Value: "org.example.forms"}}
	if _, err := SignV2(priv, now, []string{"forms"}, fps, map[string]string{"recipes": `{"recipes":[]}`}); err != nil {
		t.Fatalf("v2: %v", err)
	}
	for _, bad := range [][]AppFP{
		{{App: "other", VersionLabel: "1", Kind: "package-id", Value: "x"}},
		{{App: "forms", VersionLabel: "1", Kind: "sha256-main-binary", Value: "abc"}},
		{{App: "forms", VersionLabel: "1", Kind: "md5", Value: "x"}},
		{{App: "forms", VersionLabel: "", Kind: "package-id", Value: "x"}},
		{{App: "forms", VersionLabel: "1", Kind: "package-id", Value: "x"}, {App: "forms", VersionLabel: "2", Kind: "package-id", Value: "y"}},
	} {
		if _, err := SignV2(priv, now, []string{"forms"}, bad, map[string]string{"skills": `{"skills":[]}`}); err == nil {
			t.Fatalf("bad fingerprint accepted: %+v", bad)
		}
	}
}

func TestNoValues(t *testing.T) {
	for _, s := range []string{"Open the renewal form", "Fill {vault:address.home.street}", "Step 3 of 12", "Page 1 of 2, year 2024"} {
		if !NoValues(s) {
			t.Fatalf("refused %q", s)
		}
	}
	for _, s := range []string{"mail me at a@b.org", "card 4111 1111 1111 1111", "call 555-123-456", "id 12.34.56",
		"vault:x without braces", "{vault:Bad Name}", "{vault:ok", "", "line\nbreak"} {
		if NoValues(s) {
			t.Fatalf("accepted %q", s)
		}
	}
}

func signedPack(t *testing.T, segs map[string]string) *Verified {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	raw, err := SignV2(priv, time.Now().UnixMilli(), []string{"forms"}, nil, segs)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Parse(raw, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestContentRules(t *testing.T) {
	now := time.Now()
	cases := map[string]error{
		`{"recipes":[{"name":"r","title":"T","doc_kinds":[],"steps":[{"text":"call 0123456789","needs":[],"checkpoint":false}],"contributors":3}]}`:  ErrRecipeValues,
		`{"recipes":[{"name":"r","title":"T","doc_kinds":[],"steps":[{"text":"ok","needs":["passport"],"checkpoint":false}],"contributors":3}]}`:     ErrRecipeValues,
		`{"recipes":[{"name":"r","title":"T","doc_kinds":[],"steps":[],"contributors":3}]}`:                                                          ErrBad,
		`{"recipes":[{"name":"r","title":"T","app":"excel","doc_kinds":[],"steps":[{"text":"ok","needs":[],"checkpoint":false}],"contributors":3}]}`: ErrBad,
		`{"recipes":[{"name":"r","title":"T","doc_kinds":[],"steps":[{"text":"ok","needs":[],"checkpoint":false}],"contributors":0}]}`:               ErrBad,
		`{"recipes":[{"name":"r","title":"T","doc_kinds":[],"steps":[{"text":"ok","needs":[],"checkpoint":false}],"contributors":2,"extra":1}]}`:     ErrBad,
		`{"Recipes":[]}`:              ErrBad,
		`{"recipes":[],"recipes":[]}`: ErrBad,
		`{"events":[{"label":"chime","masks":[1],"voice_derived":true}]}`: ErrNeedsConsent,
	}
	for seg, want := range cases {
		name := "recipes"
		if strings.HasPrefix(seg, `{"events"`) {
			name = "sounds"
		}
		if _, err := CheckContent(signedPack(t, map[string]string{name: seg}), now); err != want {
			t.Fatalf("%s: want %v got %v", seg, want, err)
		}
	}
}

func TestConsentRules(t *testing.T) {
	now := time.Now()
	pub, priv, _ := ed25519.GenerateKey(nil)
	mk := func(uses []string, exp int64, signer ed25519.PrivateKey) string {
		c := Consent{Kind: consentKind, VoiceID: "spk", Speaker: "S <x> & \"y\"", GrantedTo: "test", Uses: uses, ExpiresMS: exp, PublicKey: hex.EncodeToString(pub)}
		sig := hex.EncodeToString(ed25519.Sign(signer, c.SigningBytes()))
		return compact(VocalSegment{Gestures: []VocalItem{{Program: GestureProgram{Name: "hum", DurationMS: 600, SampleRate: 22050,
			F0StartHz: 220, F0EndHz: 180, AmHz: 6, NoiseMix: 0.3, Gain: 0.5}, VoiceDerived: true, Consent: &SignedConsent{Consent: c, Signature: sig}}}})
	}
	_, other, _ := ed25519.GenerateKey(nil)
	future := now.Add(time.Hour).UnixMilli()
	if _, err := CheckContent(signedPack(t, map[string]string{"vocal": mk([]string{"share"}, future, priv)}), now); err != nil {
		t.Fatalf("good consent: %v", err)
	}
	if _, err := CheckContent(signedPack(t, map[string]string{"vocal": mk([]string{"singing"}, future, priv)}), now); err != ErrConsentShare {
		t.Fatalf("no share use: %v", err)
	}
	if _, err := CheckContent(signedPack(t, map[string]string{"vocal": mk([]string{"share"}, now.Add(-time.Hour).UnixMilli(), priv)}), now); err != ErrConsentExpired {
		t.Fatalf("expired: %v", err)
	}
	if _, err := CheckContent(signedPack(t, map[string]string{"vocal": mk([]string{"share"}, future, other)}), now); err != ErrConsentSig {
		t.Fatalf("wrong signer: %v", err)
	}
	if _, err := CheckContent(signedPack(t, map[string]string{"vocal": mk([]string{"share", "steal"}, future, priv)}), now); err != ErrBad {
		t.Fatalf("unknown use: %v", err)
	}
}
