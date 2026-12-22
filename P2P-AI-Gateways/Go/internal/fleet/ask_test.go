package fleet

// ask_test.go — tests for the signed fleet ask (SHP-N6, ask.go): a good ask verifies; every changed field, a wrong
// domain, a stale or future time and malformed input are refused; an op signature is not an ask and the reverse.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func testAsk(t *testing.T, now time.Time) (Ask, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return SignAsk(Ask{V: Version, What: AskDispatch, Fleet: strings.Repeat("ab", 32), Model: "qwen2.5:7b", Label: "work",
		MinVRAMGB: 8, IssuedAt: now.Unix(), Nonce: strings.Repeat("0f", 16)}, priv), priv
}

func TestAskSignAndCheck(t *testing.T) {
	now := time.Unix(1797000000, 0)
	a, priv := testAsk(t, now)
	if err := a.Check(now); err != nil {
		t.Fatalf("good ask: %v", err)
	}
	if a.Signer != hex.EncodeToString(priv.Public().(ed25519.PublicKey)) {
		t.Fatal("signer is not the key's public half")
	}
	// The edges of the time window.
	for _, d := range []time.Duration{-AskWindow, AskWindow} {
		if err := a.Check(now.Add(d)); err != nil {
			t.Fatalf("at the edge %v: %v", d, err)
		}
	}
	for _, d := range []time.Duration{-AskWindow - time.Second, AskWindow + time.Second, 24 * time.Hour, -24 * time.Hour} {
		if ErrCode(a.Check(now.Add(d))) != "bad_time" {
			t.Fatalf("outside the window (%v) accepted", d)
		}
	}
	// Every signed field is covered: changing any one breaks the signature.
	for name, mod := range map[string]func(*Ask){
		"fleet":  func(x *Ask) { x.Fleet = strings.Repeat("cd", 32) },
		"model":  func(x *Ask) { x.Model = "qwen2.5:14b" },
		"label":  func(x *Ask) { x.Label = "home" },
		"vram":   func(x *Ask) { x.MinVRAMGB = 0 },
		"time":   func(x *Ask) { x.IssuedAt++ },
		"nonce":  func(x *Ask) { x.Nonce = strings.Repeat("1f", 16) },
		"signer": func(x *Ask) { x.Signer = strings.Repeat("ee", 32) },
	} {
		b := a
		mod(&b)
		if ErrCode(b.Check(now)) != "bad_signature" {
			t.Fatalf("%s changed: %v", name, b.Check(now))
		}
	}
}

func TestAskRefusesMalformedInput(t *testing.T) {
	now := time.Unix(1797000000, 0)
	a, priv := testAsk(t, now)
	for name, mod := range map[string]func(*Ask){
		"version":          func(x *Ask) { x.V = 2 },
		"question":         func(x *Ask) { x.What = "start" },
		"empty question":   func(x *Ask) { x.What = "" },
		"short fleet":      func(x *Ask) { x.Fleet = "ab" },
		"upper-case fleet": func(x *Ask) { x.Fleet = strings.Repeat("AB", 32) },
		"short nonce":      func(x *Ask) { x.Nonce = "00" },
		"no nonce":         func(x *Ask) { x.Nonce = "" },
		"label":            func(x *Ask) { x.Label = "admin" },
		"model with space": func(x *Ask) { x.Model = "a b" },
		"model with NUL":   func(x *Ask) { x.Model = "a\x00b" },
		"model with quote": func(x *Ask) { x.Model = `a"b` },
		"model traversal":  func(x *Ask) { x.Model = "../../x\n" },
		"model too long":   func(x *Ask) { x.Model = strings.Repeat("m", 129) },
		"negative vram":    func(x *Ask) { x.MinVRAMGB = -1 },
		"huge vram":        func(x *Ask) { x.MinVRAMGB = MaxAskVRAMGB + 1 },
	} {
		b := a
		mod(&b)
		b = SignAsk(b, priv) // a valid signature must not rescue a malformed ask
		if err := b.Check(now); err == nil || ErrCode(err) == "bad_signature" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, mod := range map[string]func(*Ask){
		"empty sig":   func(x *Ask) { x.Sig = "" },
		"short sig":   func(x *Ask) { x.Sig = "00" },
		"not hex sig": func(x *Ask) { x.Sig = strings.Repeat("zz", 64) },
		"bad signer":  func(x *Ask) { x.Signer = "xyz" },
	} {
		b := a
		mod(&b)
		if ErrCode(b.Check(now)) != "bad_format" {
			t.Fatalf("%s: %v", name, b.Check(now))
		}
	}
	if err := (Ask{}).Check(now); err == nil {
		t.Fatal("the zero ask was accepted")
	}
}

// An op signature can never be used as an ask and an ask signature never as an op: the signed bytes start with
// different domains (CWE-347).
func TestAskDomainIsSeparate(t *testing.T) {
	now := time.Unix(1797000000, 0)
	a, priv := testAsk(t, now)
	if AskDomain == Domain || !strings.HasPrefix(string(a.SignedBytes()), AskDomain+"\x00") {
		t.Fatal("the ask must be signed under its own domain")
	}
	pub := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	op := Sign(Op{V: Version, Kind: KindAdd, Device: pub, IssuedAt: now.Unix(), Prev: zeroHash}, priv)
	b := a
	b.Sig = op.Sig
	if ErrCode(b.Check(now)) != "bad_signature" {
		t.Fatal("an op signature was accepted as an ask")
	}
	op.Sig = a.Sig
	if ErrCode(op.CheckForm(now)) != "bad_signature" {
		t.Fatal("an ask signature was accepted as an op")
	}
	// Fields are joined by 0x00 and none may hold one, so two different asks never sign the same bytes.
	x, y := a, a
	x.Model, x.Label = "ab", ""
	y.Model, y.Label = "a", "b"
	if string(x.SignedBytes()) == string(y.SignedBytes()) {
		t.Fatal("field boundaries are ambiguous")
	}
}

func FuzzAskCheck(f *testing.F) {
	f.Add("dispatch", strings.Repeat("ab", 32), "m:1", "work", 8, int64(1797000000), strings.Repeat("0f", 16), strings.Repeat("00", 64))
	f.Add("", "", "\x00", "x", -1, int64(0), "", "")
	f.Fuzz(func(t *testing.T, what, fl, model, label string, vram int, at int64, nonce, sig string) {
		a := Ask{V: Version, What: what, Fleet: fl, Signer: strings.Repeat("11", 32), Model: model, Label: label,
			MinVRAMGB: vram, IssuedAt: at, Nonce: nonce, Sig: sig}
		if a.Check(time.Unix(1797000000, 0)) == nil {
			t.Fatal("an ask with a made-up signature verified")
		}
	})
}
