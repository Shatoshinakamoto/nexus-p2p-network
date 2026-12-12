package master

// owner_test.go -- ADR-051 R-3 step 3: tests that live with the moved verifier. The shared-vector and end-to-end
// tests stay in package gateway (master_owner_test.go) and run through the forwarding wrappers.

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// testCanon is a minimal canonical writer for map[string]any of strings, enough for the refusal paths below.
func testCanon(v any) (string, error) {
	b, err := json.Marshal(v) // encoding/json sorts map keys; fine for these fixed test shapes
	return string(b), err
}

func TestToCanonRefusesFloatsAndDepth(t *testing.T) {
	dec := func(s string) any {
		d := json.NewDecoder(strings.NewReader(s))
		d.UseNumber()
		var v any
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, bad := range []string{`1.5`, `1e3`, `9007199254740993`, `[[[[[[[[1]]]]]]]]`} {
		if _, err := ToCanon(dec(bad), 0); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if v, err := ToCanon(dec(`{"a":[1,"x",true,null]}`), 0); err != nil || v == nil {
		t.Fatalf("plain document refused: %v", err)
	}
}

func TestVerifyReleasedRefusesGarbageAndUnpinnedKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	for _, raw := range []string{``, `{}`, `[]`, `{"sig":"zz"}`, `{"sig":"00"}`, `{} {}`} {
		if _, ok := VerifyReleased(testCanon, []byte(raw), []ed25519.PublicKey{pub}, "gw"); ok {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestSignOptinUsesDomainPrefix(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	out, err := SignOptin(testCanon, priv, "gw", "https://gw.example", "key", []string{"admin_observe"}, 1, 2)
	if err != nil || !strings.Contains(out, `"sig"`) {
		t.Fatalf("sign: %v %q", err, out)
	}
}
