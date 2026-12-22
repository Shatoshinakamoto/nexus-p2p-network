// hostbundle_test.go: bundles made here verify for their node and tag only; stolen, altered, mixed and oversized ones
// are refused (CWE-345, CWE-347, CWE-400). Keys are fixed test seeds, not secrets.
package sharepkg

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	bundleCID  = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	bundlePeer = "00112233445566778899aabbccddeeff00112233"
)

func bundleKey(c string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(c, 32)))
}

// bundleRecord is a signed 4-item result; change edits it before signing.
func bundleRecord(t *testing.T, key ed25519.PrivateKey, bench, at string, value int64, change func(map[string]any)) []byte {
	t.Helper()
	o := map[string]any{"format": BenchResultFormat, "model_cid": bundleCID, "model_name": "org/good", "benchmark": bench,
		"benchmark_version": "1", "data_sha256": strings.Repeat("d", 64), "config": map[string]any{"seed": int64(1)},
		"value_micro": value, "n_items": int64(4), "hardware": "cpu-test", "created_at": at,
		"item_scores_micro": []any{value, value, value, value}}
	if change != nil {
		change(o)
	}
	p, err := Canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		"signature": hex.EncodeToString(ed25519.Sign(key, p))}
	b, err := Canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHostBundle(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	k := bundleKey("A")
	old := bundleRecord(t, k, "gsm8k", "2026-12-22T08:00:00Z", 900000, nil)
	newer := bundleRecord(t, k, "gsm8k", "2026-12-22T08:30:00Z", 400000, nil)
	other := bundleRecord(t, k, "mmlu-pro", "2026-12-22T08:00:00Z", 500000, nil)
	raw, err := MakeHostBundle([][]byte{old, newer, other}, "m:1", bundlePeer, k, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseHostBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	card, res, err := h.Verify(bundlePeer, Policy{})
	if err != nil || len(res) != 2 || len(card.Results) != 2 {
		t.Fatalf("%v %d", err, len(res))
	}
	// The newest gsm8k run counts, not the better older one.
	met, err := CheckHost(card, res, MinScore{Benchmark: "gsm8k", LimitMicro: 1, MinItems: 1, MaxAgeSecs: 86400}, now.Unix())
	if err != nil || met.ValueMicro != 400000 {
		t.Fatalf("%+v %v", met, err)
	}

	refuse := func(name, want string, change func(*HostBundle), peer string) {
		t.Helper()
		c := *h
		c.Results = append([]string{}, h.Results...)
		change(&c)
		if _, _, err := c.Verify(peer, Policy{}); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", name, err, want)
		}
	}
	none := func(*HostBundle) {}
	refuse("another node", "bad_proof", none, strings.Repeat("a", 40))
	refuse("bad peer", "bad_peer", none, "x\ny")
	refuse("another tag", "bad_proof", func(c *HostBundle) { c.Model = "m:2" }, bundlePeer)
	refuse("tag with a line break", "bad_model", func(c *HostBundle) { c.Model = "m\n1" }, bundlePeer)
	refuse("no proof", "bad_proof", func(c *HostBundle) { c.Proof = "" }, bundlePeer)
	refuse("edited result", "bad_signature", func(c *HostBundle) { c.Results[0] = strings.Replace(c.Results[0], "cpu-test", "gpu-test", 1) }, bundlePeer)
	refuse("too many", "too_many_results", func(c *HostBundle) { c.Results = make([]string, MaxHostBundleResults+1) }, bundlePeer)
	refuse("too big", "too_big", func(c *HostBundle) { c.Results[0] = strings.Repeat("x", MaxHostBundleBytes) }, bundlePeer)

	for _, bad := range []string{"", "{}", `{"format":"x"}`, string(raw) + "{}", strings.Replace(string(raw), `"model"`, `"extra":1,"model"`, 1)} {
		if _, err := ParseHostBundle([]byte(bad)); err == nil {
			t.Errorf("parsed %.40q", bad)
		}
	}

	at := "2026-12-22T08:00:00Z"
	var many [][]byte
	n := 0
	for id := range benchLowerIsBetter() { // one record more than a bundle may hold
		if n++; n > MaxHostBundleResults+1 {
			break
		}
		many = append(many, bundleRecord(t, k, id, at, 1, nil))
	}
	for name, c := range map[string]struct {
		recs [][]byte
		tag  string
		life time.Duration
		want string
	}{
		"none":          {nil, "m", time.Hour, "no_results"},
		"foreign":       {[][]byte{bundleRecord(t, bundleKey("B"), "gsm8k", at, 1, nil)}, "m", time.Hour, "foreign_result"},
		"two models":    {[][]byte{old, bundleRecord(t, k, "gsm8k", at, 1, func(o map[string]any) { o["model_cid"] = strings.Replace(bundleCID, "ku", "ka", 1) })}, "m", time.Hour, "mixed_results"},
		"two hardwares": {[][]byte{old, bundleRecord(t, k, "gsm8k", at, 1, func(o map[string]any) { o["hardware"] = "gpu" })}, "m", time.Hour, "mixed_results"},
		"too many":      {many, "m", time.Hour, "too_many_results"},
		"bad tag":       {[][]byte{old}, "m m", time.Hour, "bad_model"},
		"too long":      {[][]byte{old}, "m", 31 * 24 * time.Hour, "bad_validity"},
	} {
		if _, err := MakeHostBundle(c.recs, c.tag, bundlePeer, k, now, c.life); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
}

// FuzzHostBundle: any bytes give an answer, never a panic (CWE-20).
func FuzzHostBundle(f *testing.F) {
	f.Add([]byte(fmt.Sprintf(`{"format":%q,"model":"m","card":"{}","results":[""],"proof":"%s"}`, HostBundleFormat, strings.Repeat("00", 64))))
	f.Fuzz(func(t *testing.T, b []byte) {
		if h, err := ParseHostBundle(b); err == nil {
			if _, _, err := h.Verify(bundlePeer, Policy{}); err == nil {
				t.Fatal("accepted a bundle nobody signed")
			}
			if _, err := json.Marshal(h); err != nil {
				t.Fatal(err)
			}
		}
	})
}
