// bench_host_cards_test.go: the owner's score bundles are sent only for this node, the configured tag and served
// models; changed files are picked up without a restart; bad files are never sent (bench_host_cards.go).
package node

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// scoreBundle is a bundle for tag on node peer with one signed result (fixed test key, not a secret).
func scoreBundle(t *testing.T, tag, peer string, life time.Duration) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("A", 32)))
	now := time.Now().UTC()
	o := map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
		"model_name": "org/good", "benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64),
		"config": map[string]any{"seed": int64(1)}, "value_micro": int64(500000), "n_items": int64(2), "hardware": "cpu-test",
		"created_at": now.Add(-time.Minute).Format("2006-01-02T15:04:05Z"), "item_scores_micro": []any{int64(0), int64(1000000)}}
	p, _ := sharepkg.Canonical(o)
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	rec, _ := sharepkg.Canonical(o)
	b, err := sharepkg.MakeHostBundle([][]byte{rec}, tag, peer, key, now, life)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBenchHostCards(t *testing.T) {
	const peer = "00112233445566778899aabbccddeeff00112233"
	dir := t.TempDir()
	put := func(name string, b []byte, at time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t0 := time.Now().Add(-time.Hour)
	good := put("m.json", scoreBundle(t, "m:1", peer, time.Hour), t0)
	c, err := NewBenchHostCards(map[string]string{"m:1": good, "stolen": put("s.json", scoreBundle(t, "stolen", strings.Repeat("a", 40), time.Hour), t0),
		"swapped": put("w.json", scoreBundle(t, "m:1", peer, time.Hour), t0), "junk": put("j.json", []byte("{"), t0),
		"later": filepath.Join(dir, "later.json"), "folder": dir}, peer)
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"m:1", "stolen", "swapped", "junk", "later", "folder"}
	now := time.Now()
	if w := c.wire(all, now); len(w) != 1 || w[0]["model"] != "m:1" || len(w[0]["results"].([]string)) != 1 {
		t.Fatalf("wire %v", w)
	}
	if c.wire([]string{"other"}, now) != nil {
		t.Fatal("sent for a model the node does not report")
	}
	if c.wire(all, now.Add(2*time.Hour)) != nil {
		t.Fatal("an expired card was sent")
	}
	// Nothing changed; and a change is not looked for before a minute has passed.
	put("later.json", scoreBundle(t, "later", peer, time.Hour), t0)
	if c.refresh(now.Add(time.Second)) {
		t.Fatal("looked again too early")
	}
	if !c.refresh(now.Add(2*time.Minute)) || len(c.wire(all, now)) != 2 {
		t.Fatal("a file that appeared later was not picked up")
	}
	if c.refresh(now.Add(4 * time.Minute)) {
		t.Fatal("reported a change without one")
	}
	// A failed send must be retried.
	c.forget()
	if !c.refresh(now.Add(6 * time.Minute)) {
		t.Fatal("no retry after a failed send")
	}
	// A file that goes bad or away is taken back.
	put("m.json", []byte("{}"), t0.Add(time.Minute))
	os.Remove(filepath.Join(dir, "later.json"))
	if !c.refresh(now.Add(8*time.Minute)) || c.wire(all, now) != nil {
		t.Fatal("a removed or broken file is still sent")
	}
	for name, bad := range map[string]map[string]string{"tag": {"a b": good}, "path": {"m": ""},
		"many": {"a": "x", "b": "x", "c": "x", "d": "x", "e": "x", "f": "x", "g": "x", "h": "x", "i": "x"}} {
		if _, err := NewBenchHostCards(bad, peer); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var off *BenchHostCards
	if off.refresh(now) || off.wire(all, now) != nil {
		t.Fatal("off is not off")
	}
}

func TestCapabilitiesCarryBenchHosts(t *testing.T) {
	_, _, n := setup(t)
	if _, ok := n.Capabilities()["bench_hosts"]; ok {
		t.Fatal("sent without the setting")
	}
	p := filepath.Join(t.TempDir(), "b.json")
	if err := os.WriteFile(p, scoreBundle(t, "llama3.2:1b", n.Ident.PeerID, time.Hour), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if n.benchCards, err = NewBenchHostCards(map[string]string{"llama3.2:1b": p}, n.Ident.PeerID); err != nil {
		t.Fatal(err)
	}
	if l, _ := n.Capabilities()["bench_hosts"].([]map[string]any); len(l) != 1 {
		t.Fatalf("bench_hosts %v", n.Capabilities()["bench_hosts"])
	}
}
