// executor_test.go — tests of the executor score helper (executor.go, ENW-22).
// Covers: a bundle made for this hands node id is accepted and signed with the node key; a bundle made for
// another node id is refused before the node signs anything (CWE-345); bad seeds, oversized and malformed
// bundles are refused with fixed words (CWE-20, CWE-400); HandsNodeID refuses anything but a 64-hex key.
package embodiedhands

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// testRecord is a signed gsm8k result record by key (a fixed test key, not a secret).
func testRecord(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	o := map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
		"model_name": "org/good", "benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64),
		"config": map[string]any{}, "value_micro": int64(500000), "n_items": int64(2), "hardware": "cpu-test",
		"created_at": time.Now().UTC().Format("2006-01-02T15:04:05Z")}
	p, err := sharepkg.Canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	rec, err := sharepkg.Canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestNewExecutorScore(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	node := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	bench := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	id := HandsNodeID(node)
	if len(id) != 40 || HandsNodeID("zz") != "" || HandsNodeID(node[:62]) != "" {
		t.Fatalf("node id: %q", id)
	}
	rec := testRecord(t, bench)
	bundle, err := sharepkg.MakeHostBundle([][]byte{rec}, "qwen2.5-coder:3b", id, bench, time.Now(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	x, err := NewExecutorScore(bundle, seed)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := hex.DecodeString(x.NodeSig)
	pub, _ := hex.DecodeString(node)
	if x.Model != "qwen2.5-coder:3b" || len(x.Results) != 1 ||
		!ed25519.Verify(pub, ExecutorSigText(node, x.Model, sharepkg.CIDOf([]byte(x.Card))), sig) {
		t.Fatalf("score not signed for this node: %+v", x)
	}
	// A bundle made for another node id: this node must not vouch for it.
	other := bytes.Repeat([]byte{8}, ed25519.SeedSize)
	if _, err := NewExecutorScore(bundle, other); err == nil || err.Error() != "bad_proof" {
		t.Fatalf("foreign bundle: %v", err)
	}
	for name, c := range map[string]struct {
		b    []byte
		seed []byte
		want string
	}{"seed": {bundle, seed[:8], "bad_seed"}, "junk": {[]byte(`{"format":"x"}`), seed, "bad_format"},
		"big": {bytes.Repeat([]byte{' '}, 2*MaxExecutorBundleBytes+1), seed, "too_big"}} {
		if _, err := NewExecutorScore(c.b, c.seed); err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %s", name, err, c.want)
		}
	}
}
