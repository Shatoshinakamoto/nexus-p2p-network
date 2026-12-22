// host_test.go: `p2pbench host-card` refuses bad input and writes a bundle its node accepts (host.go).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

func TestHostCardCommand(t *testing.T) {
	const peer = "00112233445566778899aabbccddeeff00112233"
	dir := t.TempDir()
	_, key, _ := ed25519.GenerateKey(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	o := map[string]any{"format": sharepkg.BenchResultFormat, "model_cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
		"model_name": "org/good", "benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64),
		"config": map[string]any{}, "value_micro": int64(500000), "n_items": int64(2), "hardware": "cpu-test",
		"created_at": time.Now().UTC().Format("2006-01-02T15:04:05Z")}
	p, _ := sharepkg.Canonical(o)
	o["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, p))}
	rec, _ := sharepkg.Canonical(o)
	kf, rf, out := filepath.Join(dir, "k.pk8"), filepath.Join(dir, "r.json"), filepath.Join(dir, "b.json")
	junk := filepath.Join(dir, "junk.json")
	for f, b := range map[string][]byte{kf: der, rf: rec, junk: []byte("{}")} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := func(model, node, result, days string) []string {
		return []string{"--model", model, "--node-id", node, "--key", kf, "--result", result, "--valid-days", days, "--out", out}
	}
	for name, c := range map[string]struct {
		a    []string
		code int
	}{"nothing": {nil, 2}, "days": {args("m", peer, rf, "31"), 2}, "result": {args("m", peer, junk, "1"), 1}, "folder": {args("m", peer, dir, "1"), 1},
		"node": {args("m", "me", rf, "1"), 1}, "tag": {args("a b", peer, rf, "1"), 1}} {
		var so, se bytes.Buffer
		if got := hostCardCmd(c.a, &so, &se); got != c.code || so.Len() != 0 {
			t.Errorf("%s: exit %d, want %d (%s)", name, got, c.code, se.String())
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused call wrote a file")
	}
	for range 2 { // the second run replaces the first file
		var so, se bytes.Buffer
		if got := hostCardCmd(args("m", peer, rf, "1"), &so, &se); got != 0 {
			t.Fatalf("exit %d: %s", got, se.String())
		}
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	h, err := sharepkg.ParseHostBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Verify(peer, sharepkg.Policy{}); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".p2pbench-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
