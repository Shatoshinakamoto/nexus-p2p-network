package gateway

// bench_log_test.go -- NBS-19 GET /v1/bench/log: admin only (AC-6), paged, lines byte-identical to the signed file so
// an off-site replica can check every chain link and signature itself (NIST AU-9, AU-10), bad paging refused (CWE-20).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBenchLogPagesForReplica(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchFileCfg(dir))
	sub, prov := e.userKey(-1), e.userKey(-1)
	benchSubmit(t, e, sub, "gsm8k", 2)
	benchSubmit(t, e, sub, "ifeval", 1)
	benchClaim(t, e, prov)
	if r := e.call("GET", "/v1/bench/log", sub, nil); r.status != 403 {
		t.Fatalf("non-admin read the log: %d", r.status)
	}
	for _, q := range []string{"?from=0", "?from=x", "?limit=1001", "?limit=0"} {
		if r := e.call("GET", "/v1/bench/log"+q, adminKey, nil); r.status != 400 {
			t.Fatalf("%s: %d", q, r.status)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "bench-queue.jsonl"))
	file := strings.Split(strings.TrimSpace(string(raw)), "\n")
	// Page through two lines at a time and check what a replica checks.
	var got []string
	var pub ed25519.PublicKey
	for from := 1; ; from += 2 {
		r := e.call("GET", "/v1/bench/log?limit=2&from="+itoa(from), adminKey, nil)
		if r.status != 200 {
			t.Fatalf("page %d: %d %s", from, r.status, r.text)
		}
		if int(r.json["head"].(float64)) != len(file) || r.json["domain"] != "NEXUS-BENCH-QUEUE-LOG-v1" {
			t.Fatalf("head/domain: %s", r.text)
		}
		k, _ := hex.DecodeString(r.json["public_key"].(string))
		pub = ed25519.PublicKey(k)
		ls := r.json["lines"].([]any)
		if len(ls) == 0 {
			break
		}
		for _, l := range ls {
			got = append(got, l.(string))
		}
	}
	// Writes a cross-language vector for the master's replica tests (the private master repository, bench_replica.test.ts) when asked.
	if out := os.Getenv("NBS_BENCH_LOG_VECTOR"); out != "" {
		v, _ := json.MarshalIndent(Map{"public_key": hex.EncodeToString(pub), "lines": got}, "", " ")
		if err := os.WriteFile(out, v, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(got, "\n") != strings.Join(file, "\n") {
		t.Fatal("served lines differ from the signed file")
	}
	prev := strings.Repeat("0", 64)
	for i, l := range got {
		var m map[string]any
		_ = json.Unmarshal([]byte(l), &m)
		if m["prev"] != prev || int(m["n"].(float64)) != i+1 {
			t.Fatalf("line %d chain", i+1)
		}
		sig, _ := hex.DecodeString(m["sig"].(string))
		body := strings.Replace(l, `"sig":"`+m["sig"].(string)+`"`, `"sig":""`, 1)
		if !ed25519.Verify(pub, []byte("NEXUS-BENCH-QUEUE-LOG-v1\x00"+body), sig) {
			t.Fatalf("line %d signature (text form a replica uses)", i+1)
		}
		h := sha256.Sum256([]byte(l))
		prev = hex.EncodeToString(h[:])
	}
}

func TestBenchLogNeedsFile(t *testing.T) {
	e := setup(t, benchOnCfg)
	if r := e.call("GET", "/v1/bench/log", adminKey, nil); r.status != 409 {
		t.Fatalf("memory-only queue: %d %s", r.status, r.text)
	}
}
