package gateway

// bench_queue_test.go — tests for NBS-15 (bench_queue.go): off by default; strict bodies; idempotent submissions with
// a verifiable signed receipt; strict FIFO by order key; a key never gets its own job; only providers whose free
// resources cover a shard may claim it; an expired or released lease returns the shard to its ORIGINAL place; lease
// tokens are bound to the holder; owner-only views (CWE-639); per-key caps never reorder earlier jobs; the queue
// survives a restart (signed, hash-chained file) and an edited, reordered or truncated-in-the-middle file fails closed.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const benchCID = "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa"

// benchOnCfg turns the queue on with first-come assignment: the NBS-15 order tests below need a fixed provider;
// random assignment (NBS-16) has its own tests in bench_sched_test.go.
func benchOnCfg(c *Config) {
	c.Fabric = defaultFabric()
	c.Fabric.Bench = "on"
	c.Fabric.BenchAssign = "fifo"
}

func benchFileCfg(dir string) func(*Config) {
	return func(c *Config) {
		benchOnCfg(c)
		c.Fabric.BenchQueueFile = filepath.Join(dir, "bench-queue.jsonl")
		c.Fabric.BenchKeyFile = filepath.Join(dir, "bench-key.hex")
	}
}

// restartBench ends the queue as a stop of the gateway does; the next use loads the file again.
func restartBench(e *env) {
	_ = e.gw.closeBenchBook()
	benchBooks.Delete(e.gw)
}

var benchCaps = Map{"caps": Map{"disk_mb": 100000, "ram_mb": 32000, "vram_mb": 0, "modalities": []string{"text"}}}

func benchSubmit(t *testing.T, e *env, key, suite string, shards int) Map {
	t.Helper()
	r := e.call("POST", "/v1/bench/jobs", key, Map{"model_cid": benchCID, "suite": suite, "shards": shards,
		"needs": Map{"disk_mb": 2000, "ram_mb": 4000, "modality": "text"}})
	if r.status != 201 {
		t.Fatalf("submit %s: %d %s", suite, r.status, r.text)
	}
	return r.json
}

func benchClaim(t *testing.T, e *env, key string) Map {
	t.Helper()
	r := e.call("POST", "/v1/bench/claim", key, benchCaps)
	if r.status != 200 {
		t.Fatalf("claim: %d %s", r.status, r.text)
	}
	return r.json
}

func leaseBody(l Map, extra Map) Map {
	m := Map{"job": l["job"], "shard": l["shard"], "lease_token": l["lease_token"]}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestBenchOffByDefaultAndStrictBodies(t *testing.T) {
	off := setup(t, nil)
	if r := off.call("GET", "/v1/bench/queue", off.userKey(-1), nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
	e := setup(t, benchOnCfg)
	if r := e.call("GET", "/v1/bench/queue", "", nil); r.status != 401 && r.status != 403 {
		t.Fatalf("no key: %d", r.status)
	}
	u := e.userKey(-1)
	good := func() Map {
		return Map{"model_cid": benchCID, "suite": "gsm8k", "needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}}
	}
	for name, mod := range map[string]func(Map){
		"unknown field":  func(m Map) { m["priority"] = 1 },
		"bad cid":        func(m Map) { m["model_cid"] = "../../etc/passwd" },
		"bad suite":      func(m Map) { m["suite"] = "GSM 8K" },
		"bad tier":       func(m Map) { m["tier"] = "vip" },
		"shards 0":       func(m Map) { m["shards"] = 0 },
		"shards 257":     func(m Map) { m["shards"] = 257 },
		"shards frac":    func(m Map) { m["shards"] = 1.5 },
		"items 0":        func(m Map) { m["items"] = 0 },
		"items huge":     func(m Map) { m["items"] = 1e12 },
		"items text":     func(m Map) { m["items"] = "500" },
		"no needs":       func(m Map) { delete(m, "needs") },
		"needs extra":    func(m Map) { m["needs"] = Map{"modality": "text", "gpu_vendor": "x"} },
		"bad modality":   func(m Map) { m["needs"] = Map{"modality": "smell"} },
		"negative disk":  func(m Map) { m["needs"] = Map{"modality": "text", "disk_mb": -1} },
		"bad request id": func(m Map) { m["request_id"] = "a b" },
	} {
		m := good()
		mod(m)
		if r := e.call("POST", "/v1/bench/jobs", u, m); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	if r := e.call("POST", "/v1/bench/claim", u, Map{"caps": Map{"modalities": []string{}}}); r.status != 400 {
		t.Fatalf("claim without modality: %d", r.status)
	}
}

// The operator's limit counts for all queue routes except those that take a result record: those have a limit of their own.
func TestBenchBodyLimits(t *testing.T) {
	e := setup(t, func(c *Config) { benchOnCfg(c); c.MaxBodyBytes = 4096 })
	u := e.userKey(-1)
	for _, c := range []struct {
		path, key string
		size      int
		tooLarge  bool
	}{
		{"/v1/bench/jobs", u, 4000, false},
		{"/v1/bench/jobs", u, 5000, true},
		{"/v1/bench/claim", u, 5000, true},
		{"/v1/bench/leases/submit", u, benchBodyMax - 100, false},
		{"/v1/bench/leases/submit", u, benchBodyMax, true},
		{"/v1/bench/calibrations", adminKey, benchBodyMax - 100, false},
		{"/v1/bench/calibrations", adminKey, benchBodyMax, true},
	} {
		if r := e.call("POST", c.path, c.key, Map{"result_b64": strings.Repeat("A", c.size)}); r.status < 400 || (r.status == 413) != c.tooLarge {
			t.Errorf("%s with %d bytes: %d %s", c.path, c.size, r.status, r.text)
		}
	}
	// SECURITY: of a body that is too large, no more than the limit comes into the gateway's memory (CWE-770).
	body := strings.NewReader(strings.Repeat("A", benchBodyMax))
	req, rec := httptest.NewRequest("POST", "/v1/bench/jobs", body), httptest.NewRecorder()
	req.Header.Set("Authorization", "Bearer "+u)
	e.gw.Handler().ServeHTTP(rec, req)
	if read := body.Size() - int64(body.Len()); rec.Code != 413 || read > 2*4096 {
		t.Errorf("a body of %d bytes: %d after %d bytes were read", body.Size(), rec.Code, read)
	}
}

func TestBenchIdempotentSignedReceiptsAndOwnerOnly(t *testing.T) {
	e := setup(t, benchOnCfg)
	a, other := e.userKey(-1), e.userKey(-1)
	j := benchSubmit(t, e, a, "gsm8k", 2)
	// The same request again returns the same job (200), not a second one.
	r := e.call("POST", "/v1/bench/jobs", a, Map{"model_cid": benchCID, "suite": "gsm8k", "shards": 2,
		"needs": Map{"disk_mb": 2000, "ram_mb": 4000, "modality": "text"}})
	if r.status != 200 || r.json["id"] != j["id"] || r.json["seq"] != j["seq"] {
		t.Fatalf("retry: %d %s", r.status, r.text)
	}
	rc := j["receipt"].(Map)
	pub, _ := hex.DecodeString(rc["public_key"].(string))
	seq, at := int64(j["seq"].(float64)), int64(j["order_at"].(float64))
	if !VerifyBenchReceipt(ed25519.PublicKey(pub), rc["gateway_id"].(string), j["id"].(string), rc["key_id"].(string),
		benchCID, "gsm8k", "quick", 2, at, seq, rc["signature"].(string)) {
		t.Fatal("receipt does not verify")
	}
	if VerifyBenchReceipt(ed25519.PublicKey(pub), rc["gateway_id"].(string), j["id"].(string), rc["key_id"].(string),
		benchCID, "gsm8k", "quick", 2, at-1, seq, rc["signature"].(string)) {
		t.Fatal("receipt verified with an earlier order time") // nobody can claim an earlier place
	}
	// Owner-only: another key sees a 404, as for a missing job.
	if r := e.call("GET", "/v1/bench/jobs/"+j["id"].(string), other, nil); r.status != 404 {
		t.Fatalf("other key read the job: %d", r.status)
	}
	if r := e.call("DELETE", "/v1/bench/jobs/"+j["id"].(string), other, nil); r.status != 404 {
		t.Fatalf("other key cancelled the job: %d", r.status)
	}
	if r := e.call("GET", "/v1/bench/jobs/"+j["id"].(string), adminKey, nil); r.status != 200 {
		t.Fatalf("admin view: %d", r.status)
	}
	// The public summary has counts only.
	q := e.call("GET", "/v1/bench/queue", other, nil)
	if q.status != 200 || strings.Contains(q.text, a) || strings.Contains(q.text, rc["key_id"].(string)) {
		t.Fatalf("queue summary leaks: %s", q.text)
	}
}

func TestBenchFIFOOwnJobsCapsAndOriginalPlace(t *testing.T) {
	e := setup(t, benchOnCfg)
	sub, prov, prov2 := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	first := benchSubmit(t, e, sub, "gsm8k", 2)
	second := benchSubmit(t, e, sub, "math-500", 1)
	if fmt.Sprint(second["position"]) != "2" {
		t.Fatalf("second job position: %v", second["position"])
	}
	// The submitter never gets its own job.
	if r := e.call("POST", "/v1/bench/claim", sub, benchCaps); r.status != 204 {
		t.Fatalf("submitter claimed its own job: %d %s", r.status, r.text)
	}
	// A provider without enough RAM gets nothing.
	small := Map{"caps": Map{"disk_mb": 100000, "ram_mb": 1000, "modalities": []string{"text"}}}
	if r := e.call("POST", "/v1/bench/claim", prov, small); r.status != 204 {
		t.Fatalf("under-sized provider claimed: %d", r.status)
	}
	// Neither does one that does not do text.
	vision := Map{"caps": Map{"disk_mb": 100000, "ram_mb": 64000, "modalities": []string{"vision"}}}
	if r := e.call("POST", "/v1/bench/claim", prov, vision); r.status != 204 {
		t.Fatalf("wrong-modality provider claimed: %d", r.status)
	}
	l1 := benchClaim(t, e, prov)
	if l1["job"] != first["id"] || fmt.Sprint(l1["shard"]) != "0" {
		t.Fatalf("first claim not the oldest shard: %v", l1)
	}
	// A lease token works only for its holder.
	if r := e.call("POST", "/v1/bench/leases/heartbeat", prov2, leaseBody(l1, nil)); r.status != 409 {
		t.Fatalf("other key used the lease: %d", r.status)
	}
	bad := leaseBody(l1, nil)
	bad["lease_token"] = strings.Repeat("0", 64)
	if r := e.call("POST", "/v1/bench/leases/heartbeat", prov, bad); r.status != 409 {
		t.Fatalf("wrong token accepted: %d", r.status)
	}
	if r := e.call("POST", "/v1/bench/leases/heartbeat", prov, leaseBody(l1, nil)); r.status != 200 {
		t.Fatalf("heartbeat: %d %s", r.status, r.text)
	}
	l2 := benchClaim(t, e, prov2)
	if l2["job"] != first["id"] || fmt.Sprint(l2["shard"]) != "1" {
		t.Fatalf("second claim: %v", l2)
	}
	// prov2 releases: its shard goes back to its original place, ahead of the second job.
	if r := e.call("POST", "/v1/bench/leases/release", prov2, leaseBody(l2, nil)); r.status != 200 {
		t.Fatalf("release: %d", r.status)
	}
	l3 := benchClaim(t, e, prov2)
	if l3["job"] != first["id"] || fmt.Sprint(l3["shard"]) != "1" {
		t.Fatalf("released shard lost its place: %v", l3)
	}
	if r := e.call("POST", "/v1/bench/leases/submit", prov2, leaseBody(l3, Map{"result_sha256": strings.Repeat("b", 64),
		"result_bytes": 1234})); r.status != 200 {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	// An expired lease also returns at its original place.
	b := e.gw.benchBook()
	b.mu.Lock()
	b.now = func() time.Time { return time.Now().Add(time.Hour) }
	b.mu.Unlock()
	l4 := benchClaim(t, e, prov2)
	if l4["job"] != first["id"] || fmt.Sprint(l4["shard"]) != "0" {
		t.Fatalf("expired shard lost its place: %v", l4)
	}
	if r := e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l1, Map{"result_sha256": strings.Repeat("a", 64),
		"result_bytes": 10})); r.status != 409 {
		t.Fatalf("expired holder submitted: %d", r.status)
	}
	for _, l := range []Map{l4} {
		r := e.call("POST", "/v1/bench/leases/submit", prov2, leaseBody(l, Map{"result_sha256": strings.Repeat("b", 64),
			"result_bytes": 1234}))
		if r.status != 200 {
			t.Fatalf("submit: %d %s", r.status, r.text)
		}
	}
	if r := e.call("GET", "/v1/bench/jobs/"+first["id"].(string), sub, nil); r.json["state"] != "submitted" {
		t.Fatalf("first job: %s", r.text)
	}
	if r := e.call("GET", "/v1/bench/jobs/"+second["id"].(string), sub, nil); fmt.Sprint(r.json["position"]) != "0" {
		t.Fatalf("second job did not move up: %s", r.text)
	}
	// Per-key cap refuses new jobs and leaves the queued one where it is.
	b.mu.Lock()
	b.perKey = 1
	b.mu.Unlock()
	r := e.call("POST", "/v1/bench/jobs", sub, Map{"model_cid": benchCID, "suite": "bbh",
		"needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}})
	if r.status != 429 {
		t.Fatalf("cap: %d", r.status)
	}
	if l := benchClaim(t, e, prov); l["job"] != second["id"] {
		t.Fatalf("cap changed the order: %v", l)
	}
}

func TestBenchCancelEndsLeases(t *testing.T) {
	e := setup(t, benchOnCfg)
	sub, prov := e.userKey(-1), e.userKey(-1)
	j := benchSubmit(t, e, sub, "gsm8k", 1)
	l := benchClaim(t, e, prov)
	if r := e.call("DELETE", "/v1/bench/jobs/"+j["id"].(string), sub, nil); r.status != 200 || r.json["state"] != "cancelled" {
		t.Fatalf("cancel: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/bench/leases/heartbeat", prov, leaseBody(l, nil)); r.status != 409 {
		t.Fatalf("lease of a cancelled job still works: %d", r.status)
	}
	if r := e.call("POST", "/v1/bench/claim", prov, benchCaps); r.status != 204 {
		t.Fatalf("cancelled job still offered: %d", r.status)
	}
}

func TestBenchQueueSurvivesRestartAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchFileCfg(dir))
	sub, prov := e.userKey(-1), e.userKey(-1)
	j1 := benchSubmit(t, e, sub, "gsm8k", 2)
	j2 := benchSubmit(t, e, sub, "ifeval", 1)
	l := benchClaim(t, e, prov)
	path := filepath.Join(dir, "bench-queue.jsonl")
	fi, err := os.Stat(path)
	if err != nil || (!isWindows() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("file mode: %v %v", fi, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), l["lease_token"].(string)) || strings.Contains(string(raw), sub) {
		t.Fatal("the file holds a lease token or key secret") // CWE-312
	}

	restartBench(e)
	// Order, receipts and the lease survive; the lease token still works for its holder.
	r := e.call("GET", "/v1/bench/jobs/"+j2["id"].(string), sub, nil)
	if r.status != 200 || fmt.Sprint(r.json["position"]) != "2" || r.json["receipt"].(Map)["signature"] != j2["receipt"].(Map)["signature"] {
		t.Fatalf("after restart: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/bench/leases/heartbeat", prov, leaseBody(l, nil)); r.status != 200 {
		t.Fatalf("lease after restart: %d %s", r.status, r.text)
	}
	if l2 := benchClaim(t, e, prov); l2["job"] != j1["id"] || fmt.Sprint(l2["shard"]) != "1" {
		t.Fatalf("order after restart: %v", l2)
	}

	// Edit one byte of a middle line: the next start fails closed (503) and leaves the file as it was.
	restartBench(e)
	raw, _ = os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected at least 4 lines, got %d", len(lines))
	}
	for name, edit := range map[string]func([]string) []string{
		"edited": func(ls []string) []string {
			c := append([]string{}, ls...)
			c[1] = strings.Replace(c[1], "ifeval", "ifevam", 1)
			return c
		},
		"reordered": func(ls []string) []string { c := append([]string{}, ls...); c[0], c[1] = c[1], c[0]; return c },
		"removed":   func(ls []string) []string { return append(append([]string{}, ls[:1]...), ls[2:]...) },
	} {
		bad := strings.Join(edit(lines), "\n") + "\n"
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := e.call("GET", "/v1/bench/queue", sub, nil); r.status != 503 {
			t.Fatalf("%s file accepted: %d %s", name, r.status, r.text)
		}
		after, _ := os.ReadFile(path)
		if string(after) != bad {
			t.Fatalf("%s: the damaged file was written over", name)
		}
		restartBench(e)
	}
	// A different queue key cannot verify the old log either.
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bench-key.hex"), []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := e.call("GET", "/v1/bench/queue", sub, nil); r.status != 503 {
		t.Fatalf("foreign key accepted the log: %d", r.status)
	}
	restartBench(e)
}

func TestBenchConfigChecks(t *testing.T) {
	for name, mod := range map[string]func(*FabricConfig){
		"bad switch":    func(f *FabricConfig) { f.Bench = "yes" },
		"relative file": func(f *FabricConfig) { f.BenchQueueFile = "q.jsonl"; f.BenchKeyFile = "/k" },
		"file no key":   func(f *FabricConfig) { f.BenchQueueFile = "/q.jsonl" },
		"lease short":   func(f *FabricConfig) { f.Bench = "on"; f.BenchLeaseSec = 5 },
		"cap zero":      func(f *FabricConfig) { f.Bench = "on"; f.BenchMaxJobsPerKey = 0 },
		"shard items 0": func(f *FabricConfig) { f.Bench = "on"; f.BenchShardItems = 0 },
	} {
		f := defaultFabric()
		mod(&f)
		if f.validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestBenchCatalogPostingTimeSetsOrder(t *testing.T) {
	e := setup(t, benchOnCfg)
	sub, prov := e.userKey(-1), e.userKey(-1)
	late := benchSubmit(t, e, sub, "gsm8k", 1)
	// An automatic job (NBS-16) carries the model's catalog posting time, which was before the first receipt.
	b := e.gw.benchBook()
	b.mu.Lock()
	early, _, ae := b.enqueueLocked("catalog-auto", benchCID, "ifeval", "quick", "", 1,
		benchNeeds{DiskMB: 1, RAMMB: 1, Modality: "text"}, time.Now().Add(-time.Hour))
	b.mu.Unlock()
	if ae != nil {
		t.Fatalf("enqueue: %v", ae)
	}
	if l := benchClaim(t, e, prov); l["job"] != early.ID {
		t.Fatalf("earlier posting time did not go first: %v (late job %v)", l["job"], late["id"])
	}
}

func TestBenchResultRecordsAreContentAddressedAndOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, func(c *Config) { benchOnCfg(c); c.Fabric.BenchResultsDir = filepath.Join(dir, "results") })
	sub, prov, other := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	j := benchSubmit(t, e, sub, "gsm8k", 1)
	l := benchClaim(t, e, prov)
	rec := []byte(`{"format":"nexus-bench-result-v1","value_micro":510000}`)
	sum := sha256.Sum256(rec)
	digest := hex.EncodeToString(sum[:])
	// Bytes that do not match the stated digest are refused.
	bad := leaseBody(l, Map{"result_sha256": digest, "result_bytes": len(rec), "result_b64": base64.StdEncoding.EncodeToString([]byte("forged"))})
	if r := e.call("POST", "/v1/bench/leases/submit", prov, bad); r.status != 400 {
		t.Fatalf("mismatched record accepted: %d %s", r.status, r.text)
	}
	good := leaseBody(l, Map{"result_sha256": digest, "result_bytes": len(rec), "result_b64": base64.StdEncoding.EncodeToString(rec)})
	if r := e.call("POST", "/v1/bench/leases/submit", prov, good); r.status != 200 {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	path := "/v1/bench/jobs/" + j["id"].(string) + "/shards/0/result"
	if r := e.call("GET", path, sub, nil); r.status != 200 || r.text != string(rec) {
		t.Fatalf("owner read: %d %s", r.status, r.text)
	}
	if r := e.call("GET", path, other, nil); r.status != 404 {
		t.Fatalf("other key read the result: %d", r.status)
	}
	for _, p := range []string{"/shards/1/result", "/shards/00/result", "/shards/-1/result", "/shards/0/../../x", "/x"} {
		if r := e.call("GET", "/v1/bench/jobs/"+j["id"].(string)+p, sub, nil); r.status != 404 {
			t.Fatalf("%s: %d", p, r.status)
		}
	}
	fi, err := os.Stat(filepath.Join(dir, "results", digest+".json"))
	if err != nil || (!isWindows() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("stored record: %v %v", fi, err)
	}
	// Without a results folder an upload is refused (digest-only gateways stay digest-only).
	e2 := setup(t, benchOnCfg)
	s2, p2 := e2.userKey(-1), e2.userKey(-1)
	benchSubmit(t, e2, s2, "gsm8k", 1)
	l2 := benchClaim(t, e2, p2)
	if r := e2.call("POST", "/v1/bench/leases/submit", p2, leaseBody(l2, Map{"result_sha256": digest,
		"result_bytes": len(rec), "result_b64": base64.StdEncoding.EncodeToString(rec)})); r.status != 400 {
		t.Fatalf("upload without a folder: %d", r.status)
	}
}
