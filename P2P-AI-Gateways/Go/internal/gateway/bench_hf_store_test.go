package gateway

// bench_hf_store_test.go — tests for bench_hf_store.go (NBS-39/41, gateway half): model details survive a restart and a
// log compaction and reach the provider in the lease; an edited manifest file is never used (CWE-345); scores in the
// answer come only from records that verify and name the job's model and benchmark (CWE-347); the combined score
// appears only when it is sound; a provider that refuses a job is not offered it again and does not block the queue;
// the licence rule equals the providers' rule.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// hfRecord signs a nexus-bench-result-v1 record with a fixed test key (seed byte repeated; not a secret).
func hfRecord(t *testing.T, cid, bench string, seed byte, items []int64, change ...func(map[string]any)) []byte {
	t.Helper()
	list, sum := make([]any, len(items)), int64(0)
	for i, v := range items {
		list[i], sum = v, sum+v
	}
	obj := map[string]any{"format": "nexus-bench-result-v1", "model_cid": cid, "model_name": "org/good",
		"benchmark": bench, "benchmark_version": "1", "data_sha256": strings.Repeat("d", 64),
		"config": map[string]any{"seed": int64(1)}, "value_micro": sum / int64(len(items)), "n_items": int64(len(items)),
		"hardware": "cpu\x1b[31m-test", "created_at": "2026-12-22T08:00:00Z", "item_scores_micro": list,
		"ci_low_micro": int64(300000), "ci_high_micro": int64(950000)}
	for _, f := range change {
		f(obj)
	}
	payload, err := sharepkg.Canonical(obj)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune('A'+seed)), 32)))
	obj["sig"] = map[string]any{"public_key": hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		"signature": hex.EncodeToString(ed25519.Sign(key, payload))}
	raw, err := sharepkg.Canonical(obj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func hfUpload(rec []byte) Map {
	return Map{"result_sha256": sha256Hex(rec), "result_bytes": len(rec), "result_b64": base64.StdEncoding.EncodeToString(rec)}
}

func hfPost(t *testing.T, e *env, key, suite, tier string) Map {
	t.Helper()
	r := e.call("POST", "/v1/bench/hf", key, Map{"repo": "org/good", "suite": suite, "tier": tier})
	if r.status != 201 && r.status != 200 {
		t.Fatalf("post: %d %s", r.status, r.text)
	}
	return r.json
}

// The provider's own check: the CID of the lease's hf object is the lease's model CID.
func hfLeaseCID(t *testing.T, l Map) string {
	t.Helper()
	raw, _ := json.Marshal(l["hf"])
	var m benchHFManifest
	if json.Unmarshal(raw, &m) != nil || m.Repo != "org/good" || len(m.Files) != 2 {
		t.Fatalf("lease hf: %s", raw)
	}
	canon, _ := json.Marshal(m)
	return benchHFCID(canon)
}

func TestBenchHFManifestSurvivesRestartAndCompaction(t *testing.T) {
	e, f := setupHF(t)
	dev, prov := e.userKey(-1), e.userKey(-1)
	v := hfPost(t, e, dev, "gsm8k", "quick")
	job, hits := v["job"].(string), f.hits.Load()
	check := func(when string) {
		t.Helper()
		if g := e.call("GET", "/v1/bench/hf/"+job, dev, nil); g.status != 200 || g.json["repo"] != "org/good" ||
			g.json["revision"] != hfCommit || len(g.json["files"].([]any)) != 2 {
			t.Fatalf("%s: %d %s", when, g.status, g.text)
		}
	}
	restartBench(e)
	check("after a restart")
	if r := e.call("POST", "/v1/bench/compact", adminKey, Map{}); r.status != 200 {
		t.Fatalf("compact: %d %s", r.status, r.text)
	}
	restartBench(e)
	check("after a compaction")
	if f.hits.Load() != hits {
		t.Fatal("a view asked Hugging Face again")
	}
	l := benchClaim(t, e, prov)
	if l["job"] != job || l["upload_required"] != true || hfLeaseCID(t, l) != l["model_cid"] || l["model_cid"] != v["model_cid"] {
		t.Fatalf("lease: %v", l)
	}
	// A plain job's lease has no hf object, and nobody can make a plain job look like an API job.
	benchSubmit(t, e, dev, "bbh", 1)
	if l2 := benchClaim(t, e, e.userKey(-1)); l2["hf"] != nil || l2["suite"] != "bbh" {
		t.Fatalf("plain lease: %v", l2)
	}
	if r := e.call("POST", "/v1/bench/jobs", dev, Map{"model_cid": benchCID, "suite": "bbh", "request_id": "hf-x",
		"needs": Map{"modality": "text"}}); r.status != 400 {
		t.Fatalf("hf- request id accepted: %d", r.status)
	}
}

func TestBenchHFEditedManifestIsNeverLeased(t *testing.T) {
	e, _ := setupHF(t)
	dev, prov := e.userKey(-1), e.userKey(-1)
	v := hfPost(t, e, dev, "gsm8k", "quick")
	path := filepath.Join(e.gw.Cfg.Fabric.BenchResultsDir, benchHFDigest(v["model_cid"].(string))+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	evil := strings.Replace(string(raw), "org/good", "org/evil", 1)
	if err := os.WriteFile(path, []byte(evil), 0o600); err != nil {
		t.Fatal(err)
	}
	restartBench(e)
	if g := e.call("GET", "/v1/bench/hf/"+v["job"].(string), dev, nil); g.status != 200 || g.json["repo"] != nil {
		t.Fatalf("edited manifest shown: %s", g.text)
	}
	if r := e.call("POST", "/v1/bench/claim", prov, benchCaps); r.status != 204 {
		t.Fatalf("a job without its model details was leased: %d %s", r.status, r.text)
	}
	// It does not hold up the jobs behind it, and the same POST repairs it.
	benchSubmit(t, e, dev, "bbh", 1)
	if l := benchClaim(t, e, e.userKey(-1)); l["suite"] != "bbh" {
		t.Fatalf("the queue is blocked: %v", l)
	}
	if again := hfPost(t, e, dev, "gsm8k", "quick"); again["job"] != v["job"] {
		t.Fatal("not the same job")
	}
	if l := benchClaim(t, e, prov); hfLeaseCID(t, l) != v["model_cid"] {
		t.Fatalf("lease after repair: %v", l)
	}
	// CIDs of another kind have no manifest digest.
	for _, c := range []string{"", benchCID, "b" + strings.Repeat("a", 58), v["model_cid"].(string) + "a"} {
		if benchHFDigest(c) != "" {
			t.Fatalf("digest from %q", c)
		}
	}
}

func TestBenchHFScoresOnlyFromVerifiedRecords(t *testing.T) {
	e, _ := setupHF(t)
	dev := e.userKey(-1)
	v := hfPost(t, e, dev, "gsm8k", "standard") // 4 shards
	job, cid := v["job"].(string), v["model_cid"].(string)
	if s := v["shards"].(map[string]any); s["total"] != float64(4) || v["score"] != nil {
		t.Fatalf("fresh answer: %v", v)
	}
	prov := e.userKey(-1)
	l := benchClaim(t, e, prov)
	good := hfRecord(t, cid, "gsm8k", 1, []int64{1e6, 0})
	hostile := map[string][]byte{
		"invalid_record":  []byte(strings.Replace(string(good), `"value_micro":500000`, `"value_micro":999999`, 1)),
		"other_model":     hfRecord(t, benchHFCID([]byte("other")), "gsm8k", 1, []int64{1e6}),
		"other_benchmark": hfRecord(t, cid, "bbh", 1, []int64{1e6}),
	}
	for why, rec := range hostile {
		if r := e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l, hfUpload(rec))); r.status != 400 ||
			!strings.Contains(r.text, why) {
			t.Fatalf("%s: %d %s", why, r.status, r.text)
		}
	}
	// A digest alone cannot finish a shard: the answer needs the record.
	if r := e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l, Map{"result_sha256": sha256Hex(good),
		"result_bytes": len(good)})); r.status != 400 {
		t.Fatalf("digest only: %d", r.status)
	}
	if r := e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l, hfUpload(good))); r.status != 200 {
		t.Fatalf("good record: %d %s", r.status, r.text)
	}
	get := func() Map {
		t.Helper()
		g := e.call("GET", "/v1/bench/hf/"+job, dev, nil)
		if g.status != 200 {
			t.Fatalf("get: %d", g.status)
		}
		return g.json
	}
	a := get()
	r0 := a["results"].([]any)[0].(map[string]any)
	s0, _ := r0["score"].(map[string]any)
	if r0["score_status"] != "ok" || s0["value_micro"] != float64(500000) || s0["n_items"] != float64(2) ||
		s0["ci_low_micro"] != float64(300000) || len(r0["signer_key"].(string)) != 64 {
		t.Fatalf("result: %v", r0)
	}
	if s0["hardware"] != "cpu[31m-test" { // the escape character is dropped (CWE-150)
		t.Fatalf("hardware text: %q", s0["hardware"])
	}
	if a["score"] != nil {
		t.Fatal("a combined score with 1 of 4 shards")
	}
	// The other three shards: 1/1, 0/1 and 2/4 correct. All items: (1+1+0+2)/(2+1+1+4) = 4/8.
	for i, items := range [][]int64{{1e6}, {0}, {1e6, 1e6, 0, 0}} {
		l := benchClaim(t, e, prov)
		rec := hfRecord(t, cid, "gsm8k", byte(2+i), items)
		if r := e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l, hfUpload(rec))); r.status != 200 {
			t.Fatalf("shard %d: %d %s", i, r.status, r.text)
		}
	}
	a = get()
	c, _ := a["score"].(map[string]any)
	if c["value_micro"] != float64(500000) || c["n_items"] != float64(8) || c["method"] != "item_mean" {
		t.Fatalf("combined: %v", a["score"])
	}
	// A record that disappears is reported, never guessed; the combined score goes with it.
	h := e.gw.benchHFState()
	h.scores.mu.Lock()
	h.scores.m = nil
	h.scores.mu.Unlock()
	if err := os.Remove(filepath.Join(e.gw.Cfg.Fabric.BenchResultsDir, sha256Hex(good)+".json")); err != nil {
		t.Fatal(err)
	}
	a = get()
	r0 = a["results"].([]any)[0].(map[string]any)
	if r0["score"] != nil || r0["score_status"] != "no_record" || a["score"] != nil {
		t.Fatalf("missing record: %v / %v", r0, a["score"])
	}
}

// The combined score stays null when the shards do not belong together or a value is not the mean of its items.
func TestBenchHFCombinedScoreRules(t *testing.T) {
	mk := func(verdict string, items []int64, change ...func(map[string]any)) (benchHFTodo, *benchHFScore) {
		raw := hfRecord(t, "bafkreiaaaaaaaaaaaaaaaaaaaaaa", "gsm8k", 1, items, change...)
		s, why := benchHFReadScore(raw, "bafkreiaaaaaaaaaaaaaaaaaaaaaa", "gsm8k")
		if why != "" {
			t.Fatal(why)
		}
		return benchHFTodo{res: Map{}, digest: sha256Hex(raw), model: s.sum.ModelCID, suite: "gsm8k", verdict: verdict}, s
	}
	for name, c := range map[string]struct {
		verdict string
		change  func(map[string]any)
		want    bool
	}{
		"plain":          {"", nil, true},
		"verified":       {"verified", nil, true},
		"corrected":      {"corrected", nil, true},
		"pending":        {"pending", nil, false},
		"disputed":       {"disputed", nil, false},
		"attention":      {"needs_attention", nil, false},
		"calibration":    {"calibration_failed", nil, false},
		"other items":    {"", func(o map[string]any) { o["data_sha256"] = strings.Repeat("e", 64) }, false},
		"other version":  {"", func(o map[string]any) { o["benchmark_version"] = "2" }, false},
		"other seed":     {"", otherSeed, false},
		"no item scores": {"", func(o map[string]any) { delete(o, "item_scores_micro") }, false},
		"not a mean":     {"", func(o map[string]any) { o["value_micro"] = int64(900000) }, false},
		"huge items":     {"", func(o map[string]any) { o["item_scores_micro"] = []any{int64(1) << 52, int64(0)} }, false},
	} {
		var cache benchHFScores
		cache.m = map[string]*benchHFScore{}
		t1, s1 := mk("", []int64{1e6, 1e6})
		var ch []func(map[string]any)
		if c.change != nil {
			ch = append(ch, c.change)
		}
		t2, s2 := mk(c.verdict, []int64{1e6, 0}, ch...)
		cache.m[t1.digest], cache.m[t2.digest] = s1, s2
		out := Map{"shards": Map{"total": 2}, "score": nil}
		(&benchBook{}).hfFillScores(&cache, out, []benchHFTodo{t1, t2})
		if (out["score"] != nil) != c.want {
			t.Fatalf("%s: combined %v", name, out["score"])
		}
	}
}

func TestBenchHFRefusedJobIsNotOfferedAgain(t *testing.T) {
	e, _ := setupHF(t)
	dev, picky, other := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	v := hfPost(t, e, dev, "gsm8k", "quick")
	benchSubmit(t, e, dev, "bbh", 1)
	l := benchClaim(t, e, picky)
	if l["job"] != v["job"] {
		t.Fatalf("first claim: %v", l)
	}
	// Strict body: only a boolean, only on release.
	if r := e.call("POST", "/v1/bench/leases/release", picky, leaseBody(l, Map{"refused": "yes"})); r.status != 400 {
		t.Fatalf("refused as text: %d", r.status)
	}
	if r := e.call("POST", "/v1/bench/leases/heartbeat", picky, leaseBody(l, Map{"refused": true})); r.status != 400 {
		t.Fatalf("refused on a heartbeat: %d", r.status)
	}
	if r := e.call("POST", "/v1/bench/leases/release", picky, leaseBody(l, Map{"refused": true})); r.status != 200 {
		t.Fatalf("release: %d %s", r.status, r.text)
	}
	if l2 := benchClaim(t, e, picky); l2["suite"] != "bbh" {
		t.Fatalf("the refused job blocks its provider: %v", l2)
	}
	if g := e.call("GET", "/v1/bench/hf/"+v["job"].(string), dev, nil); g.json["refusals"] != float64(1) ||
		g.json["status"] != "queued" {
		t.Fatalf("view: %s", g.text)
	}
	if l3 := benchClaim(t, e, other); l3["job"] != v["job"] {
		t.Fatalf("another provider did not get it: %v", l3)
	}
}

// Every licence in the providers' registry copy gets the same answer here, so the gateway never queues a model that
// all providers refuse, nor refuses one they accept.
func TestBenchHFLicenceRuleMatchesProviders(t *testing.T) {
	raw, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/internal/benchprov/data/unx-license-flags.json")
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		Licenses []struct {
			ID, SPDX string
			Flags    []string
		}
	}
	if json.Unmarshal(raw, &reg) != nil || len(reg.Licenses) < 20 {
		t.Fatalf("registry copy: %d entries", len(reg.Licenses))
	}
	quote := func(s string) json.RawMessage { b, _ := json.Marshal(s); return b }
	for _, l := range reg.Licenses {
		want := true
		for _, f := range l.Flags {
			want = want && f != "unknown" && f != "no-host"
		}
		if !licence.IsKnownId(l.ID) {
			t.Errorf("%s is not in the gateway's registry mirror", l.ID)
			continue
		}
		if got := benchHFLicenceOK(quote(strings.ToUpper(l.ID)), nil); got != want {
			t.Errorf("%s: gateway %v, provider %v", l.ID, got, want)
		}
		if got := benchHFLicenceOK(quote("other"), quote(l.ID)); got != want {
			t.Errorf("other + %s: gateway %v, provider %v", l.ID, got, want)
		}
	}
	for _, bad := range []string{`""`, `null`, `["mit"]`, `"my-own"`, `"other"`, `{}`} {
		if benchHFLicenceOK(json.RawMessage(bad), nil) {
			t.Errorf("%s accepted", bad)
		}
	}
	if benchHFLicenceOK(nil, nil) {
		t.Error("no licence accepted")
	}
}
