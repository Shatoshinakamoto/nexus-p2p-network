package gateway

// bench_verify_test.go — tests for NBS-18 (bench_verify.go): a sampled shard is re-run by another provider (never one
// that ran it), agreeing runs credit both providers, a disagreement brings a tie-break whose loser gets a strike (and
// a wrong primary is corrected to the agreeing record), nobody agreeing ends in needs_attention, strikes quarantine a
// key until a full admin reinstates it, calibration jobs compare against a reference record, verified jobs must
// upload records, unsampled shards stay unverified, and strikes, credits and verdicts survive a restart.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
)

func benchVerifyCfg(dir string, permille, strikes int) func(*Config) {
	return func(c *Config) {
		benchFileCfg(dir)(c)
		c.Fabric.BenchResultsDir = filepath.Join(dir, "results")
		c.Fabric.BenchVerifyPermille = permille
		c.Fabric.BenchMaxStrikes = strikes
	}
}

func mkRec(items ...int64) []byte {
	raw, _ := json.Marshal(Map{"format": "nexus-bench-result-v1", "benchmark": "gsm8k", "model_cid": benchCID,
		"item_scores_micro": items})
	return raw
}

var (
	honest = mkRec(1e6, 0, 1e6, 1e6, 0, 1e6, 0, 0, 1e6, 1e6)
	liar   = mkRec(1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6)
	other  = mkRec(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
)

func submitRec(t *testing.T, e *env, key string, l Map, rec []byte, want int) Map {
	t.Helper()
	sum := sha256.Sum256(rec)
	r := e.call("POST", "/v1/bench/leases/submit", key, leaseBody(l, Map{"result_sha256": hex.EncodeToString(sum[:]),
		"result_bytes": len(rec), "result_b64": base64.StdEncoding.EncodeToString(rec)}))
	if r.status != want {
		t.Fatalf("submit: %d %s", r.status, r.text)
	}
	return r.json
}

func jobView(t *testing.T, e *env, key, id string) Map {
	t.Helper()
	return e.call("GET", "/v1/bench/jobs/"+id, key, nil).json
}

func standing(e *env, key string) Map { return e.call("GET", "/v1/bench/providers/me", key, nil).json }

func TestBenchVerifyAgreeingRerunCreditsBoth(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 1000, 3))
	sub, a, bk := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	job := benchSubmit(t, e, sub, "gsm8k", 1)
	l := benchClaim(t, e, a)
	if l["upload_required"] != true || fmt.Sprint(l["item_shard"]) != "0" {
		t.Fatalf("lease: %v", l)
	}
	// A verified job needs the record itself.
	if r := e.call("POST", "/v1/bench/leases/submit", a, leaseBody(l, Map{"result_sha256": "ab" + fmt.Sprintf("%062d", 0),
		"result_bytes": 10})); r.status != 400 {
		t.Fatalf("digest-only submit on a verified job: %d", r.status)
	}
	submitRec(t, e, a, l, honest, 200)
	v := jobView(t, e, sub, job["id"].(string))
	if v["state"] != "verifying" || fmt.Sprint(v["shards"]) != "1" {
		t.Fatalf("after primary: %v", v)
	}
	// A cannot re-run its own shard.
	if r := e.call("POST", "/v1/bench/claim", a, benchCaps); r.status != 204 {
		t.Fatalf("A got its own re-run: %d", r.status)
	}
	l2 := benchClaim(t, e, bk)
	if fmt.Sprint(l2["item_shard"]) != "0" || fmt.Sprint(l2["shard"]) != "1" || l2["role"] != nil {
		t.Fatalf("re-run lease must run the same items and not say it is a re-run: %v", l2)
	}
	submitRec(t, e, bk, l2, honest, 200)
	v = jobView(t, e, sub, job["id"].(string))
	ver := v["verification"].(map[string]any)
	if v["state"] != "done" || ver["verdicts"].(map[string]any)["verified"] != float64(1) {
		t.Fatalf("after re-run: %v", v)
	}
	for _, k := range []string{a, bk} {
		if s := standing(e, k); s["verified_shards"] != float64(1) || s["strikes"] != float64(0) {
			t.Fatalf("credit: %v", s)
		}
	}
}

func TestBenchVerifyTiebreakStrikesAndCorrects(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchVerifyCfg(dir, 1000, 1))
	sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
	// Case 1: the re-run lies; the tie-break sides with the primary; the liar gets a strike.
	j1 := benchSubmit(t, e, sub, "gsm8k", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	submitRec(t, e, bk, benchClaim(t, e, bk), liar, 200)
	if v := jobView(t, e, sub, j1["id"].(string)); v["state"] != "verifying" {
		t.Fatalf("dispute should queue a tie-break: %v", v)
	}
	// Neither A nor B may run the tie-break.
	for _, k := range []string{a, bk} {
		if r := e.call("POST", "/v1/bench/claim", k, benchCaps); r.status != 204 && r.status != 403 {
			t.Fatalf("a provider of the shard got the tie-break: %d %s", r.status, r.text)
		}
	}
	submitRec(t, e, c, benchClaim(t, e, c), honest, 200)
	v := jobView(t, e, sub, j1["id"].(string))
	if v["state"] != "done" || v["verification"].(map[string]any)["verdicts"].(map[string]any)["verified"] != float64(1) {
		t.Fatalf("tie-break result: %v", v)
	}
	if s := standing(e, bk); s["strikes"] != float64(1) || s["quarantined"] != true {
		t.Fatalf("liar standing: %v", s)
	}
	if r := e.call("POST", "/v1/bench/claim", bk, benchCaps); r.status != 403 {
		t.Fatalf("quarantined key claimed: %d", r.status)
	}
	// Case 2: the primary lies; the agreeing re-run's record stands ("corrected").
	if r := e.call("POST", "/v1/bench/providers/x/reinstate", sub, nil); r.status != 403 {
		t.Fatalf("user reinstated: %d", r.status)
	}
	bkID := ""
	for _, p := range e.call("GET", "/v1/bench/providers", adminKey, nil).json["data"].([]any) {
		if p.(map[string]any)["strikes"] == float64(1) {
			bkID = p.(map[string]any)["key_id"].(string)
		}
	}
	if r := e.call("POST", "/v1/bench/providers/"+bkID+"/reinstate", adminKey, nil); r.status != 200 {
		t.Fatalf("reinstate: %d %s", r.status, r.text)
	}
	j2 := benchSubmit(t, e, sub, "bbh", 1)
	submitRec(t, e, bk, benchClaim(t, e, bk), liar, 200)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	submitRec(t, e, c, benchClaim(t, e, c), honest, 200)
	v = jobView(t, e, sub, j2["id"].(string))
	ver := v["verification"].(map[string]any)
	sumH := sha256.Sum256(honest)
	res := ver["results"].([]any)[0].(map[string]any)
	if v["state"] != "done" || ver["verdicts"].(map[string]any)["corrected"] != float64(1) ||
		res["result_sha256"] != hex.EncodeToString(sumH[:]) {
		t.Fatalf("correction: %v", v)
	}
	if s := standing(e, bk); s["strikes"] != float64(1) {
		t.Fatalf("wrong primary not struck: %v", s)
	}
	// Case 3: nobody agrees -> needs_attention, nobody credited for it.
	e.call("POST", "/v1/bench/providers/"+bkID+"/reinstate", adminKey, nil)
	j3 := benchSubmit(t, e, sub, "ifeval", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	submitRec(t, e, bk, benchClaim(t, e, bk), liar, 200)
	submitRec(t, e, c, benchClaim(t, e, c), other, 200)
	if v := jobView(t, e, sub, j3["id"].(string)); v["state"] != "needs_attention" {
		t.Fatalf("three-way split: %v", v)
	}
	before := standing(e, a)["verified_shards"]
	// Restart: strikes, credits and verdicts come back from the signed log.
	restartBench(e)
	if s := standing(e, a); s["verified_shards"] != before {
		t.Fatalf("credits lost on restart: %v vs %v", s, before)
	}
	if v := jobView(t, e, sub, j2["id"].(string)); v["verification"].(map[string]any)["verdicts"].(map[string]any)["corrected"] != float64(1) {
		t.Fatalf("verdict lost on restart: %v", v)
	}
}

func TestBenchCalibrationJobs(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 0, 3))
	user, prov := e.userKey(-1), e.userKey(-1)
	body := func(rec []byte) Map {
		return Map{"model_cid": benchCID, "suite": "gsm8k", "needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"},
			"reference_b64": base64.StdEncoding.EncodeToString(rec)}
	}
	if r := e.call("POST", "/v1/bench/calibrations", user, body(honest)); r.status != 403 {
		t.Fatalf("user queued calibration: %d", r.status)
	}
	bad := body(honest)
	bad["suite"] = "bbh" // the reference is a gsm8k record
	if r := e.call("POST", "/v1/bench/calibrations", adminKey, bad); r.status != 400 {
		t.Fatalf("mismatched reference: %d", r.status)
	}
	r := e.call("POST", "/v1/bench/calibrations", adminKey, body(honest))
	if r.status != 201 {
		t.Fatalf("calibration: %d %s", r.status, r.text)
	}
	if r2 := e.call("POST", "/v1/bench/calibrations", adminKey, body(honest)); r2.status != 200 || r2.json["id"] != r.json["id"] {
		t.Fatalf("same reference queued twice: %d", r2.status)
	}
	l := benchClaim(t, e, prov)
	if l["upload_required"] != true {
		t.Fatalf("calibration lease: %v", l)
	}
	submitRec(t, e, prov, l, liar, 200)
	if s := standing(e, prov); s["strikes"] != float64(1) || s["verified_shards"] != float64(0) {
		t.Fatalf("failed calibration: %v", s)
	}
	e.call("POST", "/v1/bench/calibrations", adminKey, body(other))
	submitRec(t, e, prov, benchClaim(t, e, prov), other, 200)
	if s := standing(e, prov); s["verified_shards"] != float64(1) {
		t.Fatalf("passed calibration: %v", s)
	}
}

func TestBenchVerifyUnsampledAndConfig(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 150, 3))
	sub, a := e.userKey(-1), e.userKey(-1)
	b := e.gw.benchBook()
	b.mu.Lock()
	b.randIntn = func(int) int { return 999 } // never below 150: not sampled
	b.mu.Unlock()
	job := benchSubmit(t, e, sub, "gsm8k", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	v := jobView(t, e, sub, job["id"].(string))
	if v["state"] != "done" || v["verification"].(map[string]any)["verdicts"].(map[string]any)["unsampled"] != float64(1) {
		t.Fatalf("unsampled: %v", v)
	}
	if s := standing(e, a); s["verified_shards"] != float64(0) {
		t.Fatalf("unsampled shard credited: %v", s)
	}
	for name, mod := range map[string]func(*FabricConfig){
		"no results dir": func(f *FabricConfig) { f.Bench = "on"; f.BenchVerifyPermille = 150 },
		"permille":       func(f *FabricConfig) { f.Bench = "on"; f.BenchVerifyPermille = 2000; f.BenchResultsDir = "/r" },
		"tolerance":      func(f *FabricConfig) { f.Bench = "on"; f.BenchVerifyTolerance = 10 },
		"strikes":        func(f *FabricConfig) { f.Bench = "on"; f.BenchMaxStrikes = 0 },
	} {
		f := defaultFabric()
		mod(&f)
		if f.validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// With random assignment, a re-run is never offered to the provider that ran the primary: when B asks, the draw
// has B alone as a candidate, although A is active and capable (without the rule A would be drawn half the time).
func TestBenchVerifyRandomOfferSkipsPrimaryProvider(t *testing.T) {
	e := setup(t, func(c *Config) {
		benchVerifyCfg(t.TempDir(), 1000, 3)(c)
		c.Fabric.BenchAssign = "random"
	})
	sub, a, bk := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	benchSubmit(t, e, sub, "gsm8k", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200) // A is the only active provider: it gets the primary
	b := e.gw.benchBook()
	most := 0
	b.mu.Lock()
	b.randIntn = func(n int) int {
		most = max(most, n)
		return n - 1
	}
	b.mu.Unlock()
	r := e.call("POST", "/v1/bench/claim", bk, benchCaps)
	if r.status != 200 || most != 1 {
		t.Fatalf("re-run draw had %d candidates, claim %d", most, r.status)
	}
}
