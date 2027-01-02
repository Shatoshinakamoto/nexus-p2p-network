package gateway

// bench_verify_test.go — tests for NBS-18 (bench_verify.go): a sampled shard is re-run by another provider (never one
// that ran it), agreeing runs credit both providers, a disagreement brings a tie-break whose loser gets a strike (and
// a wrong primary is corrected to the agreeing record), nobody agreeing ends in needs_attention, strikes quarantine a
// key until a full admin reinstates it, calibration jobs compare against a reference record, verified jobs must
// upload records, unsampled shards stay unverified, and strikes, credits and verdicts survive a restart. A run of
// another test (other seed, version, data or number of items) is no evidence: no strike, one more run, two of the three
// runs decide; and shards wait for a provider whose settings fit.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func benchVerifyCfg(dir string, permille, strikes int) func(*Config) {
	return func(c *Config) {
		benchFileCfg(dir)(c)
		c.Fabric.BenchResultsDir = filepath.Join(dir, "results")
		c.Fabric.BenchVerifyPermille = permille
		c.Fabric.BenchMaxStrikes = strikes
	}
}

// Item scores of three runs of the same test.
var (
	honest = []int64{1e6, 0, 1e6, 1e6, 0, 1e6, 0, 0, 1e6, 1e6}
	liar   = []int64{1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6, 1e6}
	other  = []int64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
)

// mkRec is a signed record of a run of suite with these item scores; change makes it a run of another test.
func mkRec(t *testing.T, suite string, items []int64, change ...func(map[string]any)) []byte {
	t.Helper()
	return hfRecord(t, benchCID, suite, 0, items, change...)
}

// otherSeed makes a record that was measured with another seed, so partly with other questions.
func otherSeed(o map[string]any) { o["config"] = map[string]any{"seed": int64(2)} }

// submitRec submits a run of the lease's test with these item scores.
func submitRec(t *testing.T, e *env, key string, l Map, items []int64, want int, change ...func(map[string]any)) Map {
	t.Helper()
	r := e.call("POST", "/v1/bench/leases/submit", key,
		leaseBody(l, hfUpload(mkRec(t, l["suite"].(string), items, change...))))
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
	res := ver["results"].([]any)[0].(map[string]any)
	if v["state"] != "done" || ver["verdicts"].(map[string]any)["corrected"] != float64(1) ||
		res["result_sha256"] != sha256Hex(mkRec(t, "bbh", honest)) {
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
	body := func(items []int64) Map {
		return Map{"model_cid": benchCID, "suite": "gsm8k", "needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"},
			"reference_b64": base64.StdEncoding.EncodeToString(mkRec(t, "gsm8k", items))}
	}
	if r := e.call("POST", "/v1/bench/calibrations", user, body(honest)); r.status != 403 {
		t.Fatalf("user queued calibration: %d", r.status)
	}
	bad := body(honest)
	bad["suite"] = "bbh" // the reference is a gsm8k record
	if r := e.call("POST", "/v1/bench/calibrations", adminKey, bad); r.status != 400 {
		t.Fatalf("mismatched reference: %d", r.status)
	}
	// A reference decides about strikes, so an unsigned or changed record is no reference.
	for name, rec := range map[string][]byte{
		"unsigned": []byte(`{"format":"nexus-bench-result-v1","benchmark":"gsm8k","model_cid":"` + benchCID +
			`","item_scores_micro":[1000000]}`),
		"changed": bytes.Replace(mkRec(t, "gsm8k", honest), []byte(`"seed":1`), []byte(`"seed":2`), 1),
	} {
		forged := body(honest)
		forged["reference_b64"] = base64.StdEncoding.EncodeToString(rec)
		if r := e.call("POST", "/v1/bench/calibrations", adminKey, forged); r.status != 400 {
			t.Fatalf("%s reference: %d %s", name, r.status, r.text)
		}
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

// verifyJob submits a one-shard job and has a run it with honest answers, so that its check is waiting.
func verifyJob(t *testing.T, e *env, sub, a, suite string) string {
	t.Helper()
	id := benchSubmit(t, e, sub, suite, 1)["id"].(string)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	return id
}

// submitMore submits a second job for the same model and suite.
func submitMore(t *testing.T, e *env, key, suite string, shards int) string {
	t.Helper()
	r := e.call("POST", "/v1/bench/jobs", key, Map{"model_cid": benchCID, "suite": suite, "shards": shards,
		"request_id": "second", "needs": Map{"disk_mb": 2000, "ram_mb": 4000, "modality": "text"}})
	if r.status != 201 {
		t.Fatalf("second job: %d %s", r.status, r.text)
	}
	return r.json["id"].(string)
}

// jobIs checks a job's state and the only verdict counted on it.
func jobIs(t *testing.T, e *env, key, id, state, verdict string) {
	t.Helper()
	v := jobView(t, e, key, id)
	ver, _ := v["verification"].(map[string]any)
	n, _ := ver["verdicts"].(map[string]any)
	if v["state"] != state || len(n) != 1 || n[verdict] != float64(1) {
		t.Fatalf("job is not %s/%s: %v", state, verdict, v)
	}
}

// standingIs checks the strikes and confirmed shards of a provider key.
func standingIs(t *testing.T, e *env, who, key string, strikes, verified int) {
	t.Helper()
	if s := standing(e, key); s["strikes"] != float64(strikes) || s["verified_shards"] != float64(verified) {
		t.Fatalf("%s: want %d strikes and %d confirmed shards: %v", who, strikes, verified, s)
	}
}

// SECURITY: a check that was made with other settings, another version, other data or another number of items says
// nothing about the first run, so nobody gets a strike or a credit for it. One more run is queued; the third provider's
// run of the same test then confirms the first one.
func TestBenchVerifyRunOfAnotherTestSettlesNothing(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"other seed":    otherSeed,
		"other version": func(o map[string]any) { o["benchmark_version"] = "2" },
		"other data":    func(o map[string]any) { o["data_sha256"] = strings.Repeat("e", 64) },
		"fewer items": func(o map[string]any) {
			o["item_scores_micro"] = o["item_scores_micro"].([]any)[:5]
			o["n_items"], o["value_micro"] = int64(5), int64(1e6)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, benchVerifyCfg(t.TempDir(), 1000, 1))
			sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
			id := verifyJob(t, e, sub, a, "gsm8k")
			submitRec(t, e, bk, benchClaim(t, e, bk), liar, 200, change)
			jobIs(t, e, sub, id, "verifying", "pending")
			standingIs(t, e, "first provider", a, 0, 0)
			standingIs(t, e, "provider with other settings", bk, 0, 0)
			submitRec(t, e, c, benchClaim(t, e, c), honest, 200)
			jobIs(t, e, sub, id, "done", "verified")
			standingIs(t, e, "first provider", a, 0, 1)
			standingIs(t, e, "provider with other settings", bk, 0, 0)
			standingIs(t, e, "second check", c, 0, 1)
			restartBench(e)
			jobIs(t, e, sub, id, "done", "verified")
		})
	}
}

// Two of the three runs decide, whoever they are. A provider that ran another test than the others can't block a job
// with that, gets no credit for it and no strike either.
func TestBenchVerifyTwoChecksWithOtherSettingsDecide(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 1000, 1))
	sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
	id := verifyJob(t, e, sub, a, "gsm8k")
	submitRec(t, e, bk, benchClaim(t, e, bk), honest, 200, otherSeed)
	submitRec(t, e, c, benchClaim(t, e, c), honest, 200, otherSeed)
	jobIs(t, e, sub, id, "done", "corrected")
	res := jobView(t, e, sub, id)["verification"].(map[string]any)["results"].([]any)[0].(map[string]any)
	if res["result_sha256"] != sha256Hex(mkRec(t, "gsm8k", honest, otherSeed)) {
		t.Fatalf("the record two providers agree on should stand: %v", res)
	}
	standingIs(t, e, "first provider", a, 0, 0)
	standingIs(t, e, "first check", bk, 0, 1)
	standingIs(t, e, "second check", c, 0, 1)
}

// Three runs of which no two agree leave the job for a person: no fourth run, no strike, no credit.
func TestBenchVerifyNoTwoRunsAgree(t *testing.T) {
	for name, c := range map[string]struct {
		items [2][]int64
		seeds [2]bool // true: with another seed than the first run
		then  string  // verdict after the first check
	}{
		"dispute, then another test": {[2][]int64{liar, honest}, [2]bool{false, true}, "disputed"},
		"another test, then dispute": {[2][]int64{honest, liar}, [2]bool{true, false}, "pending"},
		"two other tests disagree":   {[2][]int64{honest, liar}, [2]bool{true, true}, "pending"},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, benchVerifyCfg(t.TempDir(), 1000, 1))
			sub, a := e.userKey(-1), e.userKey(-1)
			keys := []string{a, e.userKey(-1), e.userKey(-1)}
			id := verifyJob(t, e, sub, a, "gsm8k")
			for i, k := range keys[1:] {
				var ch []func(map[string]any)
				if c.seeds[i] {
					ch = append(ch, otherSeed)
				}
				submitRec(t, e, k, benchClaim(t, e, k), c.items[i], 200, ch...)
				if i == 0 {
					jobIs(t, e, sub, id, "verifying", c.then)
				}
			}
			jobIs(t, e, sub, id, "needs_attention", "needs_attention")
			for _, k := range keys {
				standingIs(t, e, "provider", k, 0, 0)
			}
			if r := e.call("POST", "/v1/bench/claim", e.userKey(-1), benchCaps); r.status != 204 {
				t.Fatalf("a fourth run was queued: %d %s", r.status, r.text)
			}
		})
	}
}

// A record that this gateway has lost is no evidence against the provider that sent it.
func TestBenchVerifyLostRecordIsNoStrike(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchVerifyCfg(dir, 1000, 1))
	sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
	id := verifyJob(t, e, sub, a, "gsm8k")
	if err := os.Remove(filepath.Join(dir, "results", sha256Hex(mkRec(t, "gsm8k", honest))+".json")); err != nil {
		t.Fatal(err)
	}
	submitRec(t, e, bk, benchClaim(t, e, bk), liar, 200)
	submitRec(t, e, c, benchClaim(t, e, c), liar, 200)
	jobIs(t, e, sub, id, "done", "corrected")
	standingIs(t, e, "provider of the lost record", a, 0, 0)
}

// A provider that used other settings than the reference neither passes nor fails a calibration.
func TestBenchCalibrationWithOtherSettings(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 0, 1))
	prov := e.userKey(-1)
	r := e.call("POST", "/v1/bench/calibrations", adminKey, Map{"model_cid": benchCID, "suite": "gsm8k",
		"needs":         Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"},
		"reference_b64": base64.StdEncoding.EncodeToString(mkRec(t, "gsm8k", honest))})
	if r.status != 201 {
		t.Fatalf("calibration: %d %s", r.status, r.text)
	}
	submitRec(t, e, prov, benchClaim(t, e, prov), liar, 200, otherSeed)
	standingIs(t, e, "provider with other settings", prov, 0, 0)
	jobIs(t, e, adminKey, r.json["id"].(string), "needs_attention", "needs_attention")
}

// SECURITY: a run that can't be read would escape every comparison, so a checked job refuses it when it arrives and
// the shard stays leased to the provider, which may still submit a real record (CWE-347, CWE-345).
func TestBenchVerifyRefusesUnusableRecords(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 1000, 3))
	sub, a := e.userKey(-1), e.userKey(-1)
	id := benchSubmit(t, e, sub, "gsm8k", 1)["id"].(string)
	l := benchClaim(t, e, a)
	for name, rec := range map[string][]byte{
		"not a record":    []byte(`{"format":"nexus-bench-result-v1"}`),
		"changed":         bytes.Replace(mkRec(t, "gsm8k", honest), []byte(`"seed":1`), []byte(`"seed":2`), 1),
		"no item scores":  mkRec(t, "gsm8k", honest, func(o map[string]any) { delete(o, "item_scores_micro") }),
		"other benchmark": mkRec(t, "bbh", honest),
		"other model":     hfRecord(t, benchHFCID([]byte("other")), "gsm8k", 0, honest),
	} {
		if r := e.call("POST", "/v1/bench/leases/submit", a, leaseBody(l, hfUpload(rec))); r.status != 400 {
			t.Fatalf("%s accepted: %d %s", name, r.status, r.text)
		}
	}
	if v := jobView(t, e, sub, id); v["state"] != "running" {
		t.Fatalf("a refused record changed the job: %v", v)
	}
	submitRec(t, e, a, l, honest, 200)
	jobIs(t, e, sub, id, "verifying", "pending")
}

// A check waits for a provider whose settings fit. One that used other settings for this benchmark before gets it only
// after a day; one whose settings are not known may take it at once.
func TestBenchVerifyAsksFittingProvidersFirst(t *testing.T) {
	e := setup(t, benchVerifyCfg(t.TempDir(), 1000, 3))
	b := e.gw.benchBook()
	at := time.Now()
	b.now = func() time.Time { return at }
	sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
	// B's check of another job shows that it runs gsm8k with another seed.
	verifyJob(t, e, sub, a, "gsm8k")
	submitRec(t, e, bk, benchClaim(t, e, bk), honest, 200, otherSeed)
	submitRec(t, e, c, benchClaim(t, e, c), honest, 200)
	id := submitMore(t, e, sub, "gsm8k", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	if r := e.call("POST", "/v1/bench/claim", bk, benchCaps); r.status != 204 {
		t.Fatalf("a provider with other settings got the check: %d %s", r.status, r.text)
	}
	// Another benchmark is another matter: nothing is known about B's settings there.
	bbh := verifyJob(t, e, sub, a, "bbh")
	if l := benchClaim(t, e, bk); l["job"] != bbh {
		t.Fatalf("B may check the bbh job: %v", l)
	} else {
		submitRec(t, e, bk, l, honest, 200)
	}
	at = at.Add(benchOtherTestWait)
	l := benchClaim(t, e, bk)
	if l["job"] != id {
		t.Fatalf("after a day anyone may run the check: %v", l)
	}
	submitRec(t, e, bk, l, honest, 200) // now with the settings of the first run
	jobIs(t, e, sub, id, "done", "verified")
}

// The other shards of a job go to providers with the settings of the first one too: only shards with equal settings
// make up one score. With random assignment a provider with other settings is no candidate of the draw either.
func TestBenchShardsOfAJobGoToFittingProviders(t *testing.T) {
	for _, mode := range []string{"fifo", "random"} {
		t.Run(mode, func(t *testing.T) {
			e := setup(t, func(c *Config) {
				benchVerifyCfg(t.TempDir(), 1000, 3)(c)
				c.Fabric.BenchAssign = mode
			})
			b := e.gw.benchBook()
			b.mu.Lock()
			b.randIntn = func(int) int { return 0 }
			b.mu.Unlock()
			sub, a, bk := e.userKey(-1), e.userKey(-1), e.userKey(-1)
			if standing(e, a)["key_id"].(string) > standing(e, bk)["key_id"].(string) {
				a, bk = bk, a // the pinned draw takes the first id: A wherever both are candidates
			}
			// B runs a first job and is known for its settings now. A's check with its own settles nothing.
			benchSubmit(t, e, sub, "gsm8k", 1)
			submitRec(t, e, bk, benchClaim(t, e, bk), honest, 200, otherSeed)
			submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
			id := submitMore(t, e, sub, "gsm8k", 2)
			l := benchClaim(t, e, a)
			if l["job"] != id {
				t.Fatalf("A's next job: %v", l)
			}
			submitRec(t, e, a, l, honest, 200)
			if r := e.call("POST", "/v1/bench/claim", bk, benchCaps); r.status != 204 {
				t.Fatalf("B got a shard of a job that was begun with other settings: %d %s", r.status, r.text)
			}
			if l := benchClaim(t, e, a); l["job"] != id {
				t.Fatalf("A may run the second shard: %v", l)
			}
		})
	}
}
