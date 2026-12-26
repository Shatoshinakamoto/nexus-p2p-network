// File: P2P-AI-Nodes/Go/sharepkg/distilrecord_test.go
// Purpose: cross-language checks of the distillation ledger reader (DST-10): records signed by the Rust nexus-distil
// (testdata/distil-*.json, written by its test `vectors_for_the_go_reader`) verify here with the same CIDs, and edited,
// replayed or re-signed records that break a rule are refused.
// Security exercised: CWE-347 (tampering, replay under another format), CWE-757 (require-PQ), CWE-200 / NIST AC-4 (a job
// with private data is not relayed), CWE-345 (gate), CWE-400 (size cap), NIST AU-10 (chain position).
package sharepkg

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func TestRustDistilVectorsVerify(t *testing.T) {
	plan, err := VerifyDistilRecord(vec(t, "distil-plan.json"), Policy{})
	if err != nil || plan.Kind != DistilPlanFormat || plan.Seq != 0 || plan.Prev != "" || plan.Hybrid ||
		plan.Reach != "local" || plan.TeacherCID != CIDOf([]byte("good")) || plan.StudentCID != CIDOf([]byte("weak")) {
		t.Fatalf("plan: %v %+v", err, plan)
	}
	res, err := VerifyDistilRecord(vec(t, "distil-result.json"), Policy{})
	// The result cites the plan and follows it in the same signer's chain.
	if err != nil || res.PlanCID != plan.CID || res.Prev != plan.CID || res.Seq != 1 || res.Signer != plan.Signer ||
		!res.Kept || res.AdapterCID != CIDOf([]byte("adapter")) {
		t.Fatalf("result: %v %+v", err, res)
	}
	chk, err := VerifyDistilRecord(vec(t, "distil-check.json"), Policy{})
	if err != nil || chk.ResultCID != res.CID || !chk.Kept || chk.Signer == res.Signer {
		t.Fatalf("check: %v %+v", err, chk)
	}
	job, err := VerifyDistilRecord(vec(t, "distil-job-open.json"), Policy{})
	if err != nil || job.Placement != "open" || job.BaseCID != CIDOf([]byte("base")) || job.Prev != res.CID {
		t.Fatalf("job: %v %+v", err, job)
	}
	h, err := VerifyDistilRecord(vec(t, "distil-plan-hybrid.json"), Policy{RequirePQ: true})
	if err != nil || !h.Hybrid || h.TeacherCID != plan.TeacherCID {
		t.Fatalf("hybrid plan: %v %+v", err, h)
	}
	if _, err := VerifyDistilRecord(vec(t, "distil-plan.json"), Policy{RequirePQ: true}); err != ErrPQRequired {
		t.Fatalf("require-pq must refuse an Ed25519-only record: %v", err)
	}
	// What follows a LoRA job (LTS-3, LTS-4): claimed and trained by one key, judged by the key that asked.
	asked, err := VerifyDistilRecord(vec(t, "distil-job-heldout.json"), Policy{})
	if err != nil || asked.Kind != LoraJobFormat || asked.Placement != "open" || len(asked.Providers) != 0 {
		t.Fatalf("job with held-out rows: %v %+v", err, asked)
	}
	claim, err := VerifyDistilRecord(vec(t, "distil-claim.json"), Policy{})
	if err != nil || claim.JobCID != asked.CID || claim.DataKeyCID != CIDOf([]byte("data key")) || claim.HostCard != "" ||
		claim.ExpiresAt != "2026-12-22T20:00:00Z" || claim.Signer == asked.Signer {
		t.Fatalf("claim: %v %+v", err, claim)
	}
	did, err := VerifyDistilRecord(vec(t, "distil-trained.json"), Policy{})
	if err != nil || did.JobCID != asked.CID || did.ClaimCID != claim.CID || did.Signer != claim.Signer || !did.Kept ||
		did.AdapterCID != CIDOf([]byte("adapter")) || did.ReceiptCID != CIDOf([]byte("receipt")) || did.Prev != claim.CID {
		t.Fatalf("LoRA result: %v %+v", err, did)
	}
	failed, err := VerifyDistilRecord(vec(t, "distil-trained-failed.json"), Policy{})
	if err != nil || failed.Kept || failed.Reason != "time_limit" || failed.AdapterCID != "" || failed.Prev != did.CID {
		t.Fatalf("failed LoRA result: %v %+v", err, failed)
	}
	word, err := VerifyDistilRecord(vec(t, "distil-verdict.json"), Policy{})
	if err != nil || word.ResultCID != did.CID || !word.Kept || word.Rows != 40 || word.Signer != asked.Signer ||
		word.Prev != asked.CID {
		t.Fatalf("verdict: %v %+v", err, word)
	}
	// Row-by-row answers (DST-14): two answers fewer of 300 in total, 20 won and 22 lost, is chance, so "kept" stands.
	paired, err := VerifyDistilRecord(vec(t, "distil-result-paired.json"), Policy{})
	if err != nil || !paired.Kept || paired.PlanCID != plan.CID || paired.Signer == res.Signer {
		t.Fatalf("paired result: %v %+v", err, paired)
	}
	// The same training on a second machine (LTS-7), and benchmarks without and with an adapter (DST-8).
	twice, err := VerifyDistilRecord(vec(t, "distil-replay.json"), Policy{})
	if err != nil || twice.Kind != LoraReplayFormat || twice.ResultCID != did.CID || !twice.Agrees ||
		twice.SecondCID != CIDOf([]byte("second result")) || twice.DistanceMicro != 3_100 || twice.Prev != word.CID {
		t.Fatalf("replay: %v %+v", err, twice)
	}
	eff, err := VerifyDistilRecord(vec(t, "distil-effect.json"), Policy{})
	if err != nil || eff.Kind != DistilEffectFormat || !eff.Improved || eff.Axis != "math" || eff.Prev != paired.CID ||
		!ValidCID(eff.BaseCID) || !ValidCID(eff.AdapterCID) || !ValidCID(eff.ResultCID) {
		t.Fatalf("effect: %v %+v", err, eff)
	}
}

// TestDistilClearlyMoreIsTheWilsonBound pins the integer rule to the values the Rust tests pin (answers.rs).
func TestDistilClearlyMoreIsTheWilsonBound(t *testing.T) {
	for _, c := range []struct {
		a, b int64
		want bool
	}{
		{4, 0, true}, {3, 0, false}, {7, 1, true}, {6, 1, false}, {38, 22, true}, {37, 23, false}, {22, 38, false},
		{0, 0, false}, {5, 5, false}, {maxAnswerCount, 0, true}, {maxAnswerCount - 1, maxAnswerCount, false},
		// 337 against 288 lies exactly on the bound: (49*100)^2 == 38416*625. Not above it, so not clear.
		{337, 288, false}, {338, 287, true},
	} {
		if got := clearlyMore(c.a, c.b); got != c.want {
			t.Errorf("clearlyMore(%d, %d) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestDistilLocalJobIsNotRelayed(t *testing.T) {
	// Correctly signed by its owner, and still refused: private data stays on the owner's machine.
	if _, err := VerifyDistilRecord(vec(t, "distil-job-local.json"), Policy{}); err == nil ||
		err.Error() != "data_may_not_leave" {
		t.Fatalf("local job: %v", err)
	}
}

func TestDistilEditedRecordsRefused(t *testing.T) {
	for _, name := range []string{"distil-plan.json", "distil-result.json", "distil-check.json", "distil-job-open.json",
		"distil-plan-hybrid.json", "distil-result-paired.json", "distil-job-heldout.json", "distil-claim.json",
		"distil-trained.json", "distil-trained-failed.json", "distil-verdict.json", "distil-replay.json",
		"distil-effect.json"} {
		good := vec(t, name)
		step := 1
		if name == "distil-plan-hybrid.json" {
			step = 53 // its 11 KB are mostly keys and signatures, and every post-quantum check costs time
		}
		for i := 0; i < len(good); i += step {
			b := bytes.Clone(good)
			b[i] ^= 1
			if _, err := VerifyDistilRecord(b, Policy{}); err == nil {
				t.Fatalf("%s: edited byte %d accepted", name, i)
			}
		}
	}
	plan := vec(t, "distil-plan.json")
	for name, b := range map[string][]byte{
		"space":       append(bytes.Clone(plan), ' '),
		"too big":     append(bytes.Clone(plan), bytes.Repeat([]byte(" "), MaxDistilRecord)...),
		"pq stripped": bytes.Replace(vec(t, "distil-plan-hybrid.json"), []byte(`"pq_alg":"ml-dsa-65",`), nil, 1),
		"vote":        vec(t, "vote-ed25519.json"),
		"bench":       vec(t, "bench-result-ed25519.json"),
	} {
		if _, err := VerifyDistilRecord(b, Policy{}); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestDistilRulesHoldForSignedRecords signs rule-breaking records with a valid key, so only the rule can refuse them.
func TestDistilRulesHoldForSignedRecords(t *testing.T) {
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	type m = map[string]any
	at := func(v any, k string) m { return v.(m)[k].(m) }
	run := func(v any, i int) m { return v.(m)["runs"].([]any)[i].(m) }
	other := func(r m, i int) m { return r["body"].(m)["others"].([]any)[i].(m) }
	for _, c := range []struct {
		name, file, code string
		edit             func(rec m)
	}{
		{"unchanged plan", "distil-plan.json", "", func(m) {}},
		{"unchanged result", "distil-result.json", "", func(m) {}},
		{"kept over a loss that did not fall", "distil-result.json", "gate_not_passed",
			func(r m) { at(r["body"], "run")["loss_after_micro"] = int64(1_990_000) }},
		{"kept with worse answers", "distil-result.json", "gate_not_passed",
			func(r m) { at(at(r["body"], "run"), "answers")["after"] = int64(4) }},
		{"unchanged paired result", "distil-result-paired.json", "", func(m) {}},
		{"kept with more lost answers than chance explains", "distil-result-paired.json", "gate_not_passed",
			func(r m) {
				a := at(at(r["body"], "run"), "answers")
				a["after"], a["wins"], a["losses"] = int64(134), int64(22), int64(38)
			}},
		{"one answer short of that is still chance", "distil-result-paired.json", "",
			func(r m) {
				a := at(at(r["body"], "run"), "answers")
				a["after"], a["wins"], a["losses"] = int64(136), int64(23), int64(37)
			}},
		{"row-by-row counts that do not add up", "distil-result-paired.json", "bad_answers",
			func(r m) { at(at(r["body"], "run"), "answers")["after"] = int64(149) }},
		{"more lost answers than were right", "distil-result-paired.json", "bad_answers",
			func(r m) {
				a := at(at(r["body"], "run"), "answers")
				a["before"], a["after"], a["wins"], a["losses"] = int64(10), int64(8), int64(20), int64(22)
			}},
		{"only one of the two counts", "distil-result-paired.json", "bad_answers",
			func(r m) { delete(at(at(r["body"], "run"), "answers"), "wins") }},
		{"a count that is not a whole number", "distil-result-paired.json", "bad_answers",
			func(r m) { at(at(r["body"], "run"), "answers")["losses"] = "22" }},
		{"an unknown field among the answers", "distil-result-paired.json", "bad_answers",
			func(r m) { at(at(r["body"], "run"), "answers")["ties"] = int64(1) }},
		{"a count beyond 32 bits", "distil-result.json", "bad_answers",
			func(r m) { at(at(r["body"], "run"), "answers")["n"] = int64(1) << 32 }},
		{"kept without an adapter", "distil-result.json", "bad_kept",
			func(r m) { delete(at(r["body"], "run"), "adapter_cid") }},
		{"judged on the training rows", "distil-result.json", "same_rows",
			func(r m) { at(r["body"], "run")["heldout_sha256"] = at(r["body"], "run")["train_sha256"] }},
		{"agrees against its own numbers", "distil-check.json", "bad_agrees",
			func(r m) { r["body"].(m)["agrees"] = false }},
		{"private data on the open network", "distil-job-open.json", "data_may_not_leave",
			func(r m) { at(r["body"], "data")["class"] = "private" }},
		{"trusted data on the open network", "distil-job-open.json", "data_may_not_leave",
			func(r m) { at(r["body"], "data")["class"] = "trusted" }},
		{"trusted job that names nobody", "distil-job-open.json", "bad_providers",
			func(r m) { r["body"].(m)["placement"] = "trusted" }},
		{"local licence sent to the network", "distil-plan.json", "licence_local_only",
			func(r m) { r["body"].(m)["scope"], r["body"].(m)["reach"] = "local_only", "network" }},
		{"refused licence", "distil-plan.json", "licence_refused",
			func(r m) { r["body"].(m)["scope"] = "refused" }},
		{"model teaches itself", "distil-plan.json", "same_model",
			func(r m) { r["body"].(m)["student"] = r["body"].(m)["teacher"] }},
		{"later record without a predecessor", "distil-result.json", "bad_chain",
			func(r m) { delete(r["chain"].(m), "prev") }},
		{"terminal codes in a model name", "distil-plan.json", "bad_teacher",
			func(r m) { at(r["body"], "teacher")["name"] = "a\x1b[2J" }},
		{"a held-out part that leaves nothing to train on", "distil-job-heldout.json", "bad_data",
			func(r m) { at(r["body"], "data")["heldout_rows"] = at(r["body"], "data")["rows"] }},
		{"a job without rows", "distil-job-open.json", "bad_data",
			func(r m) { at(r["body"], "data")["rows"] = int64(0) }},
		{"a job with more data than a job may have", "distil-job-open.json", "bad_data",
			func(r m) { at(r["body"], "data")["bytes"] = maxLoraData + 1 }},
		{"unchanged claim", "distil-claim.json", "", func(m) {}},
		{"a claim that holds the job for weeks", "distil-claim.json", "claim_too_long",
			func(r m) { r["body"].(m)["valid_until"] = "2027-01-22T20:00:00Z" }},
		{"a claim without an end", "distil-claim.json", "bad_valid_until",
			func(r m) { r["body"].(m)["valid_until"] = "tomorrow" }},
		{"a claim with a machine card that is no content id", "distil-claim.json", "bad_host_card",
			func(r m) { r["body"].(m)["host_card"] = "my fast PC" }},
		{"unchanged LoRA result", "distil-trained.json", "", func(m) {}},
		{"kept without numbers", "distil-trained.json", "gate_not_passed",
			func(r m) { delete(r["body"].(m), "loss") }},
		{"kept although the loss rose", "distil-trained.json", "gate_not_passed",
			func(r m) { at(r["body"], "loss")["after_micro"] = int64(2_100_000) }},
		{"a negative loss", "distil-trained.json", "bad_loss",
			func(r m) { at(r["body"], "loss")["after_micro"] = int64(-1) }},
		{"kept without a receipt", "distil-trained.json", "bad_kept",
			func(r m) { delete(r["body"].(m), "receipt_cid") }},
		{"an adapter beside a failure", "distil-trained-failed.json", "bad_kept",
			func(r m) { r["body"].(m)["adapter_cid"] = CIDOf([]byte("adapter")) }},
		{"free text as a reason", "distil-trained-failed.json", "bad_reason",
			func(r m) { r["body"].(m)["reason"] = "see http://example.invalid" }},
		{"a word for whether the data is gone that is no yes or no", "distil-trained.json", "bad_data_wiped",
			func(r m) { r["body"].(m)["data_wiped"] = "yes" }},
		{"unchanged verdict", "distil-verdict.json", "", func(m) {}},
		{"accepted without measuring", "distil-verdict.json", "bad_rows",
			func(r m) { r["body"].(m)["heldout_rows"] = int64(0) }},
		{"accepted without a loss", "distil-verdict.json", "gate_not_passed",
			func(r m) { delete(r["body"].(m), "loss"); r["body"].(m)["heldout_rows"] = int64(0) }},
		{"accepted although the loss did not fall", "distil-verdict.json", "gate_not_passed",
			func(r m) { at(r["body"], "loss")["after_micro"] = int64(1_990_000) }},
		{"accepted and refused at once", "distil-verdict.json", "bad_accepted",
			func(r m) { r["body"].(m)["accepted"] = false }},
		{"a verdict on nothing", "distil-verdict.json", "bad_result_cid",
			func(r m) { r["body"].(m)["result_cid"] = "" }},
		{"unchanged replay", "distil-replay.json", "", func(m) {}},
		{"two machines far apart that agree", "distil-replay.json", "bad_agrees",
			func(r m) { r["body"].(m)["distance_micro"] = int64(20_001) }},
		{"the largest distance of rounding", "distil-replay.json", "",
			func(r m) { r["body"].(m)["distance_micro"] = int64(20_000) }},
		{"a mismatch over a small distance", "distil-replay.json", "bad_agrees",
			func(r m) { r["body"].(m)["agrees"] = false }},
		{"an honest mismatch", "distil-replay.json", "",
			func(r m) { r["body"].(m)["agrees"], r["body"].(m)["distance_micro"] = false, int64(35_000) }},
		{"the same weights at a distance", "distil-replay.json", "bad_distance",
			func(r m) { r["body"].(m)["same_weights"] = true }},
		{"further apart than two changes can be", "distil-replay.json", "bad_distance",
			func(r m) { r["body"].(m)["agrees"], r["body"].(m)["distance_micro"] = false, int64(2_000_001) }},
		{"a negative distance", "distil-replay.json", "bad_distance",
			func(r m) { r["body"].(m)["distance_micro"] = int64(-1) }},
		{"a result compared with itself", "distil-replay.json", "bad_second_cid",
			func(r m) { r["body"].(m)["second_cid"] = r["body"].(m)["result_cid"] }},
		{"unchanged effect", "distil-effect.json", "", func(m) {}},
		{"better although the wins are chance", "distil-effect.json", "bad_change",
			func(r m) { at(r["body"], "taught")["wins"], at(r["body"], "taught")["losses"] = int64(30), int64(20) }},
		{"better by less than 2 %", "distil-effect.json", "bad_change",
			func(r m) { at(r["body"], "taught")["gain_micro"] = int64(19_999) }},
		// 337 against 288 lies exactly on the bound, so it is no clear difference in either language.
		{"a tie on the bound called better", "distil-effect.json", "bad_change", func(r m) {
			a := at(r["body"], "taught")
			a["wins"], a["losses"], a["items"], run(a, 0)["items"] = int64(337), int64(288), int64(1000), int64(1000)
		}},
		{"one more win than the bound", "distil-effect.json", "", func(r m) {
			a := at(r["body"], "taught")
			a["wins"], a["losses"], a["items"], run(a, 0)["items"] = int64(338), int64(287), int64(1000), int64(1000)
		}},
		{"improved although something else got worse", "distil-effect.json", "bad_improved", func(r m) {
			o := other(r, 0)
			o["wins"], o["losses"], o["gain_micro"], o["change"] = int64(0), int64(10), int64(-100_000), "worse"
		}},
		{"a loss on another axis hidden behind a word", "distil-effect.json", "bad_change", func(r m) {
			o := other(r, 0)
			o["losses"], o["gain_micro"] = int64(10), int64(-100_000)
		}},
		{"modest about a real gain", "distil-effect.json", "bad_improved",
			func(r m) { r["body"].(m)["improved"] = false }},
		{"no other axis measured", "distil-effect.json", "bad_others",
			func(r m) { r["body"].(m)["others"] = []any{} }},
		{"the taught axis named as another one", "distil-effect.json", "bad_others",
			func(r m) { other(r, 0)["axis"] = "math" }},
		{"one axis twice", "distil-effect.json", "bad_others",
			func(r m) { r["body"].(m)["others"] = []any{other(r, 0), other(r, 0)} }},
		{"an axis nobody defined", "distil-effect.json", "bad_axis",
			func(r m) { other(r, 0)["axis"] = "charm" }},
		{"questions counted that no run holds", "distil-effect.json", "items_mismatch",
			func(r m) { at(r["body"], "taught")["items"] = int64(201) }},
		{"one benchmark twice", "distil-effect.json", "bad_runs", func(r m) {
			a := at(r["body"], "taught")
			a["runs"], a["items"] = []any{run(a, 0), run(a, 0)}, int64(400)
		}},
		{"one result as before and after", "distil-effect.json", "bad_runs", func(r m) {
			x := run(at(r["body"], "taught"), 0)
			x["after_result"] = x["before_result"]
		}},
		{"more decided questions than there are", "distil-effect.json", "bad_counts",
			func(r m) { at(r["body"], "taught")["losses"] = int64(181) }},
		{"a gain above all questions", "distil-effect.json", "bad_gain",
			func(r m) { at(r["body"], "taught")["gain_micro"] = int64(1_000_001) }},
		{"an adapter that is the base", "distil-effect.json", "bad_model_cid",
			func(r m) { r["body"].(m)["adapter_cid"] = r["body"].(m)["base_cid"] }},
		{"an effect with a missing count", "distil-effect.json", "bad_axis_change",
			func(r m) { delete(at(r["body"], "taught"), "losses") }},
		{"unknown field", "distil-plan.json", "unknown_field", func(r m) { r["body"].(m)["note"] = "x" }},
		{"unknown kind", "distil-plan.json", "unknown_format", func(r m) { r["format"] = "nexus-distil-plan-v2" }},
	} {
		rec, err := canonicalObject(vec(t, c.file))
		if err != nil {
			t.Fatal(err)
		}
		c.edit(rec)
		_, err = VerifyDistilRecord(signDistil(t, rec, sk), Policy{})
		if got := errText(err); got != c.code {
			t.Errorf("%s: got %q, want %q", c.name, got, c.code)
		}
	}
}

// signDistil replaces the signature of rec with one by sk over its format's domain.
func signDistil(t *testing.T, rec map[string]any, sk ed25519.PrivateKey) []byte {
	t.Helper()
	delete(rec, "sig")
	payload, err := Canonical(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec["sig"] = map[string]any{"public_key": hex.EncodeToString(sk.Public().(ed25519.PublicKey)),
		"signature": hex.EncodeToString(ed25519.Sign(sk, payload))}
	b, err := Canonical(rec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
