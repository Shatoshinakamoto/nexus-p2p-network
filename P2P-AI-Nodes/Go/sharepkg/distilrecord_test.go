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
	// Row-by-row answers (DST-14): two answers fewer of 300 in total, 20 won and 22 lost, is chance, so "kept" stands.
	paired, err := VerifyDistilRecord(vec(t, "distil-result-paired.json"), Policy{})
	if err != nil || !paired.Kept || paired.PlanCID != plan.CID || paired.Signer == res.Signer {
		t.Fatalf("paired result: %v %+v", err, paired)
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
		"distil-plan-hybrid.json", "distil-result-paired.json"} {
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
