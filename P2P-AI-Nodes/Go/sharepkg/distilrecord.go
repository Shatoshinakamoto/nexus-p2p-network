// File: P2P-AI-Nodes/Go/sharepkg/distilrecord.go
// Purpose: the Go reader of the signed distillation ledger records of nexus-engine (crates/nexus-distil/src/record.rs
// and service.rs): `nexus-distil-plan-v1` (which model teaches which, and why), `-result-v1` (what the training did),
// `-check-v1` (another peer measured it again), and claim.rs: `nexus-lora-job-v1` (a LoRA training job), `-claim-v1` (a
// provider takes it), `-result-v1` (what its training did) and `-verdict-v1` (the requester's own measurement);
// replay.rs `nexus-lora-replay-v1` (two machines did the same training) and effect.rs `nexus-distil-effect-v1` (public
// benchmarks without and with an adapter). Plan rows DST-10, LTS-6, LTS-7 and DST-8,
// docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md. A gateway or node uses it to relay only records their signer
// really wrote.
//
// Inputs / trust boundary: record bytes from peers and other gateways (UNTRUSTED).
// Outputs: a short summary with the record's CID, signer and place in the signer's chain, or a fixed refusal code.
//
// Security controls: CWE-347 / NIST SI-7 (Ed25519, or Ed25519 AND ML-DSA-65, over the canonical record without `sig`;
// the format id is the signature domain, so one kind never passes as another), CWE-757 (NEXUS_REQUIRE_PQ honoured),
// CWE-20 / CWE-400 (64 KiB cap, integers only, exact key sets), CWE-200 / NIST AC-4 (a job whose data may not leave
// the requester's machine is refused, so it cannot be relayed), CWE-345 (a result that fails the training gate cannot
// say "kept", a verdict cannot say "accepted", and `agrees` and `improved` must follow from the numbers), CWE-613 (a
// claim binds a job for seven days at most), NIST AU-10 (chain position).
// Dependencies: Go standard library only (through sharepkg.go).
package sharepkg

import (
	"errors"
	"math/big"
	"regexp"
	"time"
)

// Record kinds; each format id is also the signature domain.
const (
	DistilPlanFormat   = "nexus-distil-plan-v1"
	DistilResultFormat = "nexus-distil-result-v1"
	DistilCheckFormat  = "nexus-distil-check-v1"
	LoraJobFormat      = "nexus-lora-job-v1"
	LoraClaimFormat    = "nexus-lora-claim-v1"
	LoraResultFormat   = "nexus-lora-result-v1"
	LoraVerdictFormat  = "nexus-lora-verdict-v1"
	LoraReplayFormat   = "nexus-lora-replay-v1"
	DistilEffectFormat = "nexus-distil-effect-v1"
)

// MaxDistilRecord is the largest record accepted (record.rs MAX_RECORD).
const MaxDistilRecord = 64 * 1024

// maxLoraData is the largest training file a job may describe (service.rs MAX_DATA).
const maxLoraData = int64(64) << 30

// MaxClaimAge is the longest time a provider may hold a job (claim.rs MAX_CLAIM_SECS).
const MaxClaimAge = 7 * 24 * time.Hour

// distilCodeRe is a fixed reason code (record.rs code_ok), so no free text travels in it.
var distilCodeRe = regexp.MustCompile(`^[a-z_]{1,64}$`)

// maxSafeInt is the first integer JSON readers with 53-bit numbers may change.
const maxSafeInt = int64(1) << 53

// DistilRecord is what a verified ledger record says, in short.
type DistilRecord struct {
	Kind      string // one of the format ids above
	CID       string // of the signed bytes; how other records cite this one
	Signer    string // Ed25519 public key, lowercase hex
	Hybrid    bool   // Ed25519 + ML-DSA-65
	Seq       int64  // place in the signer's chain
	Prev      string // CID of the signer's record before this one; empty at Seq 0
	CreatedAt string

	TeacherCID string   // plan
	StudentCID string   // plan
	Axis       string   // plan: the ability the teacher proved to be better at
	Reach      string   // plan: `local` (one benchmark producer was enough) or `network`
	PlanCID    string   // result; also a job that distils
	ResultCID  string   // check and LoRA verdict: the result it judges
	Kept       bool     // result: the adapter passed the gate. Check: the checker's numbers pass it too. Verdict: accepted
	AdapterCID string   // result and LoRA result: only when kept
	BaseCID    string   // job
	Placement  string   // job: `trusted` or `open`; a `local` job is refused
	Providers  []string // job: the signing keys that may train it, when Placement is `trusted`
	PriceCap   int64    // job: the most credits the requester spends on it
	ExpiresAt  string   // job: the last moment to start. Claim: the last moment for the data to arrive

	JobCID     string // LoRA claim and LoRA result
	ClaimCID   string // LoRA result
	DataKeyCID string // LoRA claim: the key statement the data must be sealed to
	HostCard   string // LoRA claim: the machine's benchmark card, when the job asked for a proven score
	ReceiptCID string // LoRA result: the replay receipt, only when kept
	Reason     string // LoRA result and LoRA verdict: a fixed code
	Rows       int64  // LoRA verdict: rows the requester measured on

	SecondCID     string // LoRA replay: the other machine's result; ResultCID is the one that was checked
	Agrees        bool   // LoRA replay: the two adapters are the same but for rounding
	DistanceMicro int64  // LoRA replay: how far they are apart, millionths
	Improved      bool   // effect: better on the taught Axis and on no other axis worse
}

// VerifyDistilRecord checks record bytes of any of the nine kinds. Refusal codes: `too_big`, `bad_json`,
// `not_canonical`, `unknown_format`, `unknown_field`, `bad_<field>`, `bad_chain`, `gate_not_passed`, `licence_refused`,
// `licence_local_only`, `data_may_not_leave`, `claim_too_long`, `items_mismatch`, `unsigned`, `malformed`,
// `bad_signature`, `pq_required`.
//
// Security: this is a relay check. It proves who wrote the record and enforces the rules that protect other people
// (data class, licence scope, gate). It does not prove that the teacher is better: `nexus-distil audit` recomputes a
// plan from the benchmark records it cites, and every peer that acts on a plan must run it.
func VerifyDistilRecord(b []byte, pol Policy) (*DistilRecord, error) {
	// SECURITY: size cap before parsing (CWE-400).
	if len(b) > MaxDistilRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "chain", "body", "sig"}, nil); e != nil {
		return nil, e
	}
	r := &DistilRecord{CID: CIDOf(b)}
	r.Kind, _ = obj["format"].(string)
	if err := r.chain(obj["chain"]); err != nil {
		return nil, err
	}
	body, ok := obj["body"].(map[string]any)
	if !ok {
		return nil, errors.New("bad_body")
	}
	switch r.Kind {
	case DistilPlanFormat:
		err = r.plan(body)
	case DistilResultFormat:
		err = r.result(body)
	case DistilCheckFormat:
		err = r.check(body)
	case LoraJobFormat:
		err = r.job(body)
	case LoraClaimFormat:
		err = r.claim(body)
	case LoraResultFormat:
		err = r.trained(body)
	case LoraVerdictFormat:
		err = r.verdict(body)
	case LoraReplayFormat:
		err = r.replay(body)
	case DistilEffectFormat:
		err = r.effect(body)
	default:
		err = errors.New("unknown_format")
	}
	if err != nil {
		return nil, err
	}
	// SECURITY: the domain is the format, so a signature for one kind never passes as another (CWE-347).
	if r.Signer, r.Hybrid, err = verifySig(obj, r.Kind, pol); err != nil {
		return nil, err
	}
	return r, nil
}

// chain reads the record's place in its signer's chain (record.rs Link).
func (r *DistilRecord) chain(v any) error {
	c, ok := v.(map[string]any)
	if !ok || keys(c, []string{"seq", "created_at"}, []string{"prev"}) != nil {
		return errors.New("bad_chain")
	}
	seq, ok := c["seq"].(int64)
	prev, hasPrev := c["prev"]
	r.Seq, r.CreatedAt = seq, text(c, "created_at")
	r.Prev, _ = prev.(string)
	// SECURITY: only the first record has no predecessor, so a cut chain is visible (NIST AU-10).
	if !ok || seq < 0 || seq >= maxSafeInt || (seq == 0) == hasPrev || (hasPrev && !ValidCID(r.Prev)) {
		return errors.New("bad_chain")
	}
	if !timeOK(r.CreatedAt) {
		return errors.New("bad_created_at")
	}
	return nil
}

// plan reads record.rs Plan.
func (r *DistilRecord) plan(b map[string]any) error {
	if e := keys(b, []string{"teacher", "student", "signature", "axis", "reach", "evidence", "wins", "losses", "items",
		"gain_micro", "scope", "duties", "mode", "generation"}, nil); e != nil {
		return e
	}
	for k, dst := range map[string]*string{"teacher": &r.TeacherCID, "student": &r.StudentCID} {
		m, ok := b[k].(map[string]any)
		if !ok || keys(m, []string{"cid", "name", "licence"}, nil) != nil || !ValidCID(text(m, "cid")) ||
			!plainText(text(m, "name"), 1, 200) || !plainText(text(m, "licence"), 1, 100) {
			return errors.New("bad_" + k)
		}
		*dst = text(m, "cid")
	}
	if r.TeacherCID == r.StudentCID {
		return errors.New("same_model")
	}
	r.Axis, r.Reach = text(b, "axis"), text(b, "reach")
	if !benchIDRe.MatchString(r.Axis) {
		return errors.New("bad_axis")
	}
	if r.Reach != "local" && r.Reach != "network" {
		return errors.New("bad_reach")
	}
	// A plan without named benchmark records cannot be recomputed by anyone.
	if l, ok := b["evidence"].([]any); !ok || len(l) < 1 || len(l) > 64 {
		return errors.New("bad_evidence")
	}
	if g, ok := b["generation"].(int64); !ok || g < 1 || g > 3 {
		return errors.New("too_many_generations")
	}
	// SECURITY: terms that forbid training or passing the student on stop here (record.rs Plan::check).
	switch scope := text(b, "scope"); {
	case scope != "shareable" && scope != "local_only":
		return errors.New("licence_refused")
	case scope == "local_only" && r.Reach == "network":
		return errors.New("licence_local_only")
	}
	return nil
}

// result reads record.rs Outcome and its Run.
func (r *DistilRecord) result(b map[string]any) error {
	if e := keys(b, []string{"plan_cid", "run"}, nil); e != nil {
		return e
	}
	if r.PlanCID = text(b, "plan_cid"); !ValidCID(r.PlanCID) {
		return errors.New("bad_plan_cid")
	}
	run, ok := b["run"].(map[string]any)
	if !ok {
		return errors.New("bad_run")
	}
	if e := keys(run, []string{"mode", "teacher_base", "student_base", "train_sha256", "heldout_sha256", "train_rows",
		"heldout_rows", "settings", "loss_before_micro", "loss_after_micro", "kept", "reason", "overlap_checked",
		"rows_removed", "hardware", "wall_ms"}, []string{"answers", "adapter_cid"}); e != nil {
		return e
	}
	for _, k := range []string{"teacher_base", "student_base", "train_sha256", "heldout_sha256"} {
		if !lowerHex(text(run, k), 64) {
			return errors.New("bad_" + k)
		}
	}
	// SECURITY: judged on its own training rows, memorising would pass as learning (CWE-345).
	if text(run, "train_sha256") == text(run, "heldout_sha256") {
		return errors.New("same_rows")
	}
	if !plainText(text(run, "hardware"), 1, 200) {
		return errors.New("bad_hardware")
	}
	passes, err := distilGate(run)
	if err != nil {
		return err
	}
	kept, isBool := run["kept"].(bool)
	_, named := run["adapter_cid"]
	r.Kept, r.AdapterCID = kept, text(run, "adapter_cid")
	if !isBool || named != kept || kept != (text(run, "reason") == "kept") || (named && !ValidCID(r.AdapterCID)) {
		return errors.New("bad_kept")
	}
	// SECURITY: nobody can sign "kept" over numbers that fail the gate.
	if kept && !passes {
		return errors.New("gate_not_passed")
	}
	return nil
}

// check reads record.rs Check; `agrees` must follow from the checker's own numbers.
func (r *DistilRecord) check(b map[string]any) error {
	if e := keys(b, []string{"result_cid", "heldout_sha256", "loss_before_micro", "loss_after_micro", "agrees",
		"hardware"}, []string{"answers"}); e != nil {
		return e
	}
	if r.ResultCID = text(b, "result_cid"); !ValidCID(r.ResultCID) {
		return errors.New("bad_result_cid")
	}
	if !lowerHex(text(b, "heldout_sha256"), 64) {
		return errors.New("bad_heldout_sha256")
	}
	if !plainText(text(b, "hardware"), 1, 200) {
		return errors.New("bad_hardware")
	}
	passes, err := distilGate(b)
	if err != nil {
		return err
	}
	agrees, ok := b["agrees"].(bool)
	if !ok || agrees != passes {
		return errors.New("bad_agrees")
	}
	r.Kept = agrees
	return nil
}

// job reads service.rs LoraJob as a relay may see it.
//
// Security: a job marked local never has a reason to travel, and private data never leaves its machine, so both are
// refused here even when correctly signed (CWE-200, NIST AC-4).
func (r *DistilRecord) job(b map[string]any) error {
	if e := keys(b, []string{"base_cid", "data", "placement", "providers", "settings", "needs", "price_cap",
		"expires_at"}, []string{"distil"}); e != nil {
		return e
	}
	r.BaseCID, r.Placement, r.ExpiresAt = text(b, "base_cid"), text(b, "placement"), text(b, "expires_at")
	if !ValidCID(r.BaseCID) {
		return errors.New("bad_base_cid")
	}
	d, ok := b["data"].(map[string]any)
	if !ok || keys(d, []string{"sha256", "bytes", "rows", "class"}, []string{"heldout_rows"}) != nil ||
		!lowerHex(text(d, "sha256"), 64) {
		return errors.New("bad_data")
	}
	size, ok1 := d["bytes"].(int64)
	rows, ok2 := d["rows"].(int64)
	if !ok1 || !ok2 || size < 1 || size > maxLoraData || rows < 1 || rows > size {
		return errors.New("bad_data")
	}
	// At least one row must be left to train on.
	if v, has := d["heldout_rows"]; has {
		if n, ok := v.(int64); !ok || n < 1 || n >= rows {
			return errors.New("bad_data")
		}
	}
	providers, ok := strList(b["providers"], 32)
	if !ok {
		return errors.New("bad_providers")
	}
	for i, p := range providers {
		if !lowerHex(p, 64) || (i > 0 && providers[i-1] >= p) {
			return errors.New("bad_providers")
		}
	}
	r.Providers = providers
	class := text(d, "class")
	switch {
	case r.Placement == "trusted" && (class == "trusted" || class == "public"):
		if len(providers) == 0 {
			return errors.New("bad_providers")
		}
	case r.Placement == "open" && class == "public":
		if len(providers) != 0 {
			return errors.New("bad_providers")
		}
	default:
		return errors.New("data_may_not_leave")
	}
	if v, has := b["distil"]; has {
		p, ok := v.(map[string]any)
		if !ok || keys(p, []string{"plan_cid", "mode"}, nil) != nil || !ValidCID(text(p, "plan_cid")) {
			return errors.New("bad_plan_cid")
		}
		r.PlanCID = text(p, "plan_cid")
	}
	n, ok := b["price_cap"].(int64)
	if r.PriceCap = n; !ok || n < 0 || n >= maxSafeInt {
		return errors.New("bad_price_cap")
	}
	if !timeOK(r.ExpiresAt) {
		return errors.New("bad_expires_at")
	}
	return nil
}

// claim reads claim.rs LoraClaim: a provider says that it will train a job when the data reaches it in time.
//
// Security: a claim is a promise, not a right to the data; the requester alone decides who gets it. A claim that would
// hold a job longer than MaxClaimAge is refused here too, so a relay never carries one (CWE-613).
func (r *DistilRecord) claim(b map[string]any) error {
	if e := keys(b, []string{"job_cid", "data_key", "valid_until"}, []string{"host_card"}); e != nil {
		return e
	}
	r.JobCID, r.DataKeyCID, r.ExpiresAt = text(b, "job_cid"), text(b, "data_key"), text(b, "valid_until")
	if !ValidCID(r.JobCID) {
		return errors.New("bad_job_cid")
	}
	if !ValidCID(r.DataKeyCID) {
		return errors.New("bad_data_key")
	}
	if v, has := b["host_card"]; has {
		if r.HostCard, _ = v.(string); !ValidCID(r.HostCard) {
			return errors.New("bad_host_card")
		}
	}
	until, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if !timeOK(r.ExpiresAt) || err != nil {
		return errors.New("bad_valid_until")
	}
	made, err := time.Parse(time.RFC3339, r.CreatedAt)
	if err != nil || until.Sub(made) > MaxClaimAge {
		return errors.New("claim_too_long")
	}
	return nil
}

// trained reads claim.rs LoraResult: what the provider's training did, failures included.
func (r *DistilRecord) trained(b map[string]any) error {
	if e := keys(b, []string{"job_cid", "claim_cid", "kept", "reason", "data_wiped", "hardware", "wall_ms"},
		[]string{"loss", "adapter_cid", "receipt_cid"}); e != nil {
		return e
	}
	r.JobCID, r.ClaimCID, r.Reason = text(b, "job_cid"), text(b, "claim_cid"), text(b, "reason")
	if !ValidCID(r.JobCID) {
		return errors.New("bad_job_cid")
	}
	if !ValidCID(r.ClaimCID) {
		return errors.New("bad_claim_cid")
	}
	passes, err := loraGate(b)
	if err != nil {
		return err
	}
	if !distilCodeRe.MatchString(r.Reason) {
		return errors.New("bad_reason")
	}
	if !plainText(text(b, "hardware"), 1, 200) {
		return errors.New("bad_hardware")
	}
	if _, ok := b["data_wiped"].(bool); !ok {
		return errors.New("bad_data_wiped")
	}
	if n, ok := b["wall_ms"].(int64); !ok || n < 0 || n >= maxSafeInt {
		return errors.New("bad_wall_ms")
	}
	kept, isBool := b["kept"].(bool)
	_, adapter := b["adapter_cid"]
	_, receipt := b["receipt_cid"]
	if !isBool || kept != (r.Reason == "kept") || adapter != kept || receipt != kept {
		return errors.New("bad_kept")
	}
	// SECURITY: nobody can sign "kept" over numbers that fail the gate, or without numbers (CWE-345).
	if kept && !passes {
		return errors.New("gate_not_passed")
	}
	r.Kept, r.AdapterCID, r.ReceiptCID = kept, text(b, "adapter_cid"), text(b, "receipt_cid")
	if kept && !ValidCID(r.AdapterCID) {
		return errors.New("bad_adapter_cid")
	}
	if kept && !ValidCID(r.ReceiptCID) {
		return errors.New("bad_receipt_cid")
	}
	return nil
}

// verdict reads claim.rs LoraVerdict: the requester measured the adapter on rows the provider never saw.
//
// Security: credits and a provider's standing hang on `accepted`, so it must follow from the signed numbers (CWE-345).
// The reader of a verdict must still check that it is signed by the key that signed the job.
func (r *DistilRecord) verdict(b map[string]any) error {
	if e := keys(b, []string{"result_cid", "heldout_rows", "accepted", "reason"}, []string{"loss", "answers"}); e != nil {
		return e
	}
	r.ResultCID, r.Reason = text(b, "result_cid"), text(b, "reason")
	if !ValidCID(r.ResultCID) {
		return errors.New("bad_result_cid")
	}
	passes, err := loraGate(b)
	if err != nil {
		return err
	}
	if !distilCodeRe.MatchString(r.Reason) {
		return errors.New("bad_reason")
	}
	_, measured := b["loss"]
	n, ok := b["heldout_rows"].(int64)
	if r.Rows = n; !ok || n < 0 || n >= maxSafeInt || (n > 0) != measured {
		return errors.New("bad_rows")
	}
	accepted, ok := b["accepted"].(bool)
	if !ok || accepted != (r.Reason == "accepted") {
		return errors.New("bad_accepted")
	}
	if accepted && !passes {
		return errors.New("gate_not_passed")
	}
	r.Kept = accepted
	return nil
}

// maxReplayDistance is the largest distance of two honest trainings, in millionths (replay.rs MAX_DISTANCE_MICRO).
const maxReplayDistance = int64(20_000)

// replay reads replay.rs LoraReplay: the requester had the same training done by two machines and compared the adapters.
//
// Security: a provider's standing hangs on `agrees`, so it must follow from the signed distance (CWE-345). Whether the
// signer ordered both jobs is for the reader that holds the ledger.
func (r *DistilRecord) replay(b map[string]any) error {
	if e := keys(b, []string{"result_cid", "second_cid", "same_weights", "distance_micro", "agrees"}, nil); e != nil {
		return e
	}
	if r.ResultCID = text(b, "result_cid"); !ValidCID(r.ResultCID) {
		return errors.New("bad_result_cid")
	}
	if r.SecondCID = text(b, "second_cid"); !ValidCID(r.SecondCID) || r.SecondCID == r.ResultCID {
		return errors.New("bad_second_cid")
	}
	same, okS := b["same_weights"].(bool)
	d, okD := b["distance_micro"].(int64)
	// Two changes of size 1 that point in opposite directions are 2 apart; nothing can be further.
	if r.DistanceMicro = d; !okS || !okD || d < 0 || d > 2_000_000 || (same && d != 0) {
		return errors.New("bad_distance")
	}
	agrees, ok := b["agrees"].(bool)
	if r.Agrees = agrees; !ok || agrees != (d <= maxReplayDistance) {
		return errors.New("bad_agrees")
	}
	return nil
}

// distilAxes are the abilities a benchmark score can be about (nexus-bench profile.rs AXES).
var distilAxes = map[string]bool{"knowledge": true, "reasoning": true, "math": true, "coding": true, "agents": true,
	"instruction": true, "long_context": true, "language": true, "creativity": true, "perception": true,
	"alignment": true, "fidelity": true, "consistency": true, "editing": true, "retrieval": true, "truthfulness": true,
	"safety": true, "preference": true, "cross_modal": true}

// effect reads effect.rs Effect: the same benchmark questions answered without and with an adapter.
//
// Security: `change` and `improved` must follow from the signed counts (CWE-345). The counts themselves are only as
// honest as the signer until somebody recomputes them from the cited results (`nexus-distil audit --effect`).
func (r *DistilRecord) effect(b map[string]any) error {
	if e := keys(b, []string{"result_cid", "base_cid", "adapter_cid", "taught", "others", "improved"}, nil); e != nil {
		return e
	}
	r.ResultCID, r.BaseCID, r.AdapterCID = text(b, "result_cid"), text(b, "base_cid"), text(b, "adapter_cid")
	if !ValidCID(r.ResultCID) {
		return errors.New("bad_result_cid")
	}
	if !ValidCID(r.BaseCID) || !ValidCID(r.AdapterCID) || r.BaseCID == r.AdapterCID {
		return errors.New("bad_model_cid")
	}
	change, axis, err := axisChange(b["taught"])
	if err != nil {
		return err
	}
	r.Axis = axis
	others, ok := b["others"].([]any)
	if !ok || len(others) < 1 || len(others) >= len(distilAxes) {
		return errors.New("bad_others")
	}
	follows, last := change == "better", ""
	for _, o := range others {
		c, a, err := axisChange(o)
		if err != nil {
			return err
		}
		// Sorted, so no axis is there twice.
		if a <= last || a == axis {
			return errors.New("bad_others")
		}
		last, follows = a, follows && c != "worse"
	}
	improved, ok := b["improved"].(bool)
	if r.Improved = improved; !ok || improved != follows {
		return errors.New("bad_improved")
	}
	return nil
}

// axisChange reads effect.rs AxisChange and returns its word (`better`, `worse`, `no_clear_difference`) and axis.
func axisChange(v any) (string, string, error) {
	m, ok := v.(map[string]any)
	if !ok || keys(m, []string{"axis", "runs", "items", "wins", "losses", "gain_micro", "change"}, nil) != nil {
		return "", "", errors.New("bad_axis_change")
	}
	axis := text(m, "axis")
	if !distilAxes[axis] {
		return "", "", errors.New("bad_axis")
	}
	runs, ok := m["runs"].([]any)
	if !ok || len(runs) < 1 || len(runs) > 64 {
		return "", "", errors.New("bad_runs")
	}
	seen, sum := map[string]bool{}, int64(0)
	for _, v := range runs {
		run, ok := v.(map[string]any)
		if !ok || keys(run, []string{"benchmark", "items", "before_result", "after_result"}, nil) != nil {
			return "", "", errors.New("bad_runs")
		}
		name, before, after := text(run, "benchmark"), text(run, "before_result"), text(run, "after_result")
		n, ok := run["items"].(int64)
		// SECURITY: a benchmark named twice would count its questions twice (CWE-345).
		if !ok || n < 1 || n >= maxSafeInt || !benchIDRe.MatchString(name) || seen[name] || !ValidCID(before) ||
			!ValidCID(after) || before == after {
			return "", "", errors.New("bad_runs")
		}
		// At most 64 values below 2^53, so the sum cannot overflow.
		seen[name], sum = true, sum+n
	}
	items, ok := m["items"].(int64)
	if !ok || items != sum || items >= maxSafeInt {
		return "", "", errors.New("items_mismatch")
	}
	wins, okW := m["wins"].(int64)
	losses, okL := m["losses"].(int64)
	if !okW || !okL || wins < 0 || losses < 0 || wins > items || losses > items-wins {
		return "", "", errors.New("bad_counts")
	}
	gain, ok := m["gain_micro"].(int64)
	if !ok || gain < -1_000_000 || gain > 1_000_000 {
		return "", "", errors.New("bad_gain")
	}
	want := "no_clear_difference"
	switch {
	case distilProves(wins, losses, items, gain):
		want = "better"
	case distilProves(losses, wins, items, -gain):
		want = "worse"
	}
	if text(m, "change") != want {
		return "", "", errors.New("bad_change")
	}
	return want, axis, nil
}

// distilProves is select.rs proves with Rule::LOCAL: at least 100 questions, at least 6 of them decided differently, a
// gain of at least 2 %, and more wins than losses by more than chance.
func distilProves(wins, losses, items, gain int64) bool {
	return items >= 100 && wins+losses >= 6 && gain >= 20_000 && clearlyMore(wins, losses)
}

// loraGate is claim.rs passes: the same gate as distilGate on an optional `loss` object; no numbers never pass.
func loraGate(b map[string]any) (bool, error) {
	m := map[string]any{"loss_before_micro": int64(0), "loss_after_micro": int64(0)}
	if v, has := b["loss"]; has {
		l, ok := v.(map[string]any)
		if !ok || keys(l, []string{"before_micro", "after_micro"}, nil) != nil {
			return false, errors.New("bad_loss")
		}
		m["loss_before_micro"], m["loss_after_micro"] = l["before_micro"], l["after_micro"]
	}
	if a, has := b["answers"]; has {
		m["answers"] = a
	}
	// A loss of zero before the training never passes, which is what makes the missing loss fail.
	return distilGate(m)
}

// maxAnswerCount is the largest count a record can hold: the Rust reader stores these as 32-bit numbers.
const maxAnswerCount = int64(1)<<32 - 1

// distilGate is record.rs gate: the held-out loss fell by at least 1 % and the checked answers did not get worse.
//
// "Worse" depends on what the record holds (plan row DST-14). With the row-by-row counts `wins` (wrong before, right
// after) and `losses` (right before, wrong after), a lesson fails when the lost answers are more than chance explains.
// With the two totals alone, as in records made before those counts existed, the total may not fall.
//
// Security: integers only, so this reader and the Rust reader reach the same answer from the signed numbers (CWE-345);
// the row-by-row counts must add up to the totals, or a signer could show a small loss row by row and a large one in
// total.
func distilGate(m map[string]any) (bool, error) {
	before, ok1 := m["loss_before_micro"].(int64)
	after, ok2 := m["loss_after_micro"].(int64)
	if !ok1 || !ok2 || before < 0 || after < 0 || before > 100_000_000 || after > 100_000_000 {
		return false, errors.New("bad_loss")
	}
	bad := errors.New("bad_answers")
	if v, has := m["answers"]; has {
		a, ok := v.(map[string]any)
		if !ok || keys(a, []string{"n", "before", "after"}, []string{"wins", "losses"}) != nil {
			return false, bad
		}
		n, okN := a["n"].(int64)
		right, okB := a["before"].(int64)
		now, okA := a["after"].(int64)
		if !okN || !okB || !okA || n < 1 || n > maxAnswerCount || right < 0 || now < 0 || right > n || now > n {
			return false, bad
		}
		_, hasWins := a["wins"]
		_, hasLosses := a["losses"]
		switch {
		case hasWins != hasLosses:
			return false, bad
		case hasWins:
			wins, okW := a["wins"].(int64)
			losses, okL := a["losses"].(int64)
			// Every value is at most 2^32 here, so the sums cannot overflow.
			if !okW || !okL || wins < 0 || losses < 0 || losses > right || wins > n-right || right+wins != now+losses {
				return false, bad
			}
			if clearlyMore(losses, wins) {
				return false, nil
			}
		case now < right:
			return false, nil
		}
	}
	return before > 0 && (before-after)*1000 >= before*10, nil
}

// clearlyMore is answers.rs clearly_more: a rows against b rows is more than chance explains, which is the Wilson
// 95 % lower bound of a/(a+b) above one half, written without floating point as (a-b)^2 > 1.96^2 * (a+b).
//
// Security: big integers, so no input can overflow (CWE-190) and both readers agree to the last unit.
func clearlyMore(a, b int64) bool {
	if a <= b {
		return false
	}
	d := big.NewInt(a - b)
	left := new(big.Int).Mul(d, d)
	left.Mul(left, big.NewInt(10_000))
	right := new(big.Int).Mul(big.NewInt(38_416), big.NewInt(a+b))
	return left.Cmp(right) > 0
}

// text returns m[k] when it is a string, else "".
func text(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}
