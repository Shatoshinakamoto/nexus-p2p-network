package gateway

// bench_hf_store.go — what the Hugging Face benchmark API (NBS-39/41, bench_hf.go) keeps and reads back:
//
//  1. Model manifests. The canonical manifest {repo, revision, files} is written to GATEWAY_BENCH_RESULTS_DIR under its
//     own SHA-256, like a result record. The job's model CID contains that SHA-256, and the job line is in the signed
//     queue log, so the log already authenticates the manifest: nothing new has to be signed, and an edited file is
//     simply not found. With a shared queue (Redis) the other replicas read it the same way.
//  2. Scores. The JSON answer shows the score inside each finished shard's signed result record, and one combined score
//     when every shard is in.
//  3. Provider refusals and the licence rule.
//
// Inputs / trust boundary: files in the results folder, records uploaded by providers and Hugging Face's licence text
// (all UNTRUSTED). Outputs: manifests for leases and views, score objects for the JSON answer.
//
// Security controls: content addressing, re-hashed on every read (CWE-345, NIST SI-7); file names come only from a
// SHA-256, never from a request (CWE-22); scores only from records whose signature verifies and that name this job's
// model and benchmark (CWE-347, CWE-345); bounded caches and list sizes (CWE-770); licence rule fails closed
// (CWE-636). File reads and signature checks for a view run outside the queue lock, so a slow view cannot stall the
// queue (CWE-400).
//
// Dependencies: Go standard library; this repository's sharepkg (the record verifier, tested against Rust vectors) and
// internal/licence (the licence registry mirror).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchHFModelCache = 256    // manifests kept in memory; the rest is read from disk again (CWE-770)
	benchHFScoreCache = 20_000 // verified scores kept in memory, each about 300 bytes (CWE-770)
	benchHFMaxRefused = 256    // provider keys remembered per job (CWE-770)
)

// isHF reports whether the developer API made this job. The plain submit route refuses the prefix.
func (j *benchJob) isHF() bool { return strings.HasPrefix(j.RequestID, benchHFReqPrefix) }

// uploadRequired reports whether a provider must send the result record itself, not only its digest.
func (j *benchJob) uploadRequired() bool { return j.Verify || j.Reference != "" || j.isHF() }

// refuse remembers that provider key said it will never run this job. Memory only: after a restart the provider is
// asked once more. Caller holds b.mu.
func (j *benchJob) refuse(key string) {
	if j.refused == nil {
		j.refused = map[string]bool{}
	}
	if len(j.refused) < benchHFMaxRefused {
		j.refused[key] = true
	}
}

// ---- manifests ----

// putHFManifest stores the canonical manifest bytes under their SHA-256. canon was built by this gateway.
func (b *benchBook) putHFManifest(canon []byte) error {
	digest := sha256Hex(canon)
	if err := writeFileAtomic(filepath.Join(b.resultsDir, digest+".json"), canon); err != nil {
		return err
	}
	if b.sh != nil {
		b.sharedPutRecord(digest, canon)
	}
	return nil
}

// benchHFDigest returns the SHA-256 (hex) inside a model CID made by benchHFCID, or "" for any other CID.
func benchHFDigest(cid string) string {
	if len(cid) != 59 || cid[0] != 'b' {
		return ""
	}
	raw, err := benchHFB32.DecodeString(cid[1:])
	if err != nil || len(raw) != 36 || !bytes.Equal(raw[:4], []byte{0x01, 0x55, 0x12, 0x20}) {
		return ""
	}
	return hex.EncodeToString(raw[4:])
}

// hfManifest returns the checked manifest behind a model CID, or nil when it is missing or does not match.
//
// Security: recordBytes re-hashes the bytes against the digest from the signed job line (CWE-345); the content must
// then be exactly the canonical encoding with the same field rules as a fresh lookup (CWE-20). Caller holds b.mu.
func (b *benchBook) hfManifest(cid string) *benchHFManifest {
	if m := b.hfModels[cid]; m != nil {
		return m
	}
	digest := benchHFDigest(cid)
	if digest == "" {
		return nil
	}
	raw := b.recordBytes(digest)
	if raw == nil {
		return nil
	}
	var m benchHFManifest
	if json.Unmarshal(raw, &m) != nil || !benchHFManifestOK(&m) {
		return nil
	}
	if again, err := json.Marshal(&m); err != nil || !bytes.Equal(again, raw) {
		return nil
	}
	if len(b.hfModels) >= benchHFModelCache {
		for old := range b.hfModels { // any entry may go; it is read from disk again when needed
			delete(b.hfModels, old)
			break
		}
	}
	b.hfModels[cid] = &m
	return &m
}

// benchHFManifestOK applies the field rules of resolve to a stored manifest.
func benchHFManifestOK(m *benchHFManifest) bool {
	if !benchHFRepoRe.MatchString(m.Repo) || strings.Contains(m.Repo, "..") || !benchHFCommitRe.MatchString(m.Revision) ||
		len(m.Files) == 0 || len(m.Files) > benchHFMaxSibling {
		return false
	}
	for _, f := range m.Files {
		if !benchHFPathRe.MatchString(f.Path) || strings.Contains(f.Path, "..") || !benchHFHasExt(f.Path, benchHFSafeExt) ||
			!benchHFSHA256Re.MatchString(f.SHA256) || f.Size < 1 || f.Size > benchHFMaxFile {
			return false
		}
	}
	return sort.SliceIsSorted(m.Files, func(i, k int) bool { return m.Files[i].Path < m.Files[k].Path })
}

// ---- licence ----

// benchHFLicenceOK applies the providers' rule (benchprov/hf.go hfLicenceOK) to a model card's license and
// license_name: a registry or SPDX id in any letter case, without the flags `unknown` or `no-host`.
// The licence is the publisher's claim, not a legal check.
func benchHFLicenceOK(rawLic, rawName json.RawMessage) bool {
	var lic, name string
	_ = json.Unmarshal(rawLic, &lic) // a list or a missing value leaves "" and is refused
	_ = json.Unmarshal(rawName, &name)
	if lic = strings.TrimSpace(lic); strings.EqualFold(lic, "other") {
		lic = strings.TrimSpace(name) // Hugging Face's form for licences without an id
	}
	if lic == "" {
		return false
	}
	for _, id := range licence.LicenceIds() {
		if strings.EqualFold(lic, id) || strings.EqualFold(lic, licence.SPDXOf(id)) {
			return !licence.HasFlag(id, "unknown") && !licence.HasFlag(id, "no-host")
		}
	}
	return false
}

// ---- scores ----

// benchHFScore is what the answer needs from one verified record. The item list is reduced to its sum.
type benchHFScore struct {
	sum      sharepkg.BenchResult // ItemScoresMicro is dropped after summing
	hasItems bool
	itemSum  int64
	squares  *big.Int // sum of the squared item scores, for the standard error (OMS-N3); big: 10^7 items of 10^12
}

// benchHFScores caches scores by record digest. Only good records are cached: a missing one may arrive later.
type benchHFScores struct {
	mu sync.Mutex
	m  map[string]*benchHFScore
}

// benchHFTodo is one result entry that still needs its score: where to put it and which record to read.
type benchHFTodo struct {
	res                           Map
	digest, model, suite, verdict string
	repeats                       []string // records of independent re-runs of the same shard (OMS-N3)
}

// benchReadResult verifies record bytes for a job on model and suite. items: the record must have a score for every
// item, because it will be compared item by item. why is "" or a fixed refusal word.
//
// Security: full signature and canonical-form check (sharepkg.VerifyBenchResult, NEXUS_REQUIRE_PQ honoured), then the
// record must name this job's model and benchmark, so a real record of another model cannot stand in (CWE-347, CWE-345).
func benchReadResult(raw []byte, model, suite string, items bool) (*sharepkg.BenchResult, string) {
	r, err := sharepkg.VerifyBenchResult(raw, sharepkg.PolicyFromEnv())
	switch {
	case err != nil:
		return nil, "invalid_record"
	case r.ModelCID != model:
		return nil, "other_model"
	case r.Benchmark != suite:
		return nil, "other_benchmark"
	case items && len(r.ItemScoresMicro) == 0:
		return nil, "no_item_scores"
	}
	return r, ""
}

// benchHFReadScore reads the score of a record for a job on model and suite. why is as in benchReadResult.
func benchHFReadScore(raw []byte, model, suite string) (*benchHFScore, string) {
	r, why := benchReadResult(raw, model, suite, false)
	if why != "" {
		return nil, why
	}
	s := &benchHFScore{sum: *r, hasItems: len(r.ItemScoresMicro) > 0, squares: new(big.Int)}
	s.sum.ItemScoresMicro = nil
	sq := new(big.Int)
	for _, v := range r.ItemScoresMicro {
		// SECURITY: item scores are fractions of one; anything else is not combined (no overflow either, CWE-190).
		if v < 0 || v > 1_000_000 {
			s.hasItems, s.itemSum = false, 0
			break
		}
		s.itemSum += v
		s.squares.Add(s.squares, sq.SetInt64(v*v)) // v <= 10^6, so v*v fits
	}
	// Combining shards by item is only right when the record's value is the mean of its items.
	if d := s.itemSum/r.NItems - r.ValueMicro; d > 1 || d < -1 {
		s.hasItems = false
	}
	return s, ""
}

// score returns the verified score of t's record from the cache or the stored bytes.
func (c *benchHFScores) score(b *benchBook, t benchHFTodo) (*benchHFScore, string) {
	c.mu.Lock()
	s := c.m[t.digest]
	c.mu.Unlock()
	if s != nil {
		// The cache is keyed by record, so the job binding is checked again here.
		if s.sum.ModelCID != t.model {
			return nil, "other_model"
		}
		if s.sum.Benchmark != t.suite {
			return nil, "other_benchmark"
		}
		return s, ""
	}
	raw := b.recordBytes(t.digest) // uses only fields that never change after start-up, so no queue lock is needed
	if raw == nil {
		return nil, "no_record"
	}
	s, why := benchHFReadScore(raw, t.model, t.suite)
	if why != "" {
		return nil, why
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*benchHFScore{}
	}
	if len(c.m) >= benchHFScoreCache {
		for old := range c.m {
			delete(c.m, old)
			break
		}
	}
	c.m[t.digest] = s
	return s, ""
}

// hfFillScores adds score / score_status to every result entry of out, and the combined score to out["score"].
//
// The combined score is the mean over all items of all shards. It is given only when every primary shard is finished,
// no shard's verdict puts its record in doubt, and all records used the same benchmark version, item set and settings
// (another seed picks other items); otherwise
// it stays null. No interval is stated for it, because the records do not say how to combine theirs; its standard
// error is computed here from the items themselves (OMS-N3).
//
// A result entry gets `repeats` when at least one re-run of its shard verified and scored the same items: the mean and
// the standard error over the runs. A shard in doubt gets none.
func (b *benchBook) hfFillScores(c *benchHFScores, out Map, todo []benchHFTodo) {
	total, _ := out["shards"].(Map)["total"].(int)
	combine := len(todo) == total && total > 0
	var first *benchHFScore
	var sum, n int64
	squares := new(big.Int)
	for _, t := range todo {
		s, why := c.score(b, t)
		if why != "" {
			t.res["score"], t.res["score_status"] = nil, why
			combine = false
			continue
		}
		t.res["score"], t.res["score_status"] = s.view(), "ok"
		t.res["signer_key"] = s.sum.ProducerKey
		switch t.verdict {
		case "pending", "disputed", "needs_attention", "calibration_failed": // the same set bench_federation.go holds back
			combine = false
		default:
			if v := c.repeats(b, t, s); v != nil {
				t.res["repeats"] = v
			}
		}
		if first == nil {
			first = s
		}
		if !s.hasItems || s.sum.Settings() != first.sum.Settings() {
			combine = false
		}
		sum, n = sum+s.itemSum, n+s.sum.NItems // at most 256 shards of 10^7 items of 10^6: fits int64 (CWE-190)
		squares.Add(squares, s.squares)
	}
	if combine {
		se, okSE := seMicro(n, big.NewInt(sum), squares)
		out["score"] = Map{"value_micro": sum / n, "se_micro": seOrNil(se, okSE), "text": valueSE(sum/n, se, okSE), "n_items": n, "benchmark": first.sum.Benchmark,
			"benchmark_version": first.sum.BenchmarkVersion, "data_sha256": first.sum.DataSHA256, "method": "item_mean"}
	}
}

// repeats is the spread over t's record and the verified re-runs of the same shard, or nil when there is none.
//
// Security: each re-run passes the same checks as the record itself, and only runs of the same benchmark version, item
// set and item count count as repeats (CWE-345), so an unrelated record cannot shift the mean.
func (c *benchHFScores) repeats(b *benchBook, t benchHFTodo, s *benchHFScore) Map {
	values := []int64{s.sum.ValueMicro}
	for _, d := range t.repeats {
		if d == t.digest {
			continue
		}
		o, why := c.score(b, benchHFTodo{digest: d, model: t.model, suite: t.suite})
		if why != "" || o.sum.BenchmarkVersion != s.sum.BenchmarkVersion || o.sum.DataSHA256 != s.sum.DataSHA256 ||
			o.sum.NItems != s.sum.NItems {
			continue
		}
		values = append(values, o.sum.ValueMicro)
	}
	return repeatsView(values)
}

// view is the `score` object of one result entry (docs/files/nexus-bench-api-v1.md).
func (s *benchHFScore) view() Map {
	r := &s.sum
	se, okSE := int64(0), false
	if s.hasItems {
		se, okSE = seMicro(r.NItems, big.NewInt(s.itemSum), s.squares)
	}
	m := Map{"value_micro": r.ValueMicro, "se_micro": seOrNil(se, okSE), "text": valueSE(r.ValueMicro, se, okSE), "ci_low_micro": nil, "ci_high_micro": nil, "n_items": r.NItems,
		"benchmark_version": benchHFText(r.BenchmarkVersion), "data_sha256": r.DataSHA256,
		"hardware": benchHFText(r.Hardware), "created_at": r.CreatedAt, "post_quantum": r.Hybrid}
	if r.CILowMicro != nil && r.CIHighMicro != nil {
		m["ci_low_micro"], m["ci_high_micro"] = *r.CILowMicro, *r.CIHighMicro
	}
	return m
}

// benchHFText cuts provider-written text to 128 characters and drops control and format characters, so a client that
// prints it cannot be sent terminal escapes or hidden text (CWE-150, CWE-1007).
func benchHFText(s string) string {
	out := make([]rune, 0, 64)
	for _, r := range s {
		if len(out) == 128 {
			break
		}
		if unicode.IsPrint(r) {
			out = append(out, r)
		}
	}
	return string(out)
}
