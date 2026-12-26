// =============================================================================
// File: sharepkg/benchqueue.go
// Purpose: Go reader for the job, witness and claim records of the decentralized benchmark queue (nexus-engine
//
//	crates/nexus-bench/src/decentral.rs, plan section 8.7), and a signer for witness records. A gateway uses it
//	to accept jobs that travel between peers (NBS-35) and to say, with its own key, when it first saw a job,
//	which is what the peer network orders jobs by.
//
// Inputs / trust boundaries: record bytes from the peer network are UNTRUSTED.
// Outputs: the verified fields; signed witness bytes.
// Security controls (CWE-20, CWE-345, CWE-347, CWE-400; NIST SI-7, SI-10):
//   - CWE-400: size cap before parsing. CWE-20: canonical form, exact key set and every field rule of the Rust
//     writer (deny_unknown_fields, ranges, allow-lists, real calendar times).
//   - CWE-347 / CWE-345: Ed25519 or hybrid signature checked by verifySig (NEXUS_REQUIRE_PQ honoured); the job id is
//     the CID of the exact signed bytes, so a job cannot be changed without changing its id.
//   - SignRecord verifies what it signed before returning it (NIST SI-7).
//
// Dependencies: this package only. The rules are pinned to the Rust writer by testdata/bench-queue-vectors.json,
//
//	written by the real `nexus-bench queue sign-job|sign-witness`, and the claim rules (rank, winner) by
//	testdata/bench-claim-vectors.json, written by `nexus-bench queue sign-claim` and `queue winner`.
//
// =============================================================================
package sharepkg

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
)

const (
	// BenchJobFormat and BenchWitnessFormat name the two record formats (decentral.rs).
	BenchJobFormat     = "nexus-bench-job-v1"
	BenchWitnessFormat = "nexus-bench-witness-v1"
	// MaxBenchQueueRecord is the largest job or witness record accepted. A hybrid-signed one is about 11 KB.
	MaxBenchQueueRecord = 32 * 1024
	benchMaxShards      = 256
	benchMaxMB          = 64 * 1024 * 1024
)

var (
	benchTiers      = []string{"quick", "standard", "full"}
	benchModalities = []string{"text", "vision", "image", "video", "audio", "retrieval", "omni"}
)

// BenchJob is a verified job record.
type BenchJob struct {
	CID                       string // id of the job: CID of the signed bytes
	Key                       string // submitter's Ed25519 key, lowercase hex
	Hybrid                    bool
	ModelCID, PackCID         string
	Benchmark, Tier, Modality string
	Shards                    int64
	DiskMB, RAMMB, VRAMMB     int64
	VerifyPermille            int64
	PostedAt                  int64 // the submitter's own clock, seconds since 1970; never used alone for order
	ListingCID                string
}

// BenchWitness is a verified witness record: Key saw JobCID at SeenAt.
type BenchWitness struct {
	CID    string
	Key    string
	Hybrid bool
	JobCID string
	SeenAt int64
}

// VerifyBenchJob checks job record bytes. Refusal codes: `too_big`, `bad_json`, `not_canonical`, `unknown_field`,
// `bad_<field>`, `unsigned`, `malformed`, `bad_signature`, `pq_required`.
//
// Security: see the file header. The caller still decides whether it wants to run the job.
func VerifyBenchJob(b []byte, pol Policy) (*BenchJob, error) {
	if len(b) > MaxBenchQueueRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "model_cid", "pack_cid", "benchmark", "tier", "shards", "needs",
		"verify_permille", "posted_at", "sig"}, []string{"listing_cid"}); e != nil {
		return nil, e
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	if str("format") != BenchJobFormat {
		return nil, errors.New("bad_format")
	}
	j := &BenchJob{ModelCID: str("model_cid"), PackCID: str("pack_cid"), Benchmark: str("benchmark"), Tier: str("tier")}
	if !ValidCID(j.ModelCID) {
		return nil, errors.New("bad_model_cid")
	}
	if !ValidCID(j.PackCID) {
		return nil, errors.New("bad_pack_cid")
	}
	if !benchIDRe.MatchString(j.Benchmark) {
		return nil, errors.New("bad_benchmark")
	}
	if !contains(benchTiers, j.Tier) {
		return nil, errors.New("bad_tier")
	}
	var ok bool
	if j.Shards, ok = obj["shards"].(int64); !ok || j.Shards < 1 || j.Shards > benchMaxShards {
		return nil, errors.New("bad_shards")
	}
	needs, isMap := obj["needs"].(map[string]any)
	if !isMap || keys(needs, []string{"disk_mb", "ram_mb", "vram_mb", "modality"}, nil) != nil {
		return nil, errors.New("bad_needs")
	}
	for k, dst := range map[string]*int64{"disk_mb": &j.DiskMB, "ram_mb": &j.RAMMB, "vram_mb": &j.VRAMMB} {
		n, isInt := needs[k].(int64)
		if !isInt || n < 0 || n > benchMaxMB {
			return nil, errors.New("bad_needs")
		}
		*dst = n
	}
	if j.Modality, _ = needs["modality"].(string); !contains(benchModalities, j.Modality) {
		return nil, errors.New("bad_needs")
	}
	if j.VerifyPermille, ok = obj["verify_permille"].(int64); !ok || j.VerifyPermille < 0 || j.VerifyPermille > 1000 {
		return nil, errors.New("bad_verify_permille")
	}
	if j.PostedAt, ok = benchUnix(str("posted_at")); !ok {
		return nil, errors.New("bad_posted_at")
	}
	if v, has := obj["listing_cid"]; has {
		if j.ListingCID, _ = v.(string); !ValidCID(j.ListingCID) {
			return nil, errors.New("bad_listing_cid")
		}
	}
	if j.Key, j.Hybrid, err = verifySig(obj, BenchJobFormat, pol); err != nil {
		return nil, err
	}
	j.CID = CIDOf(b)
	return j, nil
}

// VerifyBenchWitness checks witness record bytes. Refusal codes as VerifyBenchJob.
func VerifyBenchWitness(b []byte, pol Policy) (*BenchWitness, error) {
	if len(b) > MaxBenchQueueRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "job_cid", "seen_at", "sig"}, nil); e != nil {
		return nil, e
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	if str("format") != BenchWitnessFormat {
		return nil, errors.New("bad_format")
	}
	w := &BenchWitness{JobCID: str("job_cid")}
	if !ValidCID(w.JobCID) {
		return nil, errors.New("bad_job_cid")
	}
	var ok bool
	if w.SeenAt, ok = benchUnix(str("seen_at")); !ok {
		return nil, errors.New("bad_seen_at")
	}
	if w.Key, w.Hybrid, err = verifySig(obj, BenchWitnessFormat, pol); err != nil {
		return nil, err
	}
	w.CID = CIDOf(b)
	return w, nil
}

// ---- claims (NBS-36): which provider runs a shard, decided without a server ----

const (
	// BenchClaimFormat names a provider's short lease on one shard of a job (decentral.rs ClaimRecord).
	BenchClaimFormat = "nexus-bench-claim-v1"
	// BenchMaxClaimSecs is the longest life of one claim; a longer lease is a newer claim.
	BenchMaxClaimSecs = 3600
	benchHoldClaims   = 3 // see BenchClaimStalled
)

var benchRoles = []string{"primary", "verify", "tiebreak"}

// BenchClaim is a verified claim record: NodeKey wants to run Shard of JobCID from ClaimedAt until ExpiresAt.
type BenchClaim struct {
	CID       string
	Key       string // signer; a claim only counts when it equals NodeKey
	Hybrid    bool
	JobCID    string
	Shard     int64
	Role      string
	NodeKey   string
	ClaimedAt int64
	ExpiresAt int64
	ResultCID string // re-run roles only
	Ticket    string // verify only
}

func benchHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// VerifyBenchClaim checks claim record bytes with every field rule of the Rust writer. Refusal codes as
// VerifyBenchJob, plus `bad_shard`, `bad_role`, `bad_node_key`, `bad_time`, `bad_result_cid`, `bad_ticket`,
// `bad_expiry`.
//
// Security: a claim is short-lived (CWE-400: no lease held forever) and proves only that its signer wants the
// shard. BenchClaimWinner decides who may run it.
func VerifyBenchClaim(b []byte, pol Policy) (*BenchClaim, error) {
	if len(b) > MaxBenchQueueRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "job_cid", "shard", "role", "node_key", "claimed_at", "expires_at", "sig"},
		[]string{"result_cid", "ticket"}); e != nil {
		return nil, e
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	if str("format") != BenchClaimFormat {
		return nil, errors.New("bad_format")
	}
	c := &BenchClaim{JobCID: str("job_cid"), Role: str("role"), NodeKey: str("node_key")}
	if !ValidCID(c.JobCID) {
		return nil, errors.New("bad_job_cid")
	}
	var ok bool
	if c.Shard, ok = obj["shard"].(int64); !ok || c.Shard < 0 || c.Shard >= benchMaxShards {
		return nil, errors.New("bad_shard")
	}
	if !contains(benchRoles, c.Role) {
		return nil, errors.New("bad_role")
	}
	if !benchHex(c.NodeKey, 64) {
		return nil, errors.New("bad_node_key")
	}
	var okA, okX bool
	c.ClaimedAt, okA = benchUnix(str("claimed_at"))
	c.ExpiresAt, okX = benchUnix(str("expires_at"))
	if !okA || !okX {
		return nil, errors.New("bad_time")
	}
	// SECURITY: a re-run names the result it checks; only `verify` carries a draw (CWE-20).
	res, hasRes := obj["result_cid"]
	if c.ResultCID, _ = res.(string); hasRes != (c.Role != "primary") || (hasRes && !ValidCID(c.ResultCID)) {
		return nil, errors.New("bad_result_cid")
	}
	tic, hasTic := obj["ticket"]
	if c.Ticket, _ = tic.(string); hasTic != (c.Role == "verify") || (hasTic && !benchHex(c.Ticket, 128)) {
		return nil, errors.New("bad_ticket")
	}
	if c.ExpiresAt <= c.ClaimedAt || c.ExpiresAt-c.ClaimedAt > BenchMaxClaimSecs {
		return nil, errors.New("bad_expiry")
	}
	if c.Key, c.Hybrid, err = verifySig(obj, BenchClaimFormat, pol); err != nil {
		return nil, err
	}
	c.CID = CIDOf(b)
	return c, nil
}

// BenchClaimRank is the rendezvous rank of a provider key for one shard: lower wins. 64 hex. Byte for byte the
// Rust `claim_rank`.
func BenchClaimRank(jobCID string, shard int64, role, nodeKey string) string {
	h := sha256.New()
	h.Write([]byte("NEXUS-BENCH-RANK-V1\n" + jobCID + "\n" + strconv.FormatInt(shard, 10) + "\n" + role + "\n" + nodeKey))
	return hex.EncodeToString(h.Sum(nil))
}

// BenchClaimQuery says which claims compete for a shard.
type BenchClaimQuery struct {
	JobCID    string
	Shard     int64
	Role      string   // "primary", "verify" or "tiebreak"
	Now       int64    // seconds since 1970
	Exclude   []string // node keys that may not take the role (already ran the shard, the job's submitter)
	Admitted  []string // node keys this peer admits; nil admits every key (see Security)
	ResultCID string   // re-run roles: the result being checked
	// VerifyPermille is the job's rate: a verify claim wins only with a draw that wins at this rate.
	VerifyPermille int64
}

// BenchClaimWinner returns the winning claim, or nil: the lowest rank among live claims that are signed by their own
// node key and pass the query. A provider runs a shard only while it is the winner.
//
// Security: the winner is a pure function of public records, so peers holding the same records and admission list
// agree without a lock (CWE-362). A rank alone does NOT stop a Sybil: fresh keys can be made until one ranks low, so
// pass Admitted (CWE-345). A claim signed by another key than the one it names never counts, and a verify claim needs
// its signer's winning draw for exactly that result (CWE-347).
func BenchClaimWinner(claims []*BenchClaim, q BenchClaimQuery) *BenchClaim {
	var best *BenchClaim
	var bestRank string
	for _, c := range claims {
		if c == nil || c.JobCID != q.JobCID || c.Shard != q.Shard || c.Role != q.Role || c.ResultCID != q.ResultCID ||
			c.Key != c.NodeKey || c.ClaimedAt > q.Now+benchSkewSecs || q.Now >= c.ExpiresAt ||
			contains(q.Exclude, c.NodeKey) || (q.Admitted != nil && !contains(q.Admitted, c.NodeKey)) ||
			(c.Role == "verify" && !BenchDrawWins(c.NodeKey, c.ResultCID, c.Ticket, q.VerifyPermille)) {
			continue
		}
		if r := BenchClaimRank(q.JobCID, q.Shard, q.Role, c.NodeKey); best == nil || r < bestRank {
			best, bestRank = c, r
		}
	}
	return best
}

// BenchClaimStalled says whether the signer of claim win signed so many claims for the same run without a result that
// others need no longer leave the run to it.
//
// Security: a provider that signs claim after claim does not keep a run for ever (CWE-400).
func BenchClaimStalled(claims []*BenchClaim, win *BenchClaim) bool {
	n := 0
	for _, c := range claims {
		if c != nil && c.Key == win.Key && c.JobCID == win.JobCID && c.Shard == win.Shard && c.Role == win.Role &&
			c.ResultCID == win.ResultCID {
			n++
		}
	}
	return n >= benchHoldClaims
}
