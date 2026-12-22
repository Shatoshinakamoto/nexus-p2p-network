// =============================================================================
// File: sharepkg/benchqueue.go
// Purpose: Go reader for the job and witness records of the decentralized benchmark queue (nexus-engine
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
//	written by the real `nexus-bench queue sign-job|sign-witness`.
//
// =============================================================================
package sharepkg

import "errors"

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
