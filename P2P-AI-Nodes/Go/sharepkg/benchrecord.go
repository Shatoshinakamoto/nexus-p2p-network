// File: P2P-AI-Nodes/Go/sharepkg/benchrecord.go
// Purpose: the Go reader of signed NEXUS network benchmark results (`nexus-bench-result-v1`, nexus-engine
// crates/nexus-bench/src/record.rs), for benchmark federation between gateways (plan row NBS-27,
// docs/roadmap/NETWORK-BENCHMARK-SCORING.md). Same canonical form and the same v1/v2 (hybrid) signature rules as
// the manifest reader in sharepkg.go, with the record's format id as the signature domain.
//
// Inputs / trust boundary: record bytes from providers and other gateways (UNTRUSTED).
// Outputs: a short summary (model CID, benchmark, value, item count, time, producer key) or a fixed refusal code.
//
// Security controls: CWE-347 / NIST SI-7 (Ed25519, or Ed25519 AND ML-DSA-65, over the canonical record without
// `sig`; one text per record), CWE-757 (no silent downgrade, NEXUS_REQUIRE_PQ honoured), CWE-20 / CWE-400 (512 KiB
// cap as MAX_RECORD in record.rs, integers only, exact key set, allow-listed ids, bounded item list).
// Dependencies: Go standard library only (through sharepkg.go).
package sharepkg

import (
	"errors"
	"regexp"
)

// BenchResultFormat is the record format id and its signature domain (record.rs RESULT_FORMAT).
const BenchResultFormat = "nexus-bench-result-v1"

// MaxBenchRecord is the largest record accepted (record.rs MAX_RECORD).
const MaxBenchRecord = 512 * 1024

var (
	benchIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	benchTimeRe = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	benchCIDRe  = regexp.MustCompile(`^(b[a-z2-7]{20,120}|Qm[1-9A-HJ-NP-Za-km-z]{44})$`)
)

// BenchResult is what a verified result record says, in short.
type BenchResult struct {
	ModelCID    string
	Benchmark   string
	ValueMicro  int64
	NItems      int64
	CreatedAt   string
	ProducerKey string // Ed25519 public key, lowercase hex
	Hybrid      bool   // v2 (Ed25519 + ML-DSA-65)
}

// VerifyBenchResult checks result record bytes: size, canonical form, key set, the fields a federation needs, and
// the signature. Refusal codes: `too_big`, `bad_json`, `not_canonical`, `unknown_field`, `bad_<field>`, `unsigned`,
// `malformed`, `bad_signature`, `pq_required`.
//
// Security: the full field rules (config, usage, intervals) stay with the Rust verifier, which every reader that
// scores a record runs; this check makes sure a gateway relays only records signed by their producer, unchanged.
func VerifyBenchResult(b []byte, pol Policy) (*BenchResult, error) {
	if len(b) > MaxBenchRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	// SECURITY: exact key set of record.rs ResultRecord (deny_unknown_fields) (CWE-20).
	if e := keys(obj, []string{"format", "model_cid", "model_name", "benchmark", "benchmark_version", "data_sha256",
		"config", "value_micro", "n_items", "hardware", "created_at", "sig"},
		[]string{"ci_low_micro", "ci_high_micro", "item_scores_micro", "usage"}); e != nil {
		return nil, e
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	num := func(k string) (int64, bool) { n, ok := obj[k].(int64); return n, ok }
	if str("format") != BenchResultFormat {
		return nil, errors.New("bad_format")
	}
	r := &BenchResult{ModelCID: str("model_cid"), Benchmark: str("benchmark"), CreatedAt: str("created_at")}
	var ok bool
	if !benchCIDRe.MatchString(r.ModelCID) {
		return nil, errors.New("bad_model_cid")
	}
	if !benchIDRe.MatchString(r.Benchmark) {
		return nil, errors.New("bad_benchmark")
	}
	if !lowerHex(str("data_sha256"), 64) {
		return nil, errors.New("bad_data_sha256")
	}
	if !benchTimeRe.MatchString(r.CreatedAt) {
		return nil, errors.New("bad_created_at")
	}
	if r.ValueMicro, ok = num("value_micro"); !ok {
		return nil, errors.New("bad_value_micro")
	}
	if r.NItems, ok = num("n_items"); !ok || r.NItems < 1 || r.NItems > 10_000_000 {
		return nil, errors.New("bad_n_items")
	}
	if l, has := obj["item_scores_micro"]; has {
		if items, isList := l.([]any); !isList || int64(len(items)) != r.NItems {
			return nil, errors.New("bad_item_scores_micro")
		}
	}
	if _, isMap := obj["config"].(map[string]any); !isMap {
		return nil, errors.New("bad_config")
	}
	pk, v2, err := verifySig(obj, BenchResultFormat, pol)
	if err != nil {
		return nil, err
	}
	r.ProducerKey, r.Hybrid = pk, v2
	return r, nil
}
