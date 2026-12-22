// File: P2P-AI-Nodes/Go/sharepkg/benchhost.go
// Purpose: the Go half of the minimum-score peer filter (nexus-engine crates/nexus-bench/src/host.rs, plan section 8.9,
// NBS-44/45). VerifyHostCard reads a signed `nexus-bench-host-v1` card ("I serve this model on this hardware, these
// are my own results"); CheckHost decides whether that peer meets a minimum score on a named benchmark.
//
// Inputs / trust boundary: cards and results come from providers (UNTRUSTED) and are verified before use; the
// requirement and the admitted key list are the caller's own. Outputs: a decision or a fixed refusal code.
//
// Security controls: CWE-347 / NIST SI-7 (card signed by the node key it names, results by their producer), CWE-345
// (the newest known result decides, so a card can't hide a worse later run; confirmation only by admitted keys),
// CWE-613 (cards live at most 30 days), CWE-20 / CWE-400 (exact keys, sorted bounded lists), CWE-636 (every doubt is a
// refusal). The rules must stay equal to host.rs: benchhost_test.go runs the vectors made by the Rust code.
//
// Dependencies: Go standard library only (through sharepkg.go).
package sharepkg

import (
	_ "embed" // the benchmark registry copy
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sync"
	"time"
)

// BenchHostFormat is the card format id and its signature domain (host.rs HOST_FORMAT).
const BenchHostFormat = "nexus-bench-host-v1"

const (
	benchHostMaxSecs    = 30 * 86400 // host.rs MAX_CARD_SECS
	benchHostMaxResults = 64         // host.rs MAX_CARD_RESULTS
	benchSkewSecs       = 300        // decentral.rs SKEW_SECS
)

// benchRegistryJSON is a byte-identical copy of nexus-engine crates/nexus-bench/data/benchmarks-v1.json. A test pins
// its SHA-256. Only the ids and which ones are error metrics (lower is better) are read here.
//
//go:embed data/bench-benchmarks-v1.json
var benchRegistryJSON []byte

// benchLowerIsBetter maps every registered benchmark id to whether a lower value is better.
var benchLowerIsBetter = sync.OnceValue(func() map[string]bool {
	var reg struct {
		Benchmarks []struct {
			ID     string `json:"id"`
			Metric string `json:"metric"`
		} `json:"benchmarks"`
	}
	m := map[string]bool{}
	if json.Unmarshal(benchRegistryJSON, &reg) != nil {
		return m // fails closed: every benchmark is unknown
	}
	for _, b := range reg.Benchmarks {
		m[b.ID] = b.Metric == "error"
	}
	return m
})

// BenchKnown reports whether id is a registered benchmark and whether a lower value is better for it.
func BenchKnown(id string) (lowerIsBetter, known bool) {
	lowerIsBetter, known = benchLowerIsBetter()[id]
	return
}

// HostCard is a verified card.
type HostCard struct {
	NodeKey   string // Ed25519, lowercase hex; signed the card
	ModelCID  string
	Hardware  string
	Results   []string // CIDs of the node's own result records, sorted
	IssuedAt  int64    // seconds since 1970
	ExpiresAt int64
	Hybrid    bool // v2 (Ed25519 + ML-DSA-65)
}

// HostResult is a verified result record with the CID of its bytes, the form a card lists.
type HostResult struct {
	CID string
	*BenchResult
}

// VerifyHostResult verifies result record bytes. Refusal codes: as VerifyBenchResult.
func VerifyHostResult(b []byte, pol Policy) (*HostResult, error) {
	r, err := VerifyBenchResult(b, pol)
	if err != nil {
		return nil, err
	}
	return &HostResult{CID: CIDOf(b), BenchResult: r}, nil
}

// benchUnix turns "2026-12-22T08:00:00Z" into seconds since 1970; ok is false for anything but a real UTC second.
func benchUnix(s string) (int64, bool) {
	if !benchTimeRe.MatchString(s) {
		return 0, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil || t.Year() < 1970 {
		return 0, false
	}
	return t.Unix(), true
}

// VerifyHostCard checks card bytes. Refusal codes: `too_big`, `bad_json`, `not_canonical`, `unknown_field`,
// `bad_<field>`, `unsigned`, `malformed`, `bad_signature`, `pq_required`, `wrong_signer`. It does not judge the time:
// CheckHost does.
func VerifyHostCard(b []byte, pol Policy) (*HostCard, error) {
	if len(b) > MaxBenchRecord {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "node_key", "model_cid", "hardware", "results", "issued_at", "expires_at", "sig"},
		nil); e != nil { // SECURITY: exact key set (CWE-20)
		return nil, e
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	c := &HostCard{NodeKey: str("node_key"), ModelCID: str("model_cid"), Hardware: str("hardware")}
	list, isList := obj["results"].([]any)
	switch {
	case str("format") != BenchHostFormat:
		return nil, errors.New("bad_format")
	case !lowerHex(c.NodeKey, 64):
		return nil, errors.New("bad_node_key")
	case !benchCIDRe.MatchString(c.ModelCID):
		return nil, errors.New("bad_model_cid")
	case len(c.Hardware) > 48 || !benchIDRe.MatchString(c.Hardware):
		return nil, errors.New("bad_hardware")
	case !isList || len(list) == 0 || len(list) > benchHostMaxResults: // SECURITY: bounded (CWE-400)
		return nil, errors.New("bad_results")
	}
	for i, x := range list {
		s, _ := x.(string)
		if !benchCIDRe.MatchString(s) || (i > 0 && c.Results[i-1] >= s) { // one spelling per set
			return nil, errors.New("bad_results")
		}
		c.Results = append(c.Results, s)
	}
	var okA, okB bool
	c.IssuedAt, okA = benchUnix(str("issued_at"))
	c.ExpiresAt, okB = benchUnix(str("expires_at"))
	// SECURITY: a card is short-lived, so an old machine's scores fade out (CWE-613).
	if !okA || !okB || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > benchHostMaxSecs {
		return nil, errors.New("bad_expiry")
	}
	key, hybrid, err := verifySig(obj, BenchHostFormat, pol)
	if err != nil {
		return nil, err
	}
	// SECURITY: nobody can publish a card for another node (CWE-345).
	if key != c.NodeKey {
		return nil, errors.New("wrong_signer")
	}
	c.Hybrid = hybrid
	return c, nil
}

// MinScore is what a request asks of a peer (host.rs MinScore and Confirm).
type MinScore struct {
	Benchmark string
	// LimitMicro is the worst acceptable raw value in millionths. For error metrics (WER, FID) lower is better, so it
	// is the largest acceptable value.
	LimitMicro int64
	MinItems   int64
	MaxAgeSecs int64
	// Confident judges the lower end of a 95 % Wilson interval instead of the measured share. Needs 0/1 item scores.
	Confident bool
	// ConfirmPeers is how many different keys of Admitted, other than the node's own, must agree; 0 accepts the peer's
	// own signed claim.
	ConfirmPeers int
	Admitted     []string
	// TolerancePermille is the share of equal item scores that counts as agreement.
	TolerancePermille int64
}

// HostMet is why a peer passed.
type HostMet struct {
	ResultCID   string `json:"result_cid"`
	ValueMicro  int64  `json:"value_micro"`
	NItems      int64  `json:"n_items"`
	Hardware    string `json:"hardware"`
	ConfirmedBy int    `json:"confirmed_by"`
}

// benchLowerBound is the lower 95 % Wilson bound in millionths; ok is false when the item scores are missing or not
// all 0 or 1.
func benchLowerBound(items []int64) (int64, bool) {
	right := 0
	for _, v := range items {
		if v != 0 && v != 1_000_000 {
			return 0, false
		}
		if v != 0 {
			right++
		}
	}
	if len(items) == 0 {
		return 0, false
	}
	return int64(WilsonLower(right, len(items)-right) * 1e6), true
}

// benchAgree reports whether two runs of the same items agree (decentral.rs agree).
func benchAgree(a, b []int64, tolPermille int64) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	eq := int64(0)
	for i := range a {
		if a[i] == b[i] {
			eq++
		}
	}
	return eq*1000 >= min(tolPermille, 1000)*int64(len(a))
}

// resultCounts reports whether result r (made at t) counts instead of o (made at u), two runs of one benchmark.
//
// SECURITY: newest first, then the worse value: a lucky older or same-second run can't win (CWE-345). The CID last, so
// the choice never depends on the order of results.
func resultCounts(r *HostResult, t int64, o *HostResult, u int64) bool {
	a, b := r.ValueMicro, o.ValueMicro
	if lower, _ := BenchKnown(r.Benchmark); lower {
		a, b = -a, -b // larger = better for every metric
	}
	return t > u || (t == u && (a < b || (a == b && r.CID > o.CID)))
}

// CheckHost decides whether card's node meets req for the card's model at now (seconds since 1970).
//
// The node's NEWEST known result for (model, hardware, benchmark) decides, and the card must list it; at the same
// second the worse one counts. results may hold any verified results, in any order.
//
// Errors: `unknown_benchmark`, `card_not_live`, `no_result`, `newest_result_not_listed`, `result_too_old`,
// `too_few_items`, `no_interval`, `below_minimum`, `not_confirmed`.
//
// Security: every error means "do not use this peer for this request" (CWE-636). Without ConfirmPeers the score is
// only the peer's word: it proves who said it, not that it is true (CWE-345).
func CheckHost(card *HostCard, results []*HostResult, req MinScore, now int64) (*HostMet, error) {
	lower, known := BenchKnown(req.Benchmark)
	if !known {
		return nil, errors.New("unknown_benchmark")
	}
	if card.IssuedAt > now+benchSkewSecs || now >= card.ExpiresAt {
		return nil, errors.New("card_not_live")
	}
	good := func(v int64) int64 { // larger = better for every metric
		if lower {
			return -v
		}
		return v
	}
	var mine *HostResult
	var at int64
	for _, r := range results {
		if r.ProducerKey != card.NodeKey || r.ModelCID != card.ModelCID || r.Hardware != card.Hardware ||
			r.Benchmark != req.Benchmark {
			continue
		}
		t, ok := benchUnix(r.CreatedAt)
		if !ok {
			continue
		}
		if mine == nil || resultCounts(r, t, mine, at) {
			mine, at = r, t
		}
	}
	switch {
	case mine == nil:
		return nil, errors.New("no_result")
	case !slices.Contains(card.Results, mine.CID):
		return nil, errors.New("newest_result_not_listed")
	case at > now+benchSkewSecs || now-at > req.MaxAgeSecs: // SECURITY: a future date would never age (CWE-613)
		return nil, errors.New("result_too_old")
	case mine.NItems < req.MinItems:
		return nil, errors.New("too_few_items")
	}
	judged := mine.ValueMicro
	if req.Confident {
		low, ok := benchLowerBound(mine.ItemScoresMicro)
		if lower || !ok {
			return nil, errors.New("no_interval")
		}
		judged = min(low, judged) // the stated value must not beat its own items
	}
	if judged == math.MinInt64 || good(judged) < good(req.LimitMicro) {
		return nil, errors.New("below_minimum")
	}
	confirmed := 0
	if req.ConfirmPeers > 0 {
		yes, no := map[string]bool{}, map[string]bool{}
		for _, r := range results {
			// SECURITY: only admitted keys other than the node itself, and only the very same test (CWE-345).
			if r.ProducerKey == card.NodeKey || !slices.Contains(req.Admitted, r.ProducerKey) ||
				r.ModelCID != mine.ModelCID || r.Benchmark != mine.Benchmark ||
				r.BenchmarkVersion != mine.BenchmarkVersion || r.DataSHA256 != mine.DataSHA256 || r.Config != mine.Config {
				continue
			}
			if benchAgree(mine.ItemScoresMicro, r.ItemScoresMicro, req.TolerancePermille) {
				yes[r.ProducerKey] = true
			} else {
				no[r.ProducerKey] = true
			}
		}
		// SECURITY: a key that both agreed and disagreed counts against; a tie is not a confirmation (CWE-636).
		for k := range yes {
			if !no[k] {
				confirmed++
			}
		}
		if confirmed < req.ConfirmPeers || confirmed <= len(no) {
			return nil, errors.New("not_confirmed")
		}
	}
	return &HostMet{ResultCID: mine.CID, ValueMicro: mine.ValueMicro, NItems: mine.NItems, Hardware: mine.Hardware,
		ConfirmedBy: confirmed}, nil
}

// BenchUnix reads a `YYYY-MM-DDTHH:MM:SSZ` record time as seconds since 1970 (real calendar dates only).
func BenchUnix(s string) (int64, bool) { return benchUnix(s) }
