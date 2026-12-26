package gateway

// bench_federation.go -- NBS-27 benchmark federation: trusted members of a federation exchange their signed network
// benchmark result records (nexus-bench-result-v1), so a model benchmarked on one gateway's providers gets scored
// on the others without running the suite again (docs/roadmap/NETWORK-BENCHMARK-SCORING.md row NBS-27; feature page
// docs/features/benchmark-queue.md section "Federation").
//
// Security summary: CWE-345/CWE-347 every record verified at the hub and again at the receiver (NIST SI-7);
// CWE-807 provenance from the hub; CWE-400/CWE-770 bounded batches, queues and stores; trusted members only (AC-3).
//
// Same shape as CSH-15 (hub_federation.go). Three parties, three opt-ins, all off by default:
//
//	sender   (member, GATEWAY_BENCH_FEDERATION=share|both, needs GATEWAY_BENCH=on and GATEWAY_BENCH_RESULTS_DIR)
//	         POST /v1/member/bench {accept, records[]}   at most every 10 min, 8 records a call (rotating)
//	hub      (GATEWAY_BENCH_FEDERATION_HUB=on|queue, announces hello feature bench_v1)   verifies, stamps the origin,
//	         relays; queue also keeps the queue that the members share (bench_fed_queue.go)
//	receiver (member, GATEWAY_BENCH_FEDERATION=accept|both, needs GATEWAY_BENCH=on)   signed command
//	         fed_bench_records {from, records[]}; readable at GET /v1/bench/federated and /v1/bench/federated/{sha256}
//
// What is shared: the stored record of each primary shard of a finished, non-calibration job whose NBS-18 verdict is
// not pending, disputed, needs_attention or calibration_failed (a corrected shard shares the agreeing re-run's record).
//
// Inputs / trust boundaries: a member's records are untrusted to the hub; the hub's command is verified by the
// receiver (pinned hub key, as every fed_* command) and each record is checked again with sharepkg. The hub is trusted
// for where a record came from, never for its content; readers rescore every record with nexus-bench themselves.
//
// Security controls:
//   - Authenticity (CWE-345, CWE-347, NIST SI-7): sharepkg.VerifyBenchResult (canonical form, exact keys, Ed25519 or
//     Ed25519 + ML-DSA-65 with domain nexus-bench-result-v1) at the sender, the hub and the receiver;
//     NEXUS_REQUIRE_PQ applies everywhere (no downgrade, CWE-757).
//   - Provenance from the hub, not the sender (CWE-807): `from` is derived from the authenticated member id.
//   - Never re-shared: only records produced through this gateway's own queue are sent; learned records are kept apart
//     and never passed on (no loops, no amplification).
//   - Bounded (CWE-400, CWE-770): 8 records of at most 256 KiB a call, one call per member per minute at the hub,
//     fan-out 64, at most 4 queued commands per receiver, 2,000 learned records per origin, 10,000 and 128 MiB in total
//     (oldest seen go first).
//   - Memory only: learned records are not written to disk; a restart forgets them and they come back as senders
//     rotate. Logs carry counts and the origin label only (CWE-532).
//   - Content-addressed reads: GET /v1/bench/federated/{sha256} takes 64 lowercase hex only (CWE-22, CWE-20).
// Dependencies: Go standard library; the node module's sharepkg (shared verifier, same scheme as the Rust nexus-bench).

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// fedBenchFeature is the hello answer feature of a federation hub that relays benchmark result records.
	fedBenchFeature    = "bench_v1"
	benchFedMaxRecords = 8
	benchFedMaxRecord  = 256 << 10
	benchFedMaxBody    = benchFedMaxRecords*(benchFedMaxRecord*2+64) + 4096 // JSON string escaping at most doubles
	benchFedEvery      = 10 * time.Minute
	benchFedHubGap     = 60 * time.Second
	benchFedFanout     = 64
	benchFedMaxQueued  = 4
	benchFedPerOrigin  = 2000
	benchFedTotal      = 10000
	benchFedTotalBytes = 128 << 20
	benchFedListMax    = 500
)

// fedBenchRecord is one learned record. raw is the exact signed text; sum is what sharepkg read from it.
type fedBenchRecord struct {
	digest string
	from   string
	seen   time.Time
	raw    []byte
	sum    *sharepkg.BenchResult
}

// benchFederation holds the member and hub state of NBS-27. All fields are guarded by mu.
type benchFederation struct {
	mu sync.Mutex
	// hub side: last call and accept flag per member id
	hubLast   map[string]time.Time
	hubAccept map[string]bool
	// member side
	hubV1      bool // the hub announced bench_v1 in its hello answer
	next       time.Time
	offSession string
	cursor     string // last record digest sent (rotating batches)
	learned    map[string]*fedBenchRecord
	bytes      int
}

func newBenchFederation() *benchFederation {
	return &benchFederation{hubLast: map[string]time.Time{}, hubAccept: map[string]bool{},
		learned: map[string]*fedBenchRecord{}}
}

// benchFedShare / benchFedAccept / benchFedHubOn report the switches.
func (f FabricConfig) benchFedShare() bool {
	return f.BenchFederation == "share" || f.BenchFederation == "both"
}
func (f FabricConfig) benchFedAccept() bool {
	return f.BenchFederation == "accept" || f.BenchFederation == "both"
}
func (f FabricConfig) benchFedHubOn() bool {
	return f.BenchFederationHub == "on" || f.BenchFederationHub == "queue" // queue: the shared queue too (bench_fed_queue.go)
}

// validateBenchFed checks the NBS-27 switches at start (fail closed on unknown words, CWE-20).
func (f FabricConfig) validateBenchFed() error {
	switch f.BenchFederation {
	case "", "off", "share", "accept", "both":
	default:
		return errors.New("GATEWAY_BENCH_FEDERATION must be off, share, accept or both")
	}
	switch f.BenchFederationHub {
	case "", "off", "on", "queue":
	default:
		return errors.New("GATEWAY_BENCH_FEDERATION_HUB must be off, on or queue")
	}
	if (f.benchFedShare() || f.benchFedAccept()) && f.Bench != "on" {
		return errors.New("GATEWAY_BENCH_FEDERATION needs GATEWAY_BENCH=on")
	}
	if f.benchFedShare() && f.BenchResultsDir == "" {
		return errors.New("GATEWAY_BENCH_FEDERATION=share needs GATEWAY_BENCH_RESULTS_DIR (records are shared, not digests)")
	}
	return nil
}

// benchFedFeatures adds bench_v1 to the hub's hello answer when it relays records.
func (h *fedHub) benchFedFeatures(features []string) []string {
	if h.g.Cfg.Fabric.benchFedHubOn() && h.g.benchFed != nil {
		features = append(features, fedBenchFeature)
	}
	return features
}

// noteBenchFedHello records whether the hub relays records; a new session asks again.
func (m *fedMember) noteBenchFedHello(features []string) {
	if f := m.g.benchFed; f != nil {
		f.mu.Lock()
		f.hubV1, f.offSession = slices.Contains(features, fedBenchFeature), ""
		f.mu.Unlock()
	}
}

// verifyBenchFedRecords checks a wire batch: each entry a string of at most benchFedMaxRecord bytes holding a
// verified result record, no digest twice. ok is false when the batch itself is too long.
//
// SECURITY: type and size checks before parsing (CWE-20, CWE-400); signature and canonical form via sharepkg
// (CWE-347); NEXUS_REQUIRE_PQ honoured (CWE-757).
func verifyBenchFedRecords(list []any) (recs []*fedBenchRecord, refused int, ok bool) {
	if len(list) > benchFedMaxRecords {
		return nil, 0, false
	}
	pol := sharepkg.PolicyFromEnv()
	seen := map[string]bool{}
	for _, x := range list {
		s, isStr := x.(string)
		if !isStr || len(s) > benchFedMaxRecord {
			refused++
			continue
		}
		raw := []byte(s)
		d := sha256Hex(raw)
		sum, err := sharepkg.VerifyBenchResult(raw, pol)
		if err != nil || seen[d] {
			refused++
			continue
		}
		seen[d] = true
		recs = append(recs, &fedBenchRecord{digest: d, raw: raw, sum: sum})
	}
	return recs, refused, true
}

// ---- hub: POST /v1/member/bench

func (h *fedHub) benchRecords(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	l, e := h.session(r, ip)
	if e != nil {
		return e
	}
	f := h.g.benchFed
	if !h.g.Cfg.Fabric.benchFedHubOn() || f == nil {
		return newErr(403, "this hub does not relay benchmark results", "bench_relay_off")
	}
	b, e := h.g.readBodyLimit(w, r, benchFedMaxBody)
	if e != nil {
		return e
	}
	accept, okA := b["accept"].(bool)
	rl, okR := b["records"].([]any)
	if len(b) != 2 || !okA || !okR || len(rl) > benchFedMaxRecords {
		return newErr(400, "invalid benchmark records batch", "invalid_request")
	}
	h.mu.Lock()
	mem, known := h.members[l.memberID]
	h.mu.Unlock()
	if !known || mem.Status != "approved" {
		return newErr(403, "the member is not approved", "not_approved")
	}
	// SECURITY: trusted members only (NBS-27 row; NIST AC-3).
	if mem.Trust != "trusted" {
		return newErr(403, "benchmark results are exchanged between trusted members only", "not_trusted")
	}
	now := h.now()
	f.mu.Lock()
	if last, seen := f.hubLast[l.memberID]; seen {
		if wait := benchFedHubGap - now.Sub(last); wait > 0 {
			f.mu.Unlock()
			e := newErr(429, "benchmark record batches are limited to one a minute", "rate_limit_exceeded")
			e.retry = math.Ceil(wait.Seconds())
			return e
		}
	}
	f.hubLast[l.memberID], f.hubAccept[l.memberID] = now, accept
	accepting := map[string]bool{}
	for id, a := range f.hubAccept {
		accepting[id] = a
	}
	f.mu.Unlock()

	recs, refused, _ := verifyBenchFedRecords(rl)
	raws := make([]string, 0, len(recs))
	for _, x := range recs {
		raws = append(raws, string(x.raw))
	}
	// SECURITY: the origin label comes from the authenticated session, never from the body (CWE-807).
	from := "m-" + l.memberID[:12]
	relayed := 0
	if len(raws) > 0 {
		h.mu.Lock()
		ids := make([]string, 0, len(h.links))
		for id := range h.links {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			ol := h.links[id]
			om := h.members[id]
			if ol == l || !accepting[id] || om.Status != "approved" || om.Trust != "trusted" || relayed >= benchFedFanout ||
				len(ol.queue) >= benchFedMaxQueued {
				continue
			}
			if _, _, queued := h.enqueueLocked(ol, "fed_bench_records", Map{"from": from, "records": raws}, false); queued {
				relayed++
			}
		}
		h.mu.Unlock()
	}
	if len(raws) > 0 || refused > 0 {
		h.audit("bench_records_relayed", l.memberID, Map{"records": len(raws), "refused": refused, "members": relayed})
	}
	send(w, 200, Map{"accepted": len(raws), "refused": refused, "relayed_to": relayed}, nil)
	return nil
}

// ---- member: sending

// finished says whether every shard of j has its result and, where one was asked for, its check. Caller holds b.mu.
func (j *benchJob) finished() bool {
	s := j.state()
	return s == "submitted" || s == "done"
}

// standing returns the run whose record stands for primary shard i of j, or nil when the queue doesn't stand by one
// (yet). Caller holds b.mu.
func (j *benchJob) standing(i int) *benchShard {
	s := j.Shards[i]
	switch s.Verdict {
	case "":
		if j.Verify {
			return nil // the decision whether to check it is still to be made
		}
	case "pending", "disputed", "needs_attention", "calibration_failed":
		return nil // SECURITY: share only results the queue stands by (NBS-18)
	case "corrected":
		if s.Use >= 0 && s.Use < len(j.Shards) {
			s = j.Shards[s.Use]
		}
	}
	if s.State != "submitted" || !benchTokenRe.MatchString(s.Result) {
		return nil
	}
	return s
}

// benchShareable lists the digests of this gateway's own shareable records (see the file header), sorted.
func (b *benchBook) benchShareable() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	set := map[string]bool{}
	for _, j := range b.order {
		if j.Cancelled || j.Reference != "" || !j.finished() {
			continue // calibration jobs re-run a reference record; they are not new results
		}
		for i := range j.Primary {
			if s := j.standing(i); s != nil {
				set[s.Result] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// ownBenchRecords returns up to n of this gateway's own records after digest `after` (rotating), read from
// GATEWAY_BENCH_RESULTS_DIR and verified before they leave.
func (g *Gateway) ownBenchRecords(after string, n int) ([]string, string) {
	b := g.benchBook()
	if b.down() != nil || b.resultsDir == "" {
		return []string{}, after
	}
	ids := b.benchShareable()
	out, last := []string{}, after
	if len(ids) == 0 {
		return out, last
	}
	start := sort.SearchStrings(ids, after)
	if start < len(ids) && ids[start] == after {
		start++
	}
	if start >= len(ids) {
		start = 0
	}
	for i := 0; i < len(ids) && len(out) < n; i++ {
		last = ids[(start+i)%len(ids)]
		if raw := b.ownRecord(last); raw != nil {
			out = append(out, string(raw))
		}
	}
	return out, last
}

// ownRecord reads the result record with this digest from GATEWAY_BENCH_RESULTS_DIR. nil when it is not there or does
// not verify, so a digest-only or malformed upload is never sent on.
func (b *benchBook) ownRecord(digest string) []byte {
	// SECURITY: the file name is a digest from the signed queue log, 64 hex (CWE-22); re-hashed (CWE-345).
	raw, err := os.ReadFile(filepath.Join(b.resultsDir, digest+".json"))
	if err != nil || len(raw) > benchFedMaxRecord || sha256Hex(raw) != digest {
		return nil
	}
	if _, err := sharepkg.VerifyBenchResult(raw, sharepkg.PolicyFromEnv()); err != nil {
		return nil
	}
	return raw
}

// shareBenchRecords runs after a successful heartbeat, at most every ten minutes, and only when the hub announced
// bench_v1.
//
// SECURITY: opt-in; only this gateway's own records; the hub's answer is read as numbers and an error code
// (CWE-20) and hub text is never logged (CWE-117).
func (m *fedMember) shareBenchRecords(ctx context.Context, tok string) {
	fab := m.g.Cfg.Fabric
	f := m.g.benchFed
	share, accept := fab.benchFedShare(), fab.benchFedAccept()
	if f == nil || (!share && !accept) {
		return
	}
	now := m.now()
	f.mu.Lock()
	if !f.hubV1 || f.offSession == tok || now.Before(f.next) {
		f.mu.Unlock()
		return
	}
	f.next = now.Add(benchFedEvery)
	cursor := f.cursor
	f.mu.Unlock()
	recs, last := []string{}, cursor
	if share {
		recs, last = m.g.ownBenchRecords(cursor, benchFedMaxRecords)
	}
	st, data, err := m.call(ctx, "/v1/member/bench", tok, Map{"accept": accept, "records": recs}, 4<<10)
	var ans struct {
		Accepted int `json:"accepted"`
		Error    struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err == nil {
		_ = json.Unmarshal(data, &ans)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case err == nil && st == 200:
		f.cursor = last
		if len(recs) > 0 {
			m.audit("bench_records_shared", "", "", Map{"records": len(recs),
				"accepted": max(0, min(ans.Accepted, len(recs)))})
		}
	case err == nil && st == 403 && (ans.Error.Code == "not_trusted" || ans.Error.Code == "bench_relay_off"):
		f.offSession = tok
		m.audit("bench_records_unavailable", "", "", Map{"code": ans.Error.Code})
	default:
		f.next = now.Add(benchFedHubGap) // retry after the hub's own limit
	}
}

// ---- member: receiving

// acceptBenchRecords handles a verified fed_bench_records command.
//
// SECURITY: refused unless this gateway opted in; exact body shape; every record verified again; learned records
// kept in memory, never re-shared, bounded per origin, in count and in bytes (CWE-400).
func (m *fedMember) acceptBenchRecords(cid string, body any) {
	f := m.g.benchFed
	if f == nil || !m.g.Cfg.Fabric.benchFedAccept() {
		m.refuse(cid, "", "bench_off", "this member does not accept benchmark results")
		return
	}
	b, _ := body.(Map)
	from, _ := b["from"].(string)
	rl, okR := b["records"].([]any)
	if len(b) != 2 || !expFromRe.MatchString(from) || !okR {
		m.refuse(cid, "", "invalid_request", "invalid fed_bench_records body")
		return
	}
	recs, refused, okB := verifyBenchFedRecords(rl)
	if !okB {
		m.refuse(cid, "", "invalid_request", "invalid fed_bench_records body")
		return
	}
	now := m.now()
	stored, refreshed := 0, 0
	f.mu.Lock()
	for _, x := range recs {
		if old := f.learned[x.digest]; old != nil {
			old.seen = now // same bytes, same signer: keep the first origin, refresh its age
			refreshed++
			continue
		}
		x.from, x.seen = from, now
		f.pruneLocked(from, len(x.raw))
		f.learned[x.digest] = x
		f.bytes += len(x.raw)
		stored++
	}
	f.mu.Unlock()
	m.audit("bench_records_received", cid, "", Map{"from": from, "stored": stored, "refreshed": refreshed,
		"invalid": refused})
}

// pruneLocked makes room for one more record of `size` bytes from origin: at most benchFedPerOrigin per origin,
// benchFedTotal and benchFedTotalBytes in total; the oldest seen go first. Caller holds f.mu.
func (f *benchFederation) pruneLocked(origin string, size int) {
	all := make([]*fedBenchRecord, 0, len(f.learned))
	mine := 0
	for _, x := range f.learned {
		all = append(all, x)
		if x.from == origin {
			mine++
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].seen.Equal(all[j].seen) {
			return all[i].seen.Before(all[j].seen)
		}
		return all[i].digest < all[j].digest
	})
	for _, x := range all {
		over := len(f.learned)+1 > benchFedTotal || f.bytes+size > benchFedTotalBytes
		if !over && mine+1 <= benchFedPerOrigin {
			return
		}
		if !over && x.from != origin {
			continue // only the per-origin cap is exceeded: drop this origin's oldest
		}
		if x.from == origin {
			mine--
		}
		f.bytes -= len(x.raw)
		delete(f.learned, x.digest)
	}
}

// ---- GET /v1/bench/federated[?model=CID&benchmark=ID] and /v1/bench/federated/{sha256}

// benchFederated answers the read routes for a user or admin key (checked by handleBench).
//
// SECURITY: filters allow-listed before use (CWE-20); the record is chosen by its 64-hex digest only (CWE-22); the
// answer is the exact signed text, so readers verify it themselves (CWE-345).
func (g *Gateway) benchFederated(w http.ResponseWriter, r *http.Request, p string) *apiErr {
	f := g.benchFed
	if f == nil || !(g.Cfg.Fabric.benchFedAccept() || g.Cfg.Fabric.benchSwarmImport()) {
		return newErr(404, "this gateway does not accept federated benchmark results", "not_found")
	}
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	if d, has := strings.CutPrefix(p, "/v1/bench/federated/"); has {
		if !benchTokenRe.MatchString(d) {
			return newErr(404, "not found", "not_found")
		}
		f.mu.Lock()
		x := f.learned[d]
		f.mu.Unlock()
		if x == nil {
			return newErr(404, "not found", "not_found")
		}
		send(w, http.StatusOK, x.raw, map[string]string{"Content-Disposition": "attachment"})
		return nil
	}
	if p != "/v1/bench/federated" {
		return newErr(404, "not found", "not_found")
	}
	q := r.URL.Query()
	model, bench := q.Get("model"), q.Get("benchmark")
	if (model != "" && !benchCIDRe.MatchString(model)) || (bench != "" && !benchSuiteRe.MatchString(bench)) {
		return newErr(400, "model must be a CID and benchmark a benchmark id", "invalid_request")
	}
	f.mu.Lock()
	list := make([]*fedBenchRecord, 0, len(f.learned))
	for _, x := range f.learned {
		if (model == "" || x.sum.ModelCID == model) && (bench == "" || x.sum.Benchmark == bench) {
			list = append(list, x)
		}
	}
	total := len(list)
	sort.Slice(list, func(i, j int) bool {
		if !list[i].seen.Equal(list[j].seen) {
			return list[i].seen.After(list[j].seen)
		}
		return list[i].digest < list[j].digest
	})
	out := make([]Map, 0, min(len(list), benchFedListMax))
	for _, x := range list[:min(len(list), benchFedListMax)] {
		s := x.sum
		out = append(out, Map{"sha256": x.digest, "from": x.from, "seen_at": x.seen.UTC().Format(time.RFC3339),
			"model_cid": s.ModelCID, "benchmark": s.Benchmark, "value_micro": s.ValueMicro, "n_items": s.NItems,
			"created_at": s.CreatedAt, "producer_key": s.ProducerKey, "hybrid": s.Hybrid, "bytes": len(x.raw)})
	}
	f.mu.Unlock()
	return ok(w, Map{"object": "list", "data": out, "total": total, "limit": benchFedListMax})
}
