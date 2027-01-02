package gateway

// bench_sched.go — NBS-16 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md sections 8.2-8.5, this repo's
// docs/roadmap/NETWORK-BENCHMARK-SCORING.md): the scheduler on top of the NBS-15 queue (bench_queue.go).
//
// What it adds:
//
//	provider --POST /v1/bench/adverts {advert, signature}--> signed capability advert (Ed25519 node key, <= 24 h)
//	provider --GET  /v1/bench/adverts--> its own advert and when it ends
//	catalog  --POST /v1/bench/auto {model_cid, publisher_key_id, posted_at, model_bytes, modality[, suites]}-->
//	         automatic Quick-tier jobs, ordered by the model's catalog posting time (full admin key only)
//
//   - Random assignment (GATEWAY_BENCH_ASSIGN=random, the default): the queue order is unchanged, but each queued
//     shard is OFFERED to one provider drawn with crypto/rand from the providers that asked for work in the last
//     few minutes, fit the shard and have a free slot. Only that provider can lease it during the offer window; an
//     offer that lapses is drawn again without that provider. So the submitter cannot pick who grades its model by
//     polling with a friendly key right after posting (plan 8.4 "publisher picks a friendly provider").
//   - Signed capability adverts: a provider signs what it can run (disk, RAM, VRAM, modalities, slots) with its
//     result-signing node key (the same Ed25519 key nexus-bench sign-result uses). Claims are bounded by the advert,
//     the lease records the node key, and an uploaded result record must be signed with that key and name the job's
//     model. GATEWAY_BENCH_ADVERTS=required makes the advert mandatory.
//   - Auto-sharding: a Standard or Full job submitted with an item count and no shard count is split into
//     ceil(items / GATEWAY_BENCH_SHARD_ITEMS) shards (benchAutoShards), so big suites spread over many providers.
//   - Automatic Quick jobs: one job per Quick suite of the model's modality, ordered by the catalog posting time
//     (owner rule 2026-12-21 08:33Z: posting time is the queue position), with needs derived from the model size,
//     pack size and the modality's scratch space (owner rule 08:34Z: only peers with enough room take a job).
//
// Trust boundaries and controls:
//   - Adverts: strict fields and ranges (CWE-20); the advert names the API key that posts it, so it cannot be replayed
//     by another key (CWE-294); issued_at within 5 minutes of the gateway clock and at most 24 h of life (CWE-613);
//     Ed25519 over a fixed line format with a domain prefix (NIST SC-13, FIPS 186-5).
//   - Random draws use crypto/rand (CWE-330); offers live in memory only (a restart draws again, nothing is lost).
//   - /v1/bench/auto needs a full admin key (the catalog hub or the operator, CWE-285): it can set an order time in
//     the past, which a user must never do.
//   - Logs name key ids, job ids and counts only (CWE-532).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/rand, encoding/json, math/big).

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	benchAdvertDomain = "NEXUS-BENCH-ADVERT-v1\x00"
	benchAdvertMaxTTL = 24 * time.Hour
	benchAdvertSkew   = 5 * time.Minute
	// benchActiveWindow: a provider counts as available for draws if it asked for work this recently. p2pbench backs
	// off to at most 5 minutes while idle, so 6 minutes covers every idle poller.
	benchActiveWindow = 6 * time.Minute
	// benchOfferWindow: how long a drawn provider has to lease its shard before the draw is made again without it.
	benchOfferWindow = 90 * time.Second
	benchPackMB      = 256 // a Quick pack (about 100 items plus scorer) is far below this
	benchMaxAuto     = 16  // suites per automatic request
)

var (
	benchKeyIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	// benchQuickSuites: the Quick-tier suites that have a runner today (nexus-engine scripts/bench/nbs_adapters.py).
	// Modalities without one are reported as skipped instead of queueing work nobody can run.
	benchQuickSuites = map[string][]string{"text": {"gsm8k", "math-500", "bbh", "mmlu-pro", "ifeval"}}
	// benchScratchMB: room for outputs while a shard runs (generated media is large).
	benchScratchMB = map[string]int64{"text": 512, "retrieval": 512, "vision": 1024, "audio": 2048, "image": 4096,
		"video": 16384, "omni": 16384}
)

// benchCapSet is what a provider can run right now.
type benchCapSet struct {
	DiskMB, RAMMB, VRAMMB int64
	Mods                  map[string]bool
	Slots                 int
}

func (c benchCapSet) fits(n benchNeeds) bool {
	return c.Mods[n.Modality] && n.DiskMB <= c.DiskMB && n.RAMMB <= c.RAMMB && n.VRAMMB <= c.VRAMMB
}

// within bounds c by the advert's caps (the smaller of each; modalities in both).
func (c benchCapSet) within(a benchCapSet) benchCapSet {
	out := benchCapSet{DiskMB: min(c.DiskMB, a.DiskMB), RAMMB: min(c.RAMMB, a.RAMMB), VRAMMB: min(c.VRAMMB, a.VRAMMB),
		Slots: min(c.Slots, a.Slots), Mods: map[string]bool{}}
	for m := range c.Mods {
		if a.Mods[m] {
			out.Mods[m] = true
		}
	}
	return out
}

// benchProv is what the scheduler knows about one provider key (memory only).
type benchProv struct {
	caps   benchCapSet
	seen   time.Time
	advert *BenchAdvert
	tests  map[string]string // benchmark -> how its last record was measured (learnTest in bench_verify.go)
}

func (p *benchProv) liveAdvert(now time.Time) *BenchAdvert {
	if p.advert == nil || now.Unix() >= p.advert.ExpiresAt {
		return nil
	}
	return p.advert
}

// nodeKey is the key with which p signs its results, as its advert says, or "" without a current advert.
func (p *benchProv) nodeKey(now time.Time) string {
	if a := p.liveAdvert(now); a != nil {
		return a.NodePub
	}
	return ""
}

// benchReadCaps reads a claim's {disk_mb, ram_mb, vram_mb, modalities, slots} (strict keys, CWE-20).
func benchReadCaps(v any) (benchCapSet, *apiErr) {
	cm, isMap := v.(map[string]any)
	if !isMap {
		return benchCapSet{}, newErr(400, "caps {disk_mb, ram_mb, vram_mb, modalities} is required", "invalid_request")
	}
	var mods []any
	nums := Map{}
	for key, val := range cm {
		switch key {
		case "disk_mb", "ram_mb", "vram_mb", "slots":
			nums[key] = val
		case "modalities":
			mods, _ = val.([]any)
		default:
			return benchCapSet{}, newErr(400, "unknown caps field", "invalid_request")
		}
	}
	disk, okD := benchWhole(nums, "disk_mb", 0, benchMaxMB)
	ram, okR := benchWhole(nums, "ram_mb", 0, benchMaxMB)
	vram, okV := benchWhole(nums, "vram_mb", 0, benchMaxMB)
	slots, okS := benchWhole(nums, "slots", 1, benchMaxProvLeases)
	if _, has := nums["slots"]; !has {
		slots, okS = benchMaxProvLeases, true
	}
	c := benchCapSet{DiskMB: disk, RAMMB: ram, VRAMMB: vram, Slots: int(slots), Mods: map[string]bool{}}
	for _, m := range mods {
		s, _ := m.(string)
		if !benchModalites[s] {
			return benchCapSet{}, newErr(400, "unknown modality", "invalid_request")
		}
		c.Mods[s] = true
	}
	if !okD || !okR || !okV || !okS || len(c.Mods) == 0 || len(mods) > len(benchModalites) {
		return benchCapSet{}, newErr(400, "caps need whole MiB numbers, slots 1-4 and at least one modality", "invalid_request")
	}
	return c, nil
}

// heldBy counts live leases per provider key. Caller holds b.mu.
func (b *benchBook) heldBy() map[string]int {
	out := map[string]int{}
	for _, j := range b.order {
		for _, s := range j.Shards {
			if s.State == "leased" || s.State == "running" {
				out[s.Provider]++
			}
		}
	}
	return out
}

// offeredTo reports whether shard s of job j may be leased by key now (random assignment). It draws a provider for
// the shard when it has no live offer: candidates are the caller plus every other provider that asked for work within
// benchActiveWindow, fits the shard, is neither the submitter nor an owner of the model (hubOwner), has a free slot and
// has not let an offer for this shard lapse. Caller holds b.mu and has already checked that key itself fits j.
func (b *benchBook) offeredTo(j *benchJob, s *benchShard, key string, held map[string]int, owner func(key, node string) bool,
	now time.Time) bool {
	if s.offerTo != "" && now.Before(s.offerUntil) {
		return s.offerTo == key
	}
	if s.offerTo != "" {
		// The drawn provider did not come for it in time: draw again without it.
		if s.passed == nil {
			s.passed = map[string]bool{}
		}
		s.passed[s.offerTo] = true
		s.offerTo = ""
	}
	cands := []string{key}
	for id, p := range b.provs {
		if id == key || id == j.KeyID || s.passed[id] || j.refused[id] || now.Sub(p.seen) > benchActiveWindow || !p.caps.fits(j.Needs) ||
			held[id] >= p.caps.Slots || held[id] >= benchMaxProvLeases ||
			// SECURITY: NBS-18 re-runs and tie-breaks are never offered to a key that already ran that item slice
			// (it could not claim it anyway; offering would only stall the check for an offer window). CWE-345.
			(s.Role != "" && j.ranBy(s.Of, id)) || b.otherTest(j, s, p, now) || owner(id, p.nodeKey(now)) {
			continue
		}
		cands = append(cands, id)
	}
	sort.Strings(cands) // map order is random; sort so a pinned test draw names a fixed key
	pick := cands[b.randIntn(len(cands))]
	if pick == key {
		return true
	}
	s.offerTo, s.offerUntil = pick, now.Add(benchOfferWindow)
	return false
}

// benchCryptoIntn draws uniformly from [0, n) with crypto/rand (CWE-330). n >= 1.
func benchCryptoIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		// SECURITY: no weak fallback; the caller (always the first candidate) keeps the shard, which is no worse
		// than FIFO and is never chosen by the submitter.
		return 0
	}
	return int(v.Int64())
}

// ---- signed capability adverts ----

// BenchAdvert is a provider's signed statement of what it can run (exported so clients and tests share the format;
// p2pbench builds the same lines in P2P-AI-Nodes/Go/internal/benchprov, vector testdata/bench-advert-vector.json).
type BenchAdvert struct {
	KeyID      string   `json:"key_id"`
	NodePub    string   `json:"node_public_key"`
	DiskMB     int64    `json:"disk_mb"`
	RAMMB      int64    `json:"ram_mb"`
	VRAMMB     int64    `json:"vram_mb"`
	Modalities []string `json:"modalities"`
	Slots      int      `json:"slots"`
	IssuedAt   int64    `json:"issued_at"`  // Unix seconds
	ExpiresAt  int64    `json:"expires_at"` // Unix seconds
}

// BenchAdvertCanonical is the exact byte string an advert signature covers: a domain prefix and one key=value line
// per field in a fixed order (no JSON canonicalisation needed, so every client builds the same bytes).
func BenchAdvertCanonical(a BenchAdvert) []byte {
	return []byte(fmt.Sprintf("%skey_id=%s\nnode_public_key=%s\ndisk_mb=%d\nram_mb=%d\nvram_mb=%d\nmodalities=%s\n"+
		"slots=%d\nissued_at=%d\nexpires_at=%d\n", benchAdvertDomain, a.KeyID, a.NodePub, a.DiskMB, a.RAMMB, a.VRAMMB,
		strings.Join(a.Modalities, ","), a.Slots, a.IssuedAt, a.ExpiresAt))
}

func (a *BenchAdvert) caps() benchCapSet {
	c := benchCapSet{DiskMB: a.DiskMB, RAMMB: a.RAMMB, VRAMMB: a.VRAMMB, Slots: a.Slots, Mods: map[string]bool{}}
	for _, m := range a.Modalities {
		c.Mods[m] = true
	}
	return c
}

// checkAdvert validates an advert for key at now and verifies its signature.
func checkAdvert(a *BenchAdvert, sigHex, key string, now time.Time) string {
	if a.KeyID != key {
		return "advert key_id must be the key that posts it"
	}
	pub, err := hex.DecodeString(a.NodePub)
	if err != nil || len(pub) != ed25519.PublicKeySize || a.NodePub != strings.ToLower(a.NodePub) {
		return "node_public_key must be 64 lowercase hex characters (Ed25519)"
	}
	if a.DiskMB < 0 || a.DiskMB > benchMaxMB || a.RAMMB < 0 || a.RAMMB > benchMaxMB || a.VRAMMB < 0 ||
		a.VRAMMB > benchMaxMB || a.Slots < 1 || a.Slots > benchMaxProvLeases {
		return "disk_mb, ram_mb, vram_mb must be 0..64 TiB in MiB and slots 1-4"
	}
	if len(a.Modalities) == 0 || len(a.Modalities) > len(benchModalites) || !sort.StringsAreSorted(a.Modalities) {
		return "modalities must be a sorted list of known modalities"
	}
	for i, m := range a.Modalities {
		if !benchModalites[m] || (i > 0 && a.Modalities[i-1] == m) {
			return "modalities must be a sorted list of known modalities without repeats"
		}
	}
	issued, expires := time.Unix(a.IssuedAt, 0), time.Unix(a.ExpiresAt, 0)
	if issued.Before(now.Add(-benchAdvertSkew)) || issued.After(now.Add(benchAdvertSkew)) || !expires.After(now) ||
		expires.Sub(issued) > benchAdvertMaxTTL {
		return "issued_at must be within 5 minutes of now and expires_at in the future, at most 24 hours after issued_at"
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, BenchAdvertCanonical(*a), sig) {
		return "advert signature does not verify with node_public_key"
	}
	return ""
}

func (g *Gateway) benchAdvert(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, now time.Time) *apiErr {
	p := b.sharedProv(k.ID, now)
	switch r.Method {
	case http.MethodGet:
		// key_id is the caller's own key id (not a secret): a provider needs it to sign an advert bound to its key.
		if p == nil || p.liveAdvert(now) == nil {
			return ok(w, Map{"object": "bench.advert", "live": false, "required": b.adverts == "required",
				"key_id": k.ID})
		}
		return ok(w, Map{"object": "bench.advert", "live": true, "required": b.adverts == "required",
			"key_id": k.ID, "advert": p.advert})
	case http.MethodPost:
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		if key != "advert" && key != "signature" {
			return newErr(400, "unknown field", "invalid_request") // SECURITY: strict allow-list (CWE-20)
		}
	}
	raw, err := json.Marshal(body["advert"])
	if err != nil {
		return newErr(400, "advert is required", "invalid_request")
	}
	var a BenchAdvert
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return newErr(400, "advert has unknown or mistyped fields", "invalid_request")
	}
	sigHex, _ := body["signature"].(string)
	if msg := checkAdvert(&a, sigHex, k.ID, now); msg != "" {
		log.Printf("bench: advert refused for key %s", k.ID)
		return newErr(400, msg, "invalid_request")
	}
	if p == nil {
		p = &benchProv{}
		b.provs[k.ID] = p
	}
	p.advert = &a
	if b.sh != nil {
		b.sharedPutAdvert(k.ID, &a, sigHex) // NBS-15: the advert counts on every replica (bench_shared.go)
	}
	log.Printf("bench: advert from key %s until %s", k.ID, time.Unix(a.ExpiresAt, 0).UTC().Format(time.RFC3339))
	return ok(w, Map{"object": "bench.advert", "live": true, "expires_at": a.ExpiresAt})
}

// benchRecordMatches checks an uploaded nexus-bench-result-v1 record names model and carries node as its Ed25519
// public key. Only these two fields are read; anything unparsable fails (CWE-345).
func benchRecordMatches(raw []byte, model, node string) bool {
	var rec struct {
		ModelCID string `json:"model_cid"`
		Sig      struct {
			PublicKey string `json:"public_key"`
		} `json:"sig"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return false
	}
	return rec.ModelCID == model && SafeEqual(strings.ToLower(rec.Sig.PublicKey), node)
}

// ---- automatic Quick jobs for new catalog items ----

// BenchQuickNeeds derives what one Quick shard needs from the model size: disk for the model, the pack and the
// modality's scratch space; RAM for the model plus a quarter and 1 GiB of runtime overhead. VRAM 0: a Quick shard may
// run on CPU, so GPU providers qualify too.
func BenchQuickNeeds(modelBytes int64, modality string) benchNeeds {
	mb := (modelBytes + (1<<20 - 1)) >> 20
	return benchNeeds{DiskMB: min(mb+benchPackMB+benchScratchMB[modality], benchMaxMB),
		RAMMB: min(mb+mb/4+1024, benchMaxMB), Modality: modality}
}

func (g *Gateway) benchAuto(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey, now time.Time) *apiErr {
	// SECURITY: only a full admin key (the catalog hub or the operator) may queue with a past order time (CWE-285).
	if k.Role != "admin" {
		return newErr(403, "a full admin key is required", "forbidden")
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		switch key {
		case "model_cid", "publisher_key_id", "posted_at", "model_bytes", "modality", "suites":
		default:
			return newErr(400, "unknown field", "invalid_request")
		}
	}
	model, _ := body["model_cid"].(string)
	pub, _ := body["publisher_key_id"].(string)
	mod, _ := body["modality"].(string)
	posted, okP := benchWhole(body, "posted_at", now.Add(-366*24*time.Hour).UnixMilli(), now.Add(time.Minute).UnixMilli())
	size, okB := benchWhole(body, "model_bytes", 1, benchMaxMB<<20)
	if _, has := body["posted_at"]; !has {
		okP = false
	}
	if _, has := body["model_bytes"]; !has {
		okB = false
	}
	if !benchCIDRe.MatchString(model) || !benchKeyIDRe.MatchString(pub) || !benchModalites[mod] || !okP || !okB {
		return newErr(400, "need model_cid, publisher_key_id, posted_at (Unix ms, within the last year), "+
			"model_bytes and modality", "invalid_request")
	}
	suites := benchQuickSuites[mod]
	if v, has := body["suites"]; has {
		list, isList := v.([]any)
		if !isList || len(list) == 0 || len(list) > benchMaxAuto {
			return newErr(400, "suites must be a list of 1-16 suite ids", "invalid_request")
		}
		suites = nil
		for _, s := range list {
			id, _ := s.(string)
			if !benchSuiteRe.MatchString(id) {
				return newErr(400, "suite ids are [a-z0-9-]", "invalid_request")
			}
			suites = append(suites, id)
		}
	}
	needs := BenchQuickNeeds(size, mod)
	queued, skipped := []Map{}, []Map{}
	if len(suites) == 0 {
		skipped = append(skipped, Map{"modality": mod, "reason": "no Quick suite for this modality has a runner yet"})
	}
	at := time.UnixMilli(posted)
	for _, suite := range suites {
		// The publisher's key owns the job: it can watch or cancel it and can never grade it (CWE-345). The fixed
		// request id makes a repeated call from the hub join the same jobs.
		j, created, ae := b.enqueueLocked(pub, model, suite, "quick", "auto", 1, needs, at)
		if ae != nil {
			skipped = append(skipped, Map{"suite": suite, "reason": ae.msg})
			continue
		}
		v := b.view(j, now)
		v["created"] = created
		queued = append(queued, v)
	}
	log.Printf("bench: automatic Quick jobs for publisher key %s: %d queued, %d skipped", pub, len(queued), len(skipped))
	return ok(w, Map{"object": "bench.auto", "needs": needs, "queued": queued, "skipped": skipped})
}

// benchAutoShards is NBS-16 auto-sharding: how many shards a job gets when the submitter does not say.
//
//   - Quick jobs are one shard (they are small by design and run on one provider).
//   - Standard and Full jobs with a stated item count get ceil(items / per) shards, so each provider runs about
//     `per` items (GATEWAY_BENCH_SHARD_ITEMS) and a large suite is spread over several providers.
//   - Standard and Full jobs without an item count get a fixed split (Standard 4, Full 16).
//
// The result is always 1..benchMaxShards. Security: pure arithmetic on range-checked input (CWE-190 avoided by
// the caps: items <= 10 million, per >= 1).
func benchAutoShards(tier string, items int64, per int) int {
	if tier == "quick" {
		return 1
	}
	if per < 1 {
		per = 1
	}
	n := int64(0)
	switch {
	case items > 0:
		n = (items + int64(per) - 1) / int64(per)
	case tier == "full":
		n = 16
	default:
		n = 4
	}
	if n < 1 {
		n = 1
	}
	if n > benchMaxShards {
		n = benchMaxShards
	}
	return int(n)
}
