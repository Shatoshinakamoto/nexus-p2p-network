package gateway

// bench_hosts.go — NBS-45 (nexus-engine docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md section 8.9; owner ask
// 2026-12-22): choose a node by a minimum score on a named benchmark, measured on that node's own hardware.
//
// A node sends, in its capabilities,
//
//	bench_hosts = [{"model": "<tag it serves>", "card": "<nexus-bench-host-v1 text>", "results": ["<record text>"...],
//	                "proof": "<128 hex>"}]
//
// The card and results are signed with the owner's benchmark key. The proof is that key's Ed25519 signature over
// sharepkg.HostProofText: it ties the card to THIS node id and tag, so a node cannot show somebody else's card.
// A chat request may then carry requirements.min_score, and the operator may give a tier (cluster) a floor with
// GATEWAY_BENCH_TIER_FLOORS. The decision itself is sharepkg.CheckHost, the same rule as nexus-engine's host.rs.
//
// Inputs / trust boundaries: node capabilities (untrusted), request JSON (untrusted), settings (operator).
// Outputs: a narrower node list, fixed reason words, and admin-only details in the scheduler explanation.
//
// Security:
//   - Off unless GATEWAY_BENCH_HOSTS=on; then a request with min_score is never served without the check: every doubt
//     removes the node, and no node left is a 503 with reasons (CWE-636, NIST SC-24).
//   - A floor only removes nodes. Trust, licence, approval and requirement filters run as before (NIST AC-4, AC-6).
//   - Signatures of card, results and proof are checked once on arrival (CWE-347); the node id is the hash of the key
//     the node attached with, so the proof cannot be replayed by another node (CWE-345, CWE-294).
//   - Public nodes always need confirmation by an admitted key (GATEWAY_BENCH_HOST_KEYS), whatever the request says
//     (NBS-D13): their own claim is not enough.
//   - Bounded: 8 entries per node, 8 results per entry, 512 KiB per text, 1 MiB together (CWE-400, CWE-770).
//   - Users see only counts per reason, never node names (CWE-200).
//
// What it does not prove: that the tag really is the model behind the card's CID (the node says so), or that the node
// serves the same model later. Name model_cid in the request to pin the model, and use trusted nodes where it matters.
//
// Dependencies: Go standard library and the node module's sharepkg (record verifier shared with nexus-engine).

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	benchHostMaxCards   = 8
	benchHostMaxKeys    = 64
	benchHostMaxTiers   = 32
	benchHostMinItems   = 100 // default least number of items
	benchHostMaxAgeDays = 30  // default and largest age of a result
	benchHostTolerance  = 950 // share of equal items that counts as agreement, permille (as GATEWAY_BENCH_VERIFY_TOLERANCE)
	benchHostMaxValue   = 1e6 // largest score or rating a floor may name
)

var benchHostCIDRe = regexp.MustCompile(`^(b[a-z2-7]{20,120}|Qm[1-9A-HJ-NP-Za-km-z]{44})$`)

// benchHostEntry is one verified card of a node. It is never changed after it is built, so requests read it without a
// lock (CWE-362).
type benchHostEntry struct {
	key     string // modelKey of the tag
	card    *sharepkg.HostCard
	results []*sharepkg.HostResult
}

// parseBenchHosts verifies the bench_hosts capability of node peerID. A bad entry is skipped, never an error to the
// node (cards are optional); a list over a cap is dropped whole.
//
// SECURITY: only tags the node offers; every signature is checked here, once (CWE-347, CWE-400).
func parseBenchHosts(v any, peerID string, models []string) []benchHostEntry {
	list, ok := v.([]any)
	if !ok || len(list) == 0 || len(list) > benchHostMaxCards {
		return nil
	}
	total := 0
	for _, x := range list { // the size rule first, before any signature work
		e, _ := x.(map[string]any)
		card, _ := e["card"].(string)
		rs, _ := e["results"].([]any)
		if len(rs) > sharepkg.MaxHostBundleResults {
			return nil
		}
		total += len(card)
		for _, r := range rs {
			s, _ := r.(string)
			total += len(s)
		}
	}
	if total > sharepkg.MaxHostBundleBytes {
		return nil
	}
	offered := map[string]bool{}
	for _, m := range models {
		offered[modelKey(m)] = true
	}
	pol := sharepkg.PolicyFromEnv()
	var out []benchHostEntry
	for _, x := range list {
		e, ok := x.(map[string]any)
		if !ok || !fitExactKeys(e, "model", "card", "results", "proof") {
			continue
		}
		h := sharepkg.HostBundle{}
		h.Model, _ = e["model"].(string)
		h.Card, _ = e["card"].(string)
		h.Proof, _ = e["proof"].(string)
		rs, _ := e["results"].([]any)
		for _, r := range rs {
			s, _ := r.(string)
			h.Results = append(h.Results, s)
		}
		if !offered[modelKey(h.Model)] {
			continue
		}
		// SECURITY: card, results and proof are checked for THIS node id and tag (CWE-345, CWE-347).
		card, results, err := h.Verify(peerID, pol)
		if err != nil {
			continue
		}
		entry := benchHostEntry{key: modelKey(h.Model), card: card, results: results}
		if slices.ContainsFunc(out, func(o benchHostEntry) bool { return o.key == entry.key }) {
			continue // one card per model: the first counts
		}
		out = append(out, entry)
	}
	return out
}

// scoreFloor is a parsed minimum score.
type scoreFloor struct {
	sharepkg.MinScore
	modelCID string // "" = any model behind the tag
	raw      string // for messages; allow-listed parts only
}

// parseScoreFloor validates requirements.min_score:
//
//	{"benchmark": "gsm8k", "min": 0.7, "min_items": 100, "max_age_days": 30, "confident": true, "confirm": 1,
//	 "model_cid": "bafk..."}
//
// Exactly one of min and max is given: max for benchmarks where lower is better (word error rate, FID). Everything but
// benchmark and the limit is optional.
//
// SECURITY: strict schema, every number bounded, and the wrong direction is an error, never a guess (CWE-20).
func parseScoreFloor(v any) (*scoreFloor, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("min_score must be an object")
	}
	f := &scoreFloor{MinScore: sharepkg.MinScore{MinItems: benchHostMinItems, MaxAgeSecs: benchHostMaxAgeDays * 86400,
		TolerancePermille: benchHostTolerance}}
	whole := func(k string, lo, hi float64) (int64, error) {
		n, isNum := m[k].(float64)
		if !isNum || n != math.Trunc(n) || n < lo || n > hi {
			return 0, fmt.Errorf("min_score.%s must be a whole number from %.0f to %.0f", k, lo, hi)
		}
		return int64(n), nil
	}
	var err error
	limits := ""
	for k, val := range m {
		switch k {
		case "benchmark":
			f.Benchmark, _ = val.(string)
		case "min", "max":
			n, isNum := val.(float64)
			if !isNum || limits != "" || math.Abs(n) > benchHostMaxValue || math.IsNaN(n) {
				return nil, errors.New("min_score needs one number, min or max")
			}
			limits, f.LimitMicro = k, int64(math.Round(n*1e6))
		case "min_items":
			f.MinItems, err = whole(k, 1, 10_000_000)
		case "max_age_days":
			var d int64
			d, err = whole(k, 1, benchHostMaxAgeDays)
			f.MaxAgeSecs = d * 86400
		case "confident":
			if f.Confident, ok = val.(bool); !ok {
				err = errors.New("min_score.confident must be true or false")
			}
		case "confirm":
			var n int64
			n, err = whole(k, 0, benchHostMaxKeys)
			f.ConfirmPeers = int(n)
		case "model_cid":
			if f.modelCID, _ = val.(string); !benchHostCIDRe.MatchString(f.modelCID) {
				err = errors.New("min_score.model_cid is not a CID")
			}
		default:
			err = errors.New("min_score has an unknown key")
		}
		if err != nil {
			return nil, err
		}
	}
	lower, known := sharepkg.BenchKnown(f.Benchmark)
	switch {
	case !known:
		return nil, errors.New("min_score.benchmark is not a known benchmark id")
	case lower && limits != "max":
		return nil, errors.New("lower is better for this benchmark: give min_score.max")
	case !lower && limits != "min":
		return nil, errors.New("higher is better for this benchmark: give min_score.min")
	}
	f.raw = fmt.Sprintf("%s %s %s", f.Benchmark, limits, strconv.FormatFloat(float64(f.LimitMicro)/1e6, 'f', -1, 64))
	return f, nil
}

// parseTierFloors reads GATEWAY_BENCH_TIER_FLOORS: comma-separated tier=benchmark:limit[:items], for example
// "large=gsm8k:0.7,small=gsm8k:0.4:50". The limit is a minimum, or a maximum for error metrics. "" = none.
func parseTierFloors(raw string) (map[string]*scoreFloor, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := map[string]*scoreFloor{}
	for _, part := range strings.Split(raw, ",") {
		tier, rest, ok := strings.Cut(strings.TrimSpace(part), "=")
		w := strings.Split(rest, ":")
		if !ok || tier == "" || len(w) < 2 || len(w) > 3 {
			return nil, errors.New("GATEWAY_BENCH_TIER_FLOORS entries look like tier=benchmark:limit or tier=benchmark:limit:items")
		}
		if _, dup := out[tier]; dup {
			return nil, errors.New("GATEWAY_BENCH_TIER_FLOORS names a tier twice")
		}
		n, err := strconv.ParseFloat(w[1], 64)
		if err != nil {
			return nil, errors.New("GATEWAY_BENCH_TIER_FLOORS has a limit that is not a number")
		}
		word := "min"
		if lower, _ := sharepkg.BenchKnown(w[0]); lower {
			word = "max"
		}
		m := map[string]any{"benchmark": w[0], word: n}
		if len(w) == 3 {
			items, err := strconv.Atoi(w[2])
			if err != nil {
				return nil, errors.New("GATEWAY_BENCH_TIER_FLOORS has an item count that is not a whole number")
			}
			m["min_items"] = float64(items)
		}
		f, err := parseScoreFloor(m)
		if err != nil {
			return nil, fmt.Errorf("GATEWAY_BENCH_TIER_FLOORS: %w", err)
		}
		out[tier] = f
	}
	if len(out) > benchHostMaxTiers {
		return nil, errors.New("GATEWAY_BENCH_TIER_FLOORS lists too many tiers")
	}
	return out, nil
}

// benchHostKeys parses GATEWAY_BENCH_HOST_KEYS: the 64-hex Ed25519 benchmark keys whose results confirm a claim.
func benchHostKeys(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []string
	for _, k := range strings.Split(raw, ",") {
		k = strings.ToLower(strings.TrimSpace(k))
		if !fitHex64Re.MatchString(k) {
			return nil, errors.New("GATEWAY_BENCH_HOST_KEYS must list 64-hex Ed25519 public keys, comma-separated")
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if len(out) > benchHostMaxKeys {
		return nil, errors.New("GATEWAY_BENCH_HOST_KEYS lists more than 64 keys")
	}
	return out, nil
}

// validateBenchHosts is the start-up check (fails closed on a bad setting, NIST CM-6).
func (f FabricConfig) validateBenchHosts() error {
	switch f.BenchHosts {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_BENCH_HOSTS must be off or on")
	}
	if _, err := benchHostKeys(f.BenchHostKeys); err != nil {
		return err
	}
	floors, err := parseTierFloors(f.BenchTierFloors)
	if err != nil {
		return err
	}
	if len(floors) > 0 && f.BenchHosts != "on" {
		// SECURITY: a floor that is written down but not enforced would be a silent gap (CWE-636).
		return errors.New("GATEWAY_BENCH_TIER_FLOORS needs GATEWAY_BENCH_HOSTS=on")
	}
	return nil
}

// benchHostRules are the parsed settings, made once per gateway.
type benchHostRules struct {
	on     bool
	keys   []string
	floors map[string]*scoreFloor
}

// hostRules returns the parsed settings; validateBenchHosts has already refused bad ones at start.
func (g *Gateway) hostRules() *benchHostRules {
	g.benchHostOnce.Do(func() {
		r := &benchHostRules{on: g.Cfg.Fabric.BenchHosts == "on"}
		r.keys, _ = benchHostKeys(g.Cfg.Fabric.BenchHostKeys)
		r.floors, _ = parseTierFloors(g.Cfg.Fabric.BenchTierFloors)
		g.benchHostRules = r
	})
	return g.benchHostRules
}

// minScoreAsked reports whether raw request body b names a minimum score, for paths that do not route by requirements.
func minScoreAsked(b Map) bool {
	m, _ := b["requirements"].(map[string]any)
	_, has := m["min_score"]
	return has
}

// scoreRequirementOK refuses a min_score this gateway cannot enforce.
//
// SECURITY: never ignored silently (CWE-636): with the switch off the request is refused, not served unchecked.
func (g *Gateway) scoreRequirementOK(r *Requirements) *apiErr {
	if r != nil && r.MinScore != nil && !g.hostRules().on {
		return newErr(400, "requirements.min_score is not enabled on this gateway", "min_score_off")
	}
	return nil
}

// benchHostResults collects every known verified result for model CID cid: what the attached nodes sent, results
// learned from trusted federation members, and single-shard results of this gateway's own benchmark queue.
func (g *Gateway) benchHostResults(cid string) []*sharepkg.HostResult {
	seen := map[string]bool{}
	var out []*sharepkg.HostResult
	add := func(r *sharepkg.HostResult) {
		if r.ModelCID == cid && !seen[r.CID] {
			seen[r.CID] = true
			out = append(out, r)
		}
	}
	g.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			for _, e := range n.BenchHosts {
				for _, r := range e.results {
					add(r)
				}
			}
		}
	})
	if f := g.benchFed; f != nil {
		f.mu.Lock()
		for _, x := range f.learned {
			if x.sum.ModelCID == cid {
				add(&sharepkg.HostResult{CID: sharepkg.CIDOf(x.raw), BenchResult: x.sum})
			}
		}
		f.mu.Unlock()
	}
	if g.Cfg.Fabric.Bench == "on" && g.Cfg.Fabric.BenchResultsDir != "" {
		for _, r := range g.benchBook().hostResults(cid) {
			add(r)
		}
	}
	return out
}

// hostResults returns the verified results of finished one-shard jobs for cid. Parts of a split job are left out: each
// part has other questions, so it is neither a node's whole score nor comparable with one.
func (b *benchBook) hostResults(cid string) []*sharepkg.HostResult {
	b.mu.Lock()
	var digests []string
	for _, j := range b.jobs {
		if j.ModelCID != cid || j.Primary != 1 || j.Reference != "" {
			continue
		}
		for _, s := range j.Shards {
			if s.Result != "" && len(digests) < benchHostScanMax {
				digests = append(digests, s.Result)
			}
		}
	}
	b.mu.Unlock()
	var out []*sharepkg.HostResult
	for _, d := range digests { // disk and signature work outside the queue lock
		if r := b.hostResult(d); r != nil {
			out = append(out, r)
		}
	}
	return out
}

const (
	benchHostScanMax  = 256  // queue results looked at for one model
	benchHostCacheMax = 2000 // verified queue results kept in memory
)

// benchHostCache keeps verified queue results by record digest.
type benchHostCache struct {
	mu sync.Mutex
	m  map[string]*sharepkg.HostResult
}

// hostResult reads and verifies one stored record, from memory when it was read before. nil = missing or not valid.
func (b *benchBook) hostResult(digest string) *sharepkg.HostResult {
	b.hosts.mu.Lock()
	r := b.hosts.m[digest]
	b.hosts.mu.Unlock()
	if r != nil {
		return r
	}
	raw := b.recordBytes(digest)
	if raw == nil {
		return nil // it may arrive later, so nothing is remembered
	}
	r, err := sharepkg.VerifyHostResult(raw, sharepkg.PolicyFromEnv())
	if err != nil {
		return nil
	}
	b.hosts.mu.Lock()
	defer b.hosts.mu.Unlock()
	if b.hosts.m == nil || len(b.hosts.m) >= benchHostCacheMax { // SECURITY: bounded (CWE-770)
		b.hosts.m = map[string]*sharepkg.HostResult{}
	}
	b.hosts.m[digest] = r
	return r
}

// scoreCheck decides floors for one request; results are read once per model CID.
type scoreCheck struct {
	g    *Gateway
	now  int64
	pool map[string][]*sharepkg.HostResult
	why  map[string]int // reason -> nodes, for the refusal text
}

func (g *Gateway) newScoreCheck() *scoreCheck {
	return &scoreCheck{g: g, now: time.Now().Unix(), pool: map[string][]*sharepkg.HostResult{}, why: map[string]int{}}
}

// one judges node n for model against floor f. why is "" when it passes, else a fixed reason word.
func (s *scoreCheck) one(n *Node, model string, f *scoreFloor) (met *sharepkg.HostMet, why string) {
	k := modelKey(model)
	i := slices.IndexFunc(n.BenchHosts, func(e benchHostEntry) bool { return e.key == k })
	if i < 0 {
		return nil, "no_card"
	}
	card := n.BenchHosts[i].card
	if f.modelCID != "" && f.modelCID != card.ModelCID {
		return nil, "other_model"
	}
	rs, ok := s.pool[card.ModelCID]
	if !ok {
		rs = s.g.benchHostResults(card.ModelCID)
		s.pool[card.ModelCID] = rs
	}
	req := f.MinScore
	req.Admitted = s.g.hostRules().keys
	// SECURITY: a public node's own word is never enough (NBS-D13 rule 4, CWE-345).
	if !n.Trust().Meets(TrustTrusted) {
		req.ConfirmPeers = max(req.ConfirmPeers, 1)
	}
	met, err := sharepkg.CheckHost(card, rs, req, s.now)
	if err != nil {
		return nil, err.Error()
	}
	return met, ""
}

// node judges n against its tier's floor and the request's. The first reason wins.
func (s *scoreCheck) node(n *Node, model string, req *Requirements) (mets []Map, why string) {
	floors := make([]*scoreFloor, 0, 2)
	if f := s.g.hostRules().floors[n.Cluster]; f != nil {
		floors = append(floors, f)
	}
	if req != nil && req.MinScore != nil {
		floors = append(floors, req.MinScore)
	}
	for _, f := range floors {
		met, why := s.one(n, model, f)
		if why != "" {
			return nil, why
		}
		mets = append(mets, Map{"benchmark": f.Benchmark, "value": float64(met.ValueMicro) / 1e6, "n_items": met.NItems,
			"hardware": met.Hardware, "confirmed_by": met.ConfirmedBy, "result_cid": met.ResultCID, "floor": f.raw})
	}
	return mets, ""
}

// scoreNeeded reports whether any floor can apply to a request with req.
func (g *Gateway) scoreNeeded(req *Requirements) bool {
	r := g.hostRules()
	return r.on && (len(r.floors) > 0 || (req != nil && req.MinScore != nil))
}

// eligible keeps the nodes of ns that meet c's requirements, its minimum score and their own tier's floor. The reasons
// of the last call that removed nodes stay on c for the refusal text.
//
// SECURITY: narrowing only (NIST AC-6); used wherever chat routing picks nodes, also by the failover wait.
func (g *Gateway) eligible(ns []*Node, c *Canon) []*Node {
	ns = meetsAll(ns, c.Requirements)
	if len(ns) == 0 || !g.scoreNeeded(c.Requirements) {
		return ns
	}
	s := g.newScoreCheck()
	out := ns[:0:0]
	for _, n := range ns {
		if _, why := s.node(n, c.Model, c.Requirements); why != "" {
			s.why[why]++
			continue
		}
		out = append(out, n)
	}
	if len(s.why) > 0 {
		c.scoreWhy = s.why
	}
	return out
}

// scoreRefusal is the 503 text part "below_minimum: 2, no_card: 1", or "" when no floor removed a node.
func scoreRefusal(why map[string]int) string {
	parts := make([]string, 0, len(why))
	for k, n := range why {
		parts = append(parts, fmt.Sprintf("%s: %d", k, n)) // SECURITY: fixed words and counts, no node names (CWE-200)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// explainScores applies the floors to an admin scheduler explanation (ExplainKV): nodes that fail move from candidates
// to excluded with the reason, nodes that pass show the score that counted.
func (g *Gateway) explainScores(out Map, model string, req *Requirements) Map {
	cands, _ := out["candidates"].([]Map)
	if !g.scoreNeeded(req) {
		return out
	}
	byName := map[string]*Node{}
	g.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			byName[n.Name] = n
		}
	})
	s := g.newScoreCheck()
	kept := make([]Map, 0, len(cands))
	excluded, _ := out["excluded"].([]Map)
	for _, m := range cands {
		name, _ := m["node"].(string)
		n := byName[name]
		if n == nil {
			continue // it left between the two reads
		}
		mets, why := s.node(n, model, req)
		if why != "" {
			excluded = append(excluded, Map{"node": n.Name, "cluster": n.Cluster, "trust": n.Trust().String(),
				"reason": "minimum score: " + why})
			continue
		}
		if len(mets) > 0 {
			m["scores"] = mets
		}
		kept = append(kept, m)
	}
	out["candidates"], out["excluded"] = kept, excluded
	return out
}
