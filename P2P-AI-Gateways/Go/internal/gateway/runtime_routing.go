package gateway

// runtime_routing.go — opt-in runtime routing pieces of ADR-048, ADR-049 and ADR-050 (owner choice 2026-12-07:
// "Build all as opt-in"). Every switch is off by default, and off reproduces the routing before this file exactly.
//
//   - Context affinity (ADR-048 D32, GATEWAY_CTX_AFFINITY=on): a node whose loaded copy of the model already has a
//     context at least the request's gets wCtx extra score, so the request does not make its backend reload the model
//     (55-62 s for a 32B model on the reference PC). Nodes report each loaded model's context (Go node
//     runtime_hints.go, /api/ps context_length).
//   - Exact KV accounting (ADR-048 D2, GATEWAY_KV_EXACT=on): when a node reported kv_bytes_per_token for the model,
//     the extra context memory of a long-context request is that figure x (context bucket - default context),
//     instead of the GATEWAY_KV_CACHE_RATIO rule of thumb. The same figure is used when planning and when reserving.
//   - Prefix affinity (ADR-050, GATEWAY_PREFIX_AFFINITY=on): chained SHA-256 hashes of the request's message prefix
//     in 1 KiB blocks, salted per gateway, map to the nodes that recently answered that prefix for the same model.
//     The node holding the longest match gets up to wPrefix extra score (it has the prefix in its KV cache); a new
//     prefix is spread by a small rendezvous-hash term, so equal nodes split new prefixes evenly and repeat ones
//     land on the same node. The queue term (up to 30) still outweighs it when that node is busy.
//   - Tier spill (ADR-049 point 2, GATEWAY_TIER_SPILL_SEC, 0 = off): when the first candidate's expected wait
//     (its average job time x in-flight jobs / job slots) is above the threshold and an idle node of a higher tier
//     is a candidate too, that idle node goes first.
//   - Bandwidth speed score (ADR-049 point 1, GATEWAY_SPEED_SCORE=bandwidth, default tps): the speed term compares
//     nodes by B_eff = tokens/s x the gigabytes the answering model holds (delivered memory bandwidth, GB/s) instead
//     of plain tokens/s, so a node that serves big models no longer looks slow next to one that last ran a small one.
//     A sample counts only when the gateway knows the model's size on that node (a resident with GB > 0).
//
// Inputs / trust boundaries: the request's messages and options (client input, already validated by checkOptions
// and the request parser); node reports of context and kv_bytes_per_token (untrusted, clamped when parsed in
// node_attach.go); operator settings (GATEWAY_* environment).
// Outputs: score bonuses and an order of the already-filtered candidates; the prefix index (hashes only).
//
// Security controls:
//   - Ordering only: every bonus and the spill act on the candidate list after the trust, licence, origin, tools and
//     requirements filters, so a false node report or a crafted prompt can change the order but never adds a node a
//     request could not use (NIST AC-4, AC-6). A node that lies about its context only gets work it then reloads for.
//   - The prefix index stores hashes only, never prompt text; the per-gateway random salt (crypto/rand) stops two
//     gateways' hashes from being compared, and the same prefix with another model has other hashes (CWE-200,
//     ADR-050 point 3). Hashes are not logged.
//   - Bounded state: at most GATEWAY_PREFIX_AFFINITY_ENTRIES hashes (LRU: the least recently used is evicted, never
//     cleared, ADR-053), at most prefixNodesMax nodes per hash and prefixMaxBlocks blocks per request (CWE-770).
//   - kv_bytes_per_token from a node is clamped (0..maxKVBytesPerToken) before use; a node can over-report only to
//     get less work, and under-reporting is bounded by the per-device memory check that still runs (CWE-20).
//   - Settings are allow-listed words and bounded numbers; anything else stops start-up (CWE-20, fail closed).
// Dependencies: standard library only (crypto/sha256, crypto/rand, container/list).

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"sync"
)

const (
	wPrefix     = 20.0 // ADR-050: the node that holds the longest matching prefix
	wRendezvous = 2.0  // spreads new prefixes evenly among otherwise equal nodes
	wCtx        = 10.0 // ADR-048 D32: loaded context already fits, no reload
	// prefixBlock is the size of one prefix block in bytes (about 250 tokens).
	prefixBlock = 1024
	// prefixMaxBlocks bounds the blocks hashed per request (256 KiB of messages; CWE-770).
	prefixMaxBlocks = 256
	// prefixFullBlocks is the match length (8 KiB, about 2,000 tokens) that earns the whole wPrefix.
	prefixFullBlocks = 8
	// prefixNodesMax bounds the nodes remembered per hash (newest first).
	prefixNodesMax = 4
	// prefixEntriesDefault / Min / Max bound GATEWAY_PREFIX_AFFINITY_ENTRIES.
	prefixEntriesDefault = 65536
	prefixEntriesMin     = 256
	prefixEntriesMax     = 1 << 20
	// tierSpillMaxSec bounds GATEWAY_TIER_SPILL_SEC.
	tierSpillMaxSec = 600.0
	// maxKVBytesPerToken bounds a node-reported kv_bytes_per_token (16 MiB per token is far above any model).
	maxKVBytesPerToken = 16 << 20
)

// gatewayCtxBuckets mirror the Go node's context buckets (runtime_hints.go): a node with ctx_buckets on rounds a
// request up to one of these, so exact KV accounting reserves for the bucket, never less than the node will use.
var gatewayCtxBuckets = [...]int{2048, 4096, 8192, 16384, 32768, 65536, 131072}

// RuntimeRouting holds the switches of this file. The zero value is "all off".
type RuntimeRouting struct {
	CtxAffinity    bool    // GATEWAY_CTX_AFFINITY (off|on)
	KVExact        bool    // GATEWAY_KV_EXACT (off|on)
	PrefixAffinity bool    // GATEWAY_PREFIX_AFFINITY (off|on)
	PrefixEntries  int     // GATEWAY_PREFIX_AFFINITY_ENTRIES (256..1048576, default 65536)
	TierSpillSec   float64 // GATEWAY_TIER_SPILL_SEC (0..600, 0 = off)
	SpeedBandwidth bool    // GATEWAY_SPEED_SCORE (tps|bandwidth, default tps): ADR-049 point 1
	Snapshot       bool    // GATEWAY_ROUTE_SNAPSHOT (off|on): ADR-051 R-2 lock-free ranking (route_snapshot.go)
	SnapshotMS     int     // GATEWAY_ROUTE_SNAPSHOT_MS (1..1000, default 50): the snapshot's largest age
	// raw words, kept for validation (a typo must stop start-up rather than read as off).
	ctxWord, kvWord, prefixWord, speedWord, snapWord string
}

// runtimeRoutingFromEnv reads the settings. g and num are ConfigFromEnv's GATEWAY_ getters.
func runtimeRoutingFromEnv(c *Config, g func(key, def string) string, num func(key string, def float64) float64) {
	rt := &c.Runtime
	rt.ctxWord = strings.ToLower(strings.TrimSpace(g("CTX_AFFINITY", "off")))
	rt.kvWord = strings.ToLower(strings.TrimSpace(g("KV_EXACT", "off")))
	rt.prefixWord = strings.ToLower(strings.TrimSpace(g("PREFIX_AFFINITY", "off")))
	rt.CtxAffinity, rt.KVExact, rt.PrefixAffinity = rt.ctxWord == "on", rt.kvWord == "on", rt.prefixWord == "on"
	rt.PrefixEntries = int(num("PREFIX_AFFINITY_ENTRIES", prefixEntriesDefault))
	rt.TierSpillSec = num("TIER_SPILL_SEC", 0)
	rt.speedWord = strings.ToLower(strings.TrimSpace(g("SPEED_SCORE", "tps")))
	rt.SpeedBandwidth = rt.speedWord == "bandwidth"
	rt.snapWord = strings.ToLower(strings.TrimSpace(g("ROUTE_SNAPSHOT", "off")))
	rt.Snapshot = rt.snapWord == "on"
	rt.SnapshotMS = int(num("ROUTE_SNAPSHOT_MS", snapshotMSDefault))
}

// validRuntimeRouting checks the settings (CWE-20): words are off|on, numbers in range; anything else stops start-up.
func validRuntimeRouting(c *Config) error {
	rt := &c.Runtime
	for name, w := range map[string]string{"GATEWAY_CTX_AFFINITY": rt.ctxWord, "GATEWAY_KV_EXACT": rt.kvWord,
		"GATEWAY_PREFIX_AFFINITY": rt.prefixWord, "GATEWAY_ROUTE_SNAPSHOT": rt.snapWord} {
		if w != "" && w != "off" && w != "on" {
			return errors.New(name + " must be off or on")
		}
	}
	// SECURITY: an unknown speed-score word stops start-up instead of silently meaning tps (CWE-20, fail closed).
	if rt.speedWord != "" && rt.speedWord != "tps" && rt.speedWord != "bandwidth" {
		return errors.New("GATEWAY_SPEED_SCORE must be tps or bandwidth")
	}
	if rt.PrefixEntries == 0 {
		rt.PrefixEntries = prefixEntriesDefault
	}
	if rt.PrefixEntries < prefixEntriesMin || rt.PrefixEntries > prefixEntriesMax {
		return errors.New("GATEWAY_PREFIX_AFFINITY_ENTRIES must be 256-1048576")
	}
	if math.IsNaN(rt.TierSpillSec) || rt.TierSpillSec < 0 || rt.TierSpillSec > tierSpillMaxSec {
		return errors.New("GATEWAY_TIER_SPILL_SEC must be 0-600 (0 = off)")
	}
	if rt.SnapshotMS == 0 {
		rt.SnapshotMS = snapshotMSDefault
	}
	// SECURITY: a bounded age keeps routing data at most one second stale (CWE-20); capacity stays exact because
	// AcquireKV re-checks the live node under the lock.
	if rt.SnapshotMS < 1 || rt.SnapshotMS > snapshotMSMax {
		return errors.New("GATEWAY_ROUTE_SNAPSHOT_MS must be 1-1000")
	}
	return nil
}

// any reports whether at least one switch needs per-request hints.
func (rt RuntimeRouting) any() bool {
	return rt.CtxAffinity || rt.KVExact || rt.PrefixAffinity || rt.TierSpillSec > 0
}

// ctxBucketUp is the smallest gateway bucket at or above ctx (ctx itself above the largest).
func ctxBucketUp(ctx int) int {
	for _, b := range gatewayCtxBuckets {
		if b >= ctx {
			return b
		}
	}
	return ctx
}

// routeHints is what one request tells the ranking. nil = no hints (every switch off).
type routeHints struct {
	ctx      int        // requested num_ctx, 0 = not set
	prefix   [][32]byte // chained prefix hashes, shortest first (PrefixAffinity)
	matchK   int        // blocks of the longest prefix match
	matchSet []string   // nodes that answered that prefix, newest first
}

// prefixIndex maps prefix hashes to the nodes that recently answered them, least recently used first out.
type prefixIndex struct {
	mu   sync.Mutex
	salt [32]byte
	max  int
	ll   *list.List // front = most recently used; values are *prefixEntry
	m    map[[32]byte]*list.Element
}

type prefixEntry struct {
	key   [32]byte
	nodes []string
}

// newPrefixIndex makes an index of at most max hashes with a fresh random salt.
// SECURITY: crypto/rand salt; a failure to read it stops prefix affinity (nil index) rather than use a fixed salt
// that would let two gateways' hashes be compared (CWE-330, CWE-200).
func newPrefixIndex(max int) *prefixIndex {
	x := &prefixIndex{max: max, ll: list.New(), m: map[[32]byte]*list.Element{}}
	if _, err := rand.Read(x.salt[:]); err != nil {
		return nil
	}
	return x
}

// hashes returns the chained hashes of msgs' full 1 KiB blocks for model, shortest prefix first. Only full blocks
// count: the open last block is what the next turn extends. The role and text of each message are hashed, with
// separators, so moving text between messages changes the hash.
func (x *prefixIndex) hashes(model string, msgs []Map) [][32]byte {
	if x == nil {
		return nil
	}
	var buf []byte
	limit := prefixBlock * prefixMaxBlocks
	for _, m := range msgs {
		role, _ := m["role"].(string)
		buf = append(buf, role...)
		buf = append(buf, 0)
		buf = append(buf, contentOf(m)...)
		buf = append(buf, 0x1e)
		if len(buf) >= limit {
			buf = buf[:limit]
			break
		}
	}
	n := len(buf) / prefixBlock
	if n == 0 {
		return nil
	}
	h := sha256.New()
	h.Write(x.salt[:])
	h.Write([]byte(modelKey(model)))
	var prev [32]byte
	copy(prev[:], h.Sum(nil))
	out := make([][32]byte, 0, n)
	for i := 0; i < n; i++ {
		h.Reset()
		h.Write(prev[:])
		h.Write(buf[i*prefixBlock : (i+1)*prefixBlock])
		copy(prev[:], h.Sum(nil))
		out = append(out, prev)
	}
	return out
}

// match returns the longest prefix of hs that the index knows: its length in blocks and its nodes (a copy).
func (x *prefixIndex) match(hs [][32]byte) (int, []string) {
	if x == nil || len(hs) == 0 {
		return 0, nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := len(hs) - 1; i >= 0; i-- {
		if el, ok := x.m[hs[i]]; ok {
			x.ll.MoveToFront(el)
			return i + 1, append([]string(nil), el.Value.(*prefixEntry).nodes...)
		}
	}
	return 0, nil
}

// note records that node answered the prefix hs: every block hash now lists node first.
// SECURITY: bounded (CWE-770); when full, the least recently used hash is evicted, one at a time (ADR-053).
func (x *prefixIndex) note(hs [][32]byte, node string) {
	if x == nil || len(hs) == 0 || node == "" {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, k := range hs {
		if el, ok := x.m[k]; ok {
			e := el.Value.(*prefixEntry)
			kept := []string{node}
			for _, nm := range e.nodes {
				if nm != node && len(kept) < prefixNodesMax {
					kept = append(kept, nm)
				}
			}
			e.nodes = kept
			x.ll.MoveToFront(el)
			continue
		}
		for x.ll.Len() >= x.max {
			old := x.ll.Back()
			x.ll.Remove(old)
			delete(x.m, old.Value.(*prefixEntry).key)
		}
		x.m[k] = x.ll.PushFront(&prefixEntry{key: k, nodes: []string{node}})
	}
}

// size is the number of hashes held (tests, admin view).
func (x *prefixIndex) size() int {
	if x == nil {
		return 0
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.ll.Len()
}

// routeHintsFor builds the hints of request c, once (cached on c). nil when every switch is off.
func (g *Gateway) routeHintsFor(c *Canon) *routeHints {
	rt := g.Reg.rt
	if !rt.any() {
		return nil
	}
	if c.rtHints != nil {
		return c.rtHints
	}
	h := &routeHints{ctx: contextTokens(c.Options)}
	if rt.PrefixAffinity {
		h.prefix = g.Reg.prefix.hashes(c.Model, c.Messages)
		h.matchK, h.matchSet = g.Reg.prefix.match(h.prefix)
	}
	c.rtHints = h
	return h
}

// prefixCtxKey carries a request's prefix hashes from the handler to the call that records the serving node.
type prefixCtxKey struct{}

// withPrefix attaches c's prefix hashes to ctx (unchanged when prefix affinity is off or the prompt is short).
func withPrefix(ctx context.Context, c *Canon) context.Context {
	if c.rtHints == nil || len(c.rtHints.prefix) == 0 {
		return ctx
	}
	return context.WithValue(ctx, prefixCtxKey{}, c.rtHints.prefix)
}

// notePrefix records that n answered the request in ctx (called after a successful answer only).
func (g *Gateway) notePrefix(ctx context.Context, n *Node) {
	if n == nil || !g.Reg.rt.PrefixAffinity {
		return
	}
	if hs, _ := ctx.Value(prefixCtxKey{}).([][32]byte); len(hs) > 0 {
		g.Reg.prefix.note(hs, n.Name)
	}
}

// rendezvous is a stable number in [0, 1) for (first prefix hash, node name): equal nodes split new prefixes evenly.
func rendezvous(first [32]byte, name string) float64 {
	h := sha256.New()
	h.Write(first[:])
	h.Write([]byte(name))
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return float64(binary.BigEndian.Uint64(sum[:8])>>11) / float64(uint64(1)<<53)
}

// runtimeBonusLocked is the extra score of n for request h and model: prefix, rendezvous and ctx terms (each 0 when
// its switch is off). Caller holds r.mu.
func (r *Registry) runtimeBonusLocked(n *Node, model string, h *routeHints, now float64) (prefix, ctx float64) {
	if h == nil {
		return 0, 0
	}
	if r.rt.PrefixAffinity && len(h.prefix) > 0 {
		for _, nm := range h.matchSet {
			if nm == n.Name {
				prefix = wPrefix * math.Min(1, float64(h.matchK)/prefixFullBlocks)
				break
			}
		}
		prefix += wRendezvous * rendezvous(h.prefix[0], n.Name)
	}
	if r.rt.CtxAffinity && h.ctx > 0 {
		if x := n.findResident(model, now); x != nil && x.Ctx >= h.ctx {
			ctx = wCtx
		}
	}
	return prefix, ctx
}

// modelKVLocked is the kv_bytes_per_token reported for model by any node that has it loaded (the figure is a
// property of the model file, so one node's report applies to all), or 0. Caller holds r.mu.
func (r *Registry) modelKVLocked(model string) int64 {
	k := modelKey(model)
	var best int64
	for _, n := range r.Nodes {
		for _, x := range n.sched.Residents {
			if modelKey(x.Name) == k && x.KVBPT > best {
				best = x.KVBPT // the largest report is the safe one (CWE-770)
			}
		}
	}
	return best
}

// exactKVGB is the extra context memory (GB) a request for ctx tokens needs with kv bytes per token, on top of the
// model estimate that covers DefaultCtx: kv x (bucket(ctx) - DefaultCtx). def when kv is unknown or ctx is within the
// default.
func (r *Registry) exactKVGB(kv int64, ctx int, def float64) float64 {
	if kv <= 0 || ctx <= r.sched.DefaultCtx {
		return def
	}
	return float64(kv) * float64(ctxBucketUp(ctx)-r.sched.DefaultCtx) / (1 << 30)
}

// KVExtraGBFor is KVExtraGB for one request of ctx tokens of model, exact when GATEWAY_KV_EXACT=on and a node reported
// the model's kv_bytes_per_token. Used by acquire, so the reservation matches what planning checked.
func (r *Registry) KVExtraGBFor(model string, need float64, ctx int) float64 {
	def := r.KVExtraGB(need, ctx)
	if !r.rt.KVExact {
		return def
	}
	r.mu.Lock()
	kv := r.modelKVLocked(model)
	r.mu.Unlock()
	return r.exactKVGB(kv, ctx, def)
}

// expectedWaitLocked estimates how long a new job waits on n: its average job time x in-flight jobs / job slots
// (JobLimit, or 1 when unknown). 0 when nothing is measured or nothing runs. Caller holds r.mu.
func expectedWaitLocked(n *Node) float64 {
	if n.Inflight <= 0 || n.sched.JobS <= 0 {
		return 0
	}
	slots := n.JobLimit
	if slots < 1 {
		slots = 1
	}
	return n.sched.JobS * float64(n.Inflight) / float64(slots)
}

// spillLocked applies tier spill to a ranked list (ADR-049 point 2): when the first candidate's expected wait is above
// TierSpillSec and an idle candidate of a higher tier exists, that candidate moves to the front. Only the order of
// already-eligible candidates changes (NIST AC-4). Caller holds r.mu.
func (r *Registry) spillLocked(ranked []scored, order map[string]int) []scored {
	if r.rt.TierSpillSec <= 0 || len(ranked) < 2 {
		return ranked
	}
	first := ranked[0]
	wait := expectedWaitLocked(first.n)
	if wait <= r.rt.TierSpillSec {
		return ranked
	}
	for i := 1; i < len(ranked); i++ {
		c := ranked[i]
		if c.n.orchOverflow || order[c.n.Cluster] <= order[first.n.Cluster] || c.n.Inflight > 0 {
			continue
		}
		if c.why != nil {
			c.why["spilled"] = Map{"from_cluster": first.n.Cluster, "expected_wait_s": round2(wait)}
		}
		out := make([]scored, 0, len(ranked))
		out = append(out, c)
		out = append(out, ranked[:i]...)
		return append(out, ranked[i+1:]...)
	}
	return ranked
}

// CandidatesHint is CandidatesKV with the request's runtime hints (h may be nil). minTrust is required (NIST AC-4).
func (r *Registry) CandidatesHint(model string, need, kv float64, minTrust Trust, h *routeHints) []*Node {
	// ADR-051 R-2: with GATEWAY_ROUTE_SNAPSHOT=on the request ranks a frozen copy without the registry lock
	// (route_snapshot.go); AcquireKV then re-checks the live node, so capacity stays exact.
	if r.rt.Snapshot {
		if out, ok := r.candidatesFromSnapshot(model, need, kv, minTrust, h); ok {
			return out
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ranked, _ := r.rankLocked(model, need, kv, minTrust, h, false)
	out := make([]*Node, 0, len(ranked))
	for _, s := range ranked {
		out = append(out, s.n)
	}
	return out
}

// maxBandwidthGB bounds one B_eff sample (GB/s). 100 TB/s is far above any device, so only a hostile or broken
// timing report reaches it; such a sample is dropped rather than clamped (CWE-20).
const maxBandwidthGB = 100000.0

// observeBandwidthLocked records one B_eff sample (ADR-049 point 1): tokens/s of a completed job times the gigabytes
// the answering model holds on the node. Samples without a known size (HTTP nodes without a resident, distributed
// nodes) are skipped, so the score stays neutral for them rather than guessed.
//
// Security: tps comes from node-reported timings already bounded by the caller; the product is checked for NaN, Inf
// and maxBandwidthGB before it touches the EWMA, so one bad report cannot pin a node at the top (CWE-20, CWE-682).
// Caller holds r.mu.
func observeBandwidthLocked(n *Node, res *resident, tps float64) {
	if res == nil || res.GB <= 0 || tps <= 0 {
		return
	}
	b := tps * res.GB
	if math.IsNaN(b) || math.IsInf(b, 0) || b > maxBandwidthGB {
		return
	}
	if n.sched.Beff == 0 {
		n.sched.Beff = b
	} else {
		n.sched.Beff = (1-ewmaAlpha)*n.sched.Beff + ewmaAlpha*b
	}
}

// speedOfLocked is the speed figure the score compares: B_eff with GATEWAY_SPEED_SCORE=bandwidth, otherwise the
// tokens/s EWMA (the behaviour before ADR-049). 0 = not measured yet. Caller holds r.mu.
func (r *Registry) speedOfLocked(n *Node) float64 {
	if r.rt.SpeedBandwidth {
		return n.sched.Beff
	}
	return n.sched.TPS
}
