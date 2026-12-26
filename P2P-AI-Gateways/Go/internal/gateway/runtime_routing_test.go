package gateway

// runtime_routing_test.go — tests for the opt-in runtime routing of runtime_routing.go (ADR-048 D2 / D32, ADR-049
// tier spill, ADR-050 prefix affinity). Security cases: switches are off by default and off changes nothing; a bonus
// never adds a node below the request's trust level (NIST AC-4); the prefix index holds hashes only, is salted per
// gateway and stays bounded by LRU eviction (CWE-200, CWE-770, ADR-053); bad settings and node numbers are refused
// (CWE-20).

import (
	"context"
	"math"
	"strings"
	"testing"
)

func rtMsgs(text string) []Map {
	return []Map{{"role": "system", "content": text}, {"role": "user", "content": "q"}}
}

func TestValidRuntimeRouting(t *testing.T) {
	get := func(env map[string]string) Config {
		var c Config
		runtimeRoutingFromEnv(&c, func(k, d string) string {
			if v, ok := env[k]; ok {
				return v
			}
			return d
		}, func(k string, d float64) float64 {
			if v, ok := env[k]; ok {
				if v == "x" {
					return -1
				}
				var f float64
				for _, ch := range v {
					f = f*10 + float64(ch-'0')
				}
				return f
			}
			return d
		})
		return c
	}
	c := get(nil)
	if err := validRuntimeRouting(&c); err != nil || c.Runtime.any() || c.Runtime.PrefixEntries != prefixEntriesDefault {
		t.Fatalf("defaults: %v %+v", err, c.Runtime)
	}
	c = get(map[string]string{"CTX_AFFINITY": "ON", "PREFIX_AFFINITY": "on", "KV_EXACT": "on", "TIER_SPILL_SEC": "30"})
	if err := validRuntimeRouting(&c); err != nil || !c.Runtime.CtxAffinity || !c.Runtime.PrefixAffinity || !c.Runtime.KVExact || c.Runtime.TierSpillSec != 30 {
		t.Fatalf("on: %v %+v", err, c.Runtime)
	}
	c = get(map[string]string{"SPEED_SCORE": "Bandwidth"})
	if err := validRuntimeRouting(&c); err != nil || !c.Runtime.SpeedBandwidth {
		t.Fatalf("bandwidth: %v %+v", err, c.Runtime)
	}
	for _, bad := range []map[string]string{{"CTX_AFFINITY": "yes"}, {"KV_EXACT": "1"}, {"PREFIX_AFFINITY": "true"},
		{"PREFIX_AFFINITY_ENTRIES": "10"}, {"TIER_SPILL_SEC": "601"}, {"TIER_SPILL_SEC": "x"}, {"SPEED_SCORE": "fast"}} {
		c = get(bad)
		if err := validRuntimeRouting(&c); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// SECURITY (CWE-200, CWE-770, ADR-053): hashes only, salted per index, model-bound, bounded by LRU eviction.
func TestPrefixIndex(t *testing.T) {
	a, b := newPrefixIndex(300), newPrefixIndex(300)
	long := strings.Repeat("You are a helpful assistant. ", 400) // ~11.6 KiB: 11 full blocks
	ha := a.hashes("m:7b", rtMsgs(long))
	if len(ha) != 11 {
		t.Fatalf("blocks %d, want 11", len(ha))
	}
	if hb := b.hashes("m:7b", rtMsgs(long)); hb[0] == ha[0] {
		t.Fatal("two gateways produced the same hash: salt missing")
	}
	if ho := a.hashes("other:7b", rtMsgs(long)); ho[0] == ha[0] {
		t.Fatal("another model produced the same hash")
	}
	if a.hashes("m:7b", rtMsgs("short")) != nil {
		t.Fatal("a prompt under one block has no hashes")
	}
	a.note(ha, "n1")
	a.note(ha[:4], "n2")
	if k, set := a.match(ha); k != 11 || len(set) != 1 || set[0] != "n1" {
		t.Fatalf("longest match %d %v", k, set)
	}
	// A conversation that extends the prefix still matches the shared part.
	ext := a.hashes("m:7b", []Map{{"role": "system", "content": long}, {"role": "user", "content": "q"},
		{"role": "assistant", "content": strings.Repeat("a", 4000)}, {"role": "user", "content": "next"}})
	if k, set := a.match(ext); k != 11 || set[0] != "n1" {
		t.Fatalf("extended prefix match %d %v", k, set)
	}
	if k, set := a.match(ha[:4]); k != 4 || set[0] != "n2" || len(set) != 2 {
		t.Fatalf("short match %d %v", k, set)
	}
	// Bounded: 300 entries, the least recently used goes first.
	for i := 0; i < 40; i++ {
		a.note(a.hashes("m:7b", rtMsgs(strings.Repeat(string(rune('a'+i%26))+string(rune('A'+i/26)), 6000))), "n3")
	}
	if a.size() != 300 {
		t.Fatalf("size %d, want 300 (bounded)", a.size())
	}
}

// Prefix affinity puts the node that served the prefix first; off, the order is the plain score order.
func TestPrefixAffinityOrders(t *testing.T) {
	r, _ := testRegistry(t)
	addTestNode(t, r, &Node{Name: "a", VRAMGB: 24})
	addTestNode(t, r, &Node{Name: "b", VRAMGB: 24})
	addTestNode(t, r, &Node{Name: "c", VRAMGB: 24})
	base := names(r.Candidates("m:7b", 5, TrustPublic))
	r.rt = RuntimeRouting{PrefixAffinity: true}
	r.prefix = newPrefixIndex(1000)
	msgs := rtMsgs(strings.Repeat("shared system prompt ", 600))
	hs := r.prefix.hashes("m:7b", msgs)
	k, set := r.prefix.match(hs)
	h := &routeHints{prefix: hs, matchK: k, matchSet: set}
	first := r.CandidatesHint("m:7b", 5, 0, TrustPublic, h)[0].Name
	// The rendezvous term picks one stable node for a new prefix.
	if again := r.CandidatesHint("m:7b", 5, 0, TrustPublic, h)[0].Name; again != first {
		t.Fatalf("new prefix not stable: %s then %s", first, again)
	}
	// After "c" served it, "c" leads (unless it already did).
	r.prefix.note(hs, "c")
	k, set = r.prefix.match(hs)
	h = &routeHints{prefix: hs, matchK: k, matchSet: set}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, h)[0].Name; got != "c" {
		t.Fatalf("prefix holder not first: %s (base order %s)", got, base)
	}
	// Explain shows the term; nil hints keep the base order.
	if got := names(r.CandidatesHint("m:7b", 5, 0, TrustPublic, nil)); got != base {
		t.Fatalf("nil hints changed order: %s vs %s", got, base)
	}
}

// SECURITY (NIST AC-4): a bonus never brings in a node below the request's trust level.
func TestRuntimeBonusKeepsTrustFilter(t *testing.T) {
	r, _ := testRegistry(t)
	addTestNode(t, r, &Node{Name: "pub", VRAMGB: 24})
	r.rt = RuntimeRouting{PrefixAffinity: true, CtxAffinity: true}
	r.prefix = newPrefixIndex(1000)
	hs := r.prefix.hashes("m:7b", rtMsgs(strings.Repeat("x", 5000)))
	r.prefix.note(hs, "pub")
	k, set := r.prefix.match(hs)
	if c := r.CandidatesHint("m:7b", 5, 0, TrustTrusted, &routeHints{prefix: hs, matchK: k, matchSet: set, ctx: 4096}); len(c) != 0 {
		t.Fatalf("public node routed for a trusted request: %s", names(c))
	}
}

// Context affinity prefers the node whose loaded context already fits.
func TestCtxAffinity(t *testing.T) {
	r, _ := testRegistry(t)
	a := addTestNode(t, r, &Node{Name: "a", VRAMGB: 24})
	b := addTestNode(t, r, &Node{Name: "b", VRAMGB: 24})
	est := func(string) float64 { return 5 }
	r.SetLoaded(a, []LoadedModel{{Name: "m:7b", Digest: "d", Ctx: 4096}}, est)
	r.SetLoaded(b, []LoadedModel{{Name: "m:7b", Digest: "d", Ctx: 16384}}, est)
	h := &routeHints{ctx: 8192}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, h)[0].Name; got != "a" && got != "b" {
		t.Fatal(got)
	}
	r.rt = RuntimeRouting{CtxAffinity: true}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, h)[0].Name; got != "b" {
		t.Fatalf("ctx affinity: first %s, want b (16384 >= 8192)", got)
	}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, &routeHints{ctx: 2048})[0].Name; got != "a" {
		t.Fatalf("both fit 2048: first %s, want the plain order (a)", got)
	}
}

// Exact KV: a reported kv_bytes_per_token sizes the context memory (bucketed), replacing the ratio.
func TestKVExact(t *testing.T) {
	r, _ := testRegistry(t)
	r.sched.KVRatio, r.sched.DefaultCtx = 0.025, 2048
	n := addTestNode(t, r, &Node{Name: "a", VRAMGB: 12})
	r.SetLoaded(n, []LoadedModel{{Name: "m:7b", Digest: "d", GB: 5, KVBPT: 131072}}, func(string) float64 { return 5 })
	ratio := r.KVExtraGBFor("m:7b", 5, 30000) // switch off: ratio 0.025*5*27.952 = 3.494 GB
	if ratio < 3.49 || ratio > 3.5 {
		t.Fatalf("ratio estimate %v", ratio)
	}
	r.rt = RuntimeRouting{KVExact: true}
	// 131072 B/token x (32768 - 2048) tokens = 3.75 GiB.
	if got := r.KVExtraGBFor("m:7b", 5, 30000); got != 3.75 {
		t.Fatalf("exact kv %v, want 3.75", got)
	}
	// A 64k context needs 7.75 GiB extra: 5 + 7.75 > 12 GB, so the node is skipped when planning with hints.
	if c := r.CandidatesHint("m:7b", 5, r.KVExtraGB(5, 65536), TrustPublic, &routeHints{ctx: 65536}); len(c) != 0 {
		t.Fatalf("exact kv did not refuse an overcommit: %s", names(c))
	}
	if got := r.KVExtraGBFor("unknown:1b", 5, 30000); got != ratio {
		t.Fatalf("unknown model must keep the ratio estimate: %v", got)
	}
}

// Tier spill: a busy first node with a long expected wait yields to an idle higher-tier node, only when on.
func TestTierSpill(t *testing.T) {
	r, _ := testRegistry(t)
	// Tiers by VRAM (DefaultConfig): edge from 0 GB, apex from 64 GB.
	small := addTestNode(t, r, &Node{Name: "small", VRAMGB: 12})
	addTestNode(t, r, &Node{Name: "big", VRAMGB: 80})
	r.mu.Lock()
	small.Inflight, small.JobLimit = 1, 4
	small.sched.JobS = 120
	r.mu.Unlock()
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, &routeHints{})[0].Name; got != "small" {
		t.Fatalf("spill off: first %s, want small (smallest tier first)", got)
	}
	r.rt = RuntimeRouting{TierSpillSec: 20}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, &routeHints{})[0].Name; got != "big" {
		t.Fatalf("spill on, wait 30 s > 20 s: first %s, want big", got)
	}
	r.rt = RuntimeRouting{TierSpillSec: 60}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, &routeHints{})[0].Name; got != "small" {
		t.Fatalf("wait 30 s under 60 s: first %s, want small", got)
	}
}

// ADR-049 point 1: with GATEWAY_SPEED_SCORE=bandwidth a node that delivers more GB/s (a big model at fewer tokens/s)
// outranks one that ran a small model fast; off keeps the tokens/s order. Hostile samples never reach the EWMA.
func TestBandwidthSpeedScore(t *testing.T) {
	r, _ := testRegistry(t)
	fast := addTestNode(t, r, &Node{Name: "fast-small", VRAMGB: 24})
	big := addTestNode(t, r, &Node{Name: "slow-big", VRAMGB: 24})
	r.mu.Lock()
	for _, x := range []struct {
		n   *Node
		gb  float64
		tps float64
	}{{fast, 1, 100}, {big, 8, 40}} {
		x.n.sched.TPS = x.tps
		observeBandwidthLocked(x.n, &resident{Name: "m", GB: x.gb}, x.tps)
	}
	// Hostile or unusable samples are dropped: no size, NaN, absurd bandwidth.
	before := big.sched.Beff
	observeBandwidthLocked(big, nil, 50)
	observeBandwidthLocked(big, &resident{GB: 8}, math.NaN())
	observeBandwidthLocked(big, &resident{GB: 1e6}, 1e6)
	if big.sched.Beff != before || before != 320 {
		t.Fatalf("beff %v (before %v)", big.sched.Beff, before)
	}
	r.mu.Unlock()
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, &routeHints{})[0].Name; got != "fast-small" {
		t.Fatalf("tps score: first %s, want fast-small", got)
	}
	r.rt = RuntimeRouting{SpeedBandwidth: true}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, &routeHints{})[0].Name; got != "slow-big" {
		t.Fatalf("bandwidth score: first %s, want slow-big", got)
	}
}

// notePrefix records only with the switch on and only for a request that carried hashes.
func TestNotePrefixContext(t *testing.T) {
	g := &Gateway{Reg: &Registry{}}
	g.Reg.rt = RuntimeRouting{PrefixAffinity: true}
	g.Reg.prefix = newPrefixIndex(1000)
	c := &Canon{Model: "m:7b", Messages: rtMsgs(strings.Repeat("y", 3000))}
	h := g.routeHintsFor(c)
	if len(h.prefix) != 2 || g.routeHintsFor(c) != h {
		t.Fatalf("hints %v (cached %v)", len(h.prefix), g.routeHintsFor(c) == h)
	}
	ctx := withPrefix(context.Background(), c)
	g.notePrefix(ctx, &Node{Name: "n"})
	if k, set := g.Reg.prefix.match(h.prefix); k != 2 || set[0] != "n" {
		t.Fatalf("not recorded: %d %v", k, set)
	}
	g.notePrefix(context.Background(), &Node{Name: "z"})
	if _, set := g.Reg.prefix.match(h.prefix); len(set) != 1 {
		t.Fatalf("recorded without hashes: %v", set)
	}
}

// Node reports are parsed into whole numbers in range; anything else reads as "not reported" (CWE-20).
func TestSetLoadedRuntimeFields(t *testing.T) {
	d := strings.Repeat("a", 64)
	p := &attachedPeer{}
	setLoaded(p, []any{
		Map{"name": "m:7b", "digest": d, "vram_bytes": 1e9, "context_tokens": 8192.0, "kv_bytes_per_token": 131072.0},
		Map{"name": "x:1b", "digest": d, "context_tokens": 1.5, "kv_bytes_per_token": 1e12},
	})
	got := map[string]LoadedModel{}
	for _, m := range loadedList(p) {
		got[m.Name] = m
	}
	if got["m:7b"].Ctx != 8192 || got["m:7b"].KVBPT != 131072 {
		t.Fatalf("parsed %+v", got["m:7b"])
	}
	if got["x:1b"].Ctx != 0 || got["x:1b"].KVBPT != 0 {
		t.Fatalf("out-of-range values kept: %+v", got["x:1b"])
	}
}

// ADR-048 A6: a non-streamed job asks the node for the gzip copy; a streamed one does not.
func TestRunInferenceAsksResultCopy(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	eq(t, ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false})).status, 200, "non-streamed")
	eq(t, ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": true})).status, 200, "streamed")
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(f.runs))
	}
	eq(t, f.runs[0]["result_copy"], true, "non-streamed asks for the copy")
	if _, ok := f.runs[1]["result_copy"]; ok {
		t.Fatal("streamed job asked for the copy")
	}
}
