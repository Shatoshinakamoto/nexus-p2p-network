package gateway

// bench_sched_test.go — tests for NBS-16 (bench_sched.go): random assignment keeps queue order but lets only the drawn
// provider lease a shard; a lapsed offer is drawn again without that provider; the submitter is never drawn; draws
// use crypto/rand and spread; signed capability adverts are bound to the posting key, checked for time, fields and
// signature, bound claims, and bind the lease to the node key so only a record signed with it is accepted; automatic
// Quick jobs need a full admin key, follow the catalog posting time, derive needs, are idempotent and skip modalities
// without a runner; the advert line format matches the shared vector used by p2pbench.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

func benchRandomCfg(c *Config) { c.Fabric = defaultFabric(); c.Fabric.Bench = "on" }

// keyWithID makes a user key and returns its secret and id.
func keyWithID(t *testing.T, e *env) (string, string) {
	t.Helper()
	r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "u"})
	k, _ := r.json["key"].(string)
	id, _ := r.json["id"].(string)
	if k == "" || id == "" {
		t.Fatalf("key: %s", r.text)
	}
	return k, id
}

func TestBenchRandomAssignmentKeepsOrderAndBindsOffers(t *testing.T) {
	e := setup(t, benchRandomCfg)
	sub, subID := keyWithID(t, e)
	a, aID := keyWithID(t, e)
	bk, bID := keyWithID(t, e)
	// All three ask for work while the queue is empty, so all count as active providers.
	for _, k := range []string{sub, a, bk} {
		if r := e.call("POST", "/v1/bench/claim", k, benchCaps); r.status != 204 {
			t.Fatalf("empty claim: %d %s", r.status, r.text)
		}
	}
	first := benchSubmit(t, e, sub, "gsm8k", 1)
	second := benchSubmit(t, e, sub, "bbh", 1)
	cands := []string{aID, bID}
	sort.Strings(cands)
	b := e.gw.benchBook()
	var counts []int
	draw := func(target string) {
		b.mu.Lock()
		b.randIntn = func(n int) int {
			counts = append(counts, n)
			if n == 1 {
				return 0 // only the caller is left
			}
			for i, id := range cands {
				if id == target {
					return i
				}
			}
			return 0
		}
		b.mu.Unlock()
	}
	// The draw picks B for the oldest shard: A is passed over for it and gets the NEXT shard drawn for A instead.
	draw(bID)
	if r := e.call("POST", "/v1/bench/claim", a, benchCaps); r.status != 204 {
		t.Fatalf("A leased a shard offered to B: %d %s", r.status, r.text)
	}
	l := benchClaim(t, e, bk)
	if l["job"] != first["id"] {
		t.Fatalf("B did not get its offered (oldest) shard: %v", l)
	}
	// The submitter was never a candidate: every draw saw exactly A and B.
	for _, n := range counts {
		if n != 2 {
			t.Fatalf("draw candidates %v: the submitter (%s) must never be drawn", counts, subID)
		}
	}
	// The second job is offered to B too (B still has free slots, default 4); then the offer lapses: the shard is
	// drawn again without B and A can lease it.
	draw(bID)
	if r := e.call("POST", "/v1/bench/claim", a, benchCaps); r.status != 204 {
		t.Fatalf("A leased the second shard offered to B: %d", r.status)
	}
	b.mu.Lock()
	b.now = func() time.Time { return time.Now().Add(benchOfferWindow + 5*time.Second) }
	b.mu.Unlock()
	draw(aID)
	l2 := benchClaim(t, e, a)
	if l2["job"] != second["id"] {
		t.Fatalf("lapsed offer not redrawn for A: %v", l2)
	}
	if n := counts[len(counts)-1]; n != 1 {
		t.Fatalf("B let its offer lapse and must not be drawn again for that shard: %d candidates", n)
	}
}

func TestBenchCryptoDrawSpreads(t *testing.T) {
	hits := make([]int, 4)
	for i := 0; i < 4000; i++ {
		v := benchCryptoIntn(4)
		if v < 0 || v > 3 {
			t.Fatalf("out of range: %d", v)
		}
		hits[v]++
	}
	for i, h := range hits {
		if h < 800 || h > 1200 {
			t.Fatalf("bucket %d has %d of 4000: %v", i, h, hits)
		}
	}
	if benchCryptoIntn(1) != 0 {
		t.Fatal("n=1 must draw 0")
	}
}

// signAdvert signs a for its node key.
func signAdvert(priv ed25519.PrivateKey, a BenchAdvert) Map {
	return Map{"advert": a, "signature": hex.EncodeToString(ed25519.Sign(priv, BenchAdvertCanonical(a)))}
}

func TestBenchAdvertsSignedBoundAndChecked(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, func(c *Config) {
		benchRandomCfg(c)
		c.Fabric.BenchAdverts = "required"
		c.Fabric.BenchResultsDir = filepath.Join(dir, "results")
	})
	sub, _ := keyWithID(t, e)
	prov, provID := keyWithID(t, e)
	_, otherID := keyWithID(t, e)
	job := benchSubmit(t, e, sub, "gsm8k", 1)
	if r := e.call("POST", "/v1/bench/claim", prov, benchCaps); r.status != 403 {
		t.Fatalf("claim without advert: %d %s", r.status, r.text)
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	good := BenchAdvert{KeyID: provID, NodePub: hex.EncodeToString(pub), DiskMB: 100000, RAMMB: 3000,
		Modalities: []string{"text"}, Slots: 1, IssuedAt: now, ExpiresAt: now + 3600}
	bad := func(name string, mod func(a *BenchAdvert)) {
		a := good
		a.Modalities = append([]string(nil), good.Modalities...)
		mod(&a)
		if r := e.call("POST", "/v1/bench/adverts", prov, signAdvert(priv, a)); r.status != 400 {
			t.Fatalf("%s accepted: %d %s", name, r.status, r.text)
		}
	}
	bad("other key", func(a *BenchAdvert) { a.KeyID = otherID })
	bad("old", func(a *BenchAdvert) { a.IssuedAt = now - 3600 })
	bad("expired", func(a *BenchAdvert) { a.ExpiresAt = now - 1 })
	bad("too long", func(a *BenchAdvert) { a.ExpiresAt = now + 2*86400 })
	bad("unsorted", func(a *BenchAdvert) { a.Modalities = []string{"vision", "text"} })
	bad("repeat", func(a *BenchAdvert) { a.Modalities = []string{"text", "text"} })
	bad("slots", func(a *BenchAdvert) { a.Slots = 9 })
	bad("upper hex", func(a *BenchAdvert) { a.NodePub = fmt.Sprintf("%X", pub) })
	forged := signAdvert(priv, good)
	other := good
	other.RAMMB = 64000 // signature made for 3000
	forged["advert"] = other
	if r := e.call("POST", "/v1/bench/adverts", prov, forged); r.status != 400 {
		t.Fatalf("forged advert accepted: %d", r.status)
	}
	extra := signAdvert(priv, good)
	extra["advert"] = Map{"key_id": provID, "extra": 1}
	if r := e.call("POST", "/v1/bench/adverts", prov, extra); r.status != 400 {
		t.Fatalf("unknown advert field accepted: %d", r.status)
	}
	if r := e.call("POST", "/v1/bench/adverts", prov, signAdvert(priv, good)); r.status != 200 {
		t.Fatalf("good advert: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/bench/adverts", prov, nil); r.json["live"] != true {
		t.Fatalf("advert view: %s", r.text)
	}
	// The claim says 32000 MiB RAM, but the signed advert says 3000: the 4000 MiB job is not offered.
	if r := e.call("POST", "/v1/bench/claim", prov, benchCaps); r.status != 204 {
		t.Fatalf("claim beyond the advert: %d %s", r.status, r.text)
	}
	good.RAMMB = 64000
	if r := e.call("POST", "/v1/bench/adverts", prov, signAdvert(priv, good)); r.status != 200 {
		t.Fatalf("re-advert: %d", r.status)
	}
	l := benchClaim(t, e, prov)
	if l["job"] != job["id"] || l["node_public_key"] != hex.EncodeToString(pub) {
		t.Fatalf("lease not bound to the node key: %v", l)
	}
	// Slots 1: a second claim while holding one lease is refused.
	if r := e.call("POST", "/v1/bench/claim", prov, benchCaps); r.status != 429 {
		t.Fatalf("slots ignored: %d", r.status)
	}
	upload := func(rec []byte) int {
		sum := sha256.Sum256(rec)
		return e.call("POST", "/v1/bench/leases/submit", prov, leaseBody(l, Map{"result_sha256": hex.EncodeToString(sum[:]),
			"result_bytes": len(rec), "result_b64": base64.StdEncoding.EncodeToString(rec)})).status
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	mk := func(model string, key ed25519.PublicKey) []byte {
		raw, _ := json.Marshal(Map{"format": "nexus-bench-result-v1", "model_cid": model,
			"sig": Map{"public_key": hex.EncodeToString(key), "signature": "00"}})
		return raw
	}
	if s := upload(mk(benchCID, otherPub)); s != 400 {
		t.Fatalf("record signed by another key accepted: %d", s)
	}
	if s := upload(mk("bafybeiother0000000000000000000000000000000000000000000000", pub)); s != 400 {
		t.Fatalf("record for another model accepted: %d", s)
	}
	if s := upload([]byte("not json")); s != 400 {
		t.Fatalf("unparsable record accepted: %d", s)
	}
	if s := upload(mk(benchCID, pub)); s != 200 {
		t.Fatalf("matching record refused: %d", s)
	}
}

func TestBenchAdvertVectorMatchesFormat(t *testing.T) {
	// The same vector is checked by P2P-AI-Nodes/Go/internal/benchprov (p2pbench signs adverts with it).
	path := filepath.Join("testdata", "bench-advert-vector.json")
	priv := ed25519.NewKeyFromSeed(make32(7))
	a := BenchAdvert{KeyID: "key_vector", NodePub: hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		DiskMB: 51200, RAMMB: 16384, VRAMMB: 8192, Modalities: []string{"text", "vision"}, Slots: 1,
		IssuedAt: 1766300000, ExpiresAt: 1766386400}
	want := Map{"seed_hex": hex.EncodeToString(make32(7)), "advert": a,
		"canonical_hex": hex.EncodeToString(BenchAdvertCanonical(a)),
		"signature":     hex.EncodeToString(ed25519.Sign(priv, BenchAdvertCanonical(a)))}
	wantJSON, _ := json.MarshalIndent(want, "", "  ")
	if os.Getenv("NEXUS_WRITE_ADVERT_VECTOR") == "1" {
		if err := os.WriteFile(path, append(wantJSON, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(wantJSON)+"\n" {
		t.Fatalf("vector changed or missing (%v); the advert format is shared with p2pbench", err)
	}
}

func TestBenchAutoQuickJobsFollowPostingTime(t *testing.T) {
	e := setup(t, benchOnCfg)
	user, userID := keyWithID(t, e)
	pubKey, pubID := keyWithID(t, e)
	prov, _ := keyWithID(t, e)
	late := benchSubmit(t, e, user, "gsm8k", 1)
	posted := time.Now().Add(-time.Hour).UnixMilli()
	body := Map{"model_cid": benchCID, "publisher_key_id": pubID, "posted_at": posted, "model_bytes": 400 << 20,
		"modality": "text"}
	if r := e.call("POST", "/v1/bench/auto", user, body); r.status != 403 {
		t.Fatalf("user key queued automatic jobs: %d", r.status)
	}
	for name, mod := range map[string]func(m Map){
		"future":  func(m Map) { m["posted_at"] = time.Now().Add(time.Hour).UnixMilli() },
		"ancient": func(m Map) { m["posted_at"] = time.Now().Add(-400 * 24 * time.Hour).UnixMilli() },
		"no size": func(m Map) { delete(m, "model_bytes") },
		"bad mod": func(m Map) { m["modality"] = "smell" },
		"extra":   func(m Map) { m["tier"] = "full" },
		"suite":   func(m Map) { m["suites"] = []string{"../x"} },
	} {
		m := Map{}
		for k, v := range body {
			m[k] = v
		}
		mod(m)
		if r := e.call("POST", "/v1/bench/auto", adminKey, m); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	r := e.call("POST", "/v1/bench/auto", adminKey, body)
	queued, _ := r.json["queued"].([]any)
	if r.status != 200 || len(queued) != 5 {
		t.Fatalf("auto: %d %s", r.status, r.text)
	}
	needs := r.json["needs"].(map[string]any)
	if needs["disk_mb"] != float64(400+benchPackMB+512) || needs["ram_mb"] != float64(400+100+1024) {
		t.Fatalf("derived needs: %v", needs)
	}
	for _, q := range queued {
		m := q.(map[string]any)
		if m["order_at"] != float64(posted) || m["tier"] != "quick" || m["created"] != true {
			t.Fatalf("auto job: %v", m)
		}
	}
	// Idempotent: the hub may repeat the call.
	r2 := e.call("POST", "/v1/bench/auto", adminKey, body)
	for i, q := range r2.json["queued"].([]any) {
		if q.(map[string]any)["created"] != false || q.(map[string]any)["id"] != queued[i].(map[string]any)["id"] {
			t.Fatalf("repeat queued again: %v", q)
		}
	}
	// The publisher owns the jobs (can see them) and never grades them.
	if r := e.call("GET", "/v1/bench/jobs", pubKey, nil); len(r.json["data"].([]any)) != 5 {
		t.Fatalf("publisher view: %s", r.text)
	}
	// Posted an hour ago: ahead of the user job submitted just now.
	if l := benchClaim(t, e, prov); l["job"] == late["id"] || l["tier"] != "quick" {
		t.Fatalf("posting time ignored (user %s): %v", userID, l)
	}
	// The publisher skips its own four queued Quick jobs and gets the user's job behind them.
	if l := benchClaim(t, e, pubKey); l["job"] != late["id"] {
		t.Fatalf("publisher got its own model: %v", l)
	}
	// A modality without a Quick runner is reported, not queued.
	v := Map{"model_cid": benchCID, "publisher_key_id": pubID, "posted_at": posted, "model_bytes": 1 << 30,
		"modality": "video"}
	r3 := e.call("POST", "/v1/bench/auto", adminKey, v)
	if r3.status != 200 || len(r3.json["queued"].([]any)) != 0 || len(r3.json["skipped"].([]any)) != 1 {
		t.Fatalf("video: %s", r3.text)
	}
	// Explicit suites are allowed (the hub may know better).
	v["suites"] = []string{"vbench-quick"}
	if r := e.call("POST", "/v1/bench/auto", adminKey, v); len(r.json["queued"].([]any)) != 1 {
		t.Fatalf("explicit suite: %s", r.text)
	}
}

func TestBenchSchedConfigChecks(t *testing.T) {
	for name, mod := range map[string]func(*FabricConfig){
		"assign":  func(f *FabricConfig) { f.BenchAssign = "lottery" },
		"adverts": func(f *FabricConfig) { f.BenchAdverts = "maybe" },
	} {
		f := defaultFabric()
		mod(&f)
		if f.validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if f := defaultFabric(); f.BenchAssign != "random" || f.BenchAdverts != "optional" {
		t.Fatalf("defaults: %q %q", f.BenchAssign, f.BenchAdverts)
	}
}

// NBS-16 auto-sharding: Standard and Full jobs are split by item count when the submitter does not say.
func TestBenchAutoShardingSplitsLargeSuites(t *testing.T) {
	e := setup(t, benchOnCfg)
	u := e.userKey(-1)
	needs := Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}
	for i, c := range []struct {
		body Map
		want int
	}{
		{Map{"tier": "standard", "items": 250}, 3},   // ceil(250 / 100)
		{Map{"tier": "full", "items": 12032}, 121},   // MMLU-Pro test set
		{Map{"tier": "full", "items": 9000000}, 256}, // capped
		{Map{"tier": "full"}, 16},
		{Map{"tier": "standard"}, 4},
		{Map{"tier": "quick", "items": 5000}, 1},
		{Map{"tier": "full", "items": 5000, "shards": 2}, 2}, // the submitter's explicit split wins
	} {
		m := Map{"model_cid": benchCID, "suite": "s" + fmt.Sprint(i), "needs": needs}
		for k, v := range c.body {
			m[k] = v
		}
		r := e.call("POST", "/v1/bench/jobs", u, m)
		if r.status != 201 || fmt.Sprint(r.json["shards"]) != fmt.Sprint(c.want) {
			t.Fatalf("case %d: %d shards=%v want %d (%s)", i, r.status, r.json["shards"], c.want, r.text)
		}
	}
	if benchAutoShards("standard", 7, 0) != 7 || benchAutoShards("full", 1, 100) != 1 {
		t.Fatal("auto shards arithmetic")
	}
}
