// File: P2P-AI-Gateways/Go/internal/gateway/community_hub_test.go
// Purpose: CSH-14 community hub routes: off by default; a manifest signed by the Rust `nexus-share` tool lists,
// is found by search and served byte-identical; tampered/unsigned/equivocating manifests are refused; leases need a
// listed manifest with the same root, newer replaces older, ended leases are refused; uploader-only delete; mature
// listings hidden by default; a stored manifest changed on disk stops start-up; a listed model queues the automatic
// Quick benchmark jobs (NBS-16) owned by the publisher key.
// Security exercised: CWE-347, CWE-345, CWE-613, CWE-285, CWE-200, CWE-636, CWE-20.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

func shareHubEnv(t *testing.T, dir string, bench bool) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.Hub, c.Fabric.HubDir = "on", dir
		if bench {
			c.Fabric.Bench = "on"
		}
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
}

func shareVector(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/sharepkg/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// goShare signs a small manifest in Go (sharepkg.SignRecord).
func goShare(t *testing.T, ed ed25519.PrivateKey, kind, name, version string, mod func(map[string]any)) string {
	t.Helper()
	m := map[string]any{
		"format": sharepkg.Format, "kind": kind, "name": name, "version": version, "title": "T " + name,
		"summary": "Summary of " + name, "categories": []any{}, "tags": []any{"demo"}, "licence": "MIT",
		"files": []any{map[string]any{"path": "a.bin", "bytes": int64(1 << 20), "sha256": strings.Repeat("b", 64),
			"cid": "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye"}},
		"root_cid": "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y",
		"labels":   map[string]any{"contains_scripts": false, "mature": false}, "pointer_only": false,
		"created_at": "2026-12-22T04:00:00Z",
	}
	if mod != nil {
		mod(m)
	}
	b, err := sharepkg.SignRecord(m, ed, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func goLease(t *testing.T, ed ed25519.PrivateKey, manifest, root string, from, until int64) string {
	t.Helper()
	b, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.LeaseFormat, "manifest_cid": manifest,
		"root_cid": root, "from": from, "until": until}, ed, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHubOffAndConfig(t *testing.T) {
	e := setup(t, nil)
	if r := e.call("GET", "/v1/hub/listings", e.userKey(-1), nil); r.status != 404 {
		t.Fatalf("off: want 404, got %d", r.status)
	}
	f := defaultFabric()
	f.Hub = "yes"
	if f.validate() == nil {
		t.Fatal("unknown word must fail start-up")
	}
}

func TestHubListSearchAndServeRustManifest(t *testing.T) {
	e := shareHubEnv(t, "", false)
	k, other := e.userKey(-1), e.userKey(-1)
	if r := e.call("GET", "/v1/hub/listings", "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	m := shareVector(t, "manifest-ed25519.json")
	r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m})
	if r.status != 201 || r.json["name"] != "sql-persona" || r.json["mine"] != true {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	cid := r.json["cid"].(string)
	if cid != sharepkg.CIDOf([]byte(m)) {
		t.Fatal("cid")
	}
	if r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m}); r.status != 200 {
		t.Fatalf("again: %d", r.status)
	}
	// Hybrid-signed vector from another key (sleep > 15.625 ms Windows tick so pagination page 1 vs page 2 never ties).
	time.Sleep(25 * time.Millisecond)
	if r := e.call("POST", "/v1/hub/listings", other, Map{"manifest": shareVector(t, "manifest-hybrid.json")}); r.status != 201 || r.json["pq"] != true {
		t.Fatalf("hybrid: %d %s", r.status, r.text)
	}
	s := e.call("GET", "/v1/hub/listings?q="+url.QueryEscape("careful sql")+"&kind=prompt&category=prompts", other, nil)
	data := s.json["data"].([]any)
	if s.status != 200 || len(data) != 1 {
		t.Fatalf("search: %s", s.text)
	}
	if _, has := data[0].(map[string]any)["mine"]; has || strings.Contains(s.text, "uploader") {
		t.Fatal("uploader must not be shown to other keys (CWE-200)")
	}
	one := e.call("GET", "/v1/hub/listings/"+cid, other, nil)
	if one.status != 200 || one.json["manifest"] != m {
		t.Fatalf("one: %s", one.text)
	}
	// The two listings can get the same time on a fast machine, so the test sets the second one's time itself.
	second := func(ms int64) {
		h := e.gw.share
		h.mu.Lock()
		defer h.mu.Unlock()
		h.order[1].AddedAt = h.order[0].AddedAt + ms
	}
	second(0) // same millisecond: both on one page, or `after` would skip the second one for good
	if r := e.call("GET", "/v1/hub/manifests?limit=1", other, nil); r.status != 200 || len(r.json["data"].([]any)) != 2 {
		t.Fatalf("sync, same time: %s", r.text)
	}
	second(1)
	sync := e.call("GET", "/v1/hub/manifests?limit=1", other, nil)
	sd := sync.json["data"].([]any)
	if sync.status != 200 || len(sd) != 1 || sd[0].(map[string]any)["manifest"] != m {
		t.Fatalf("sync: %s", sync.text)
	}
	next := int64(sync.json["next_after"].(float64))
	sync2 := e.call("GET", "/v1/hub/manifests?after="+strconv.FormatInt(next, 10), other, nil)
	if sync2.status != 200 || next <= 0 || len(sync2.json["data"].([]any)) != 1 {
		t.Fatalf("sync page 2: %s", sync2.text)
	}
	for _, bad := range []string{"?q=" + strings.Repeat("a", 201), "?kind=A%20B", "?publisher=xyz", "?limit=0"} {
		if r := e.call("GET", "/v1/hub/listings"+bad, other, nil); r.status != 400 {
			t.Errorf("%s: want 400, got %d", bad, r.status)
		}
	}
}

func TestHubRefusalsLeasesAndDelete(t *testing.T) {
	e := shareHubEnv(t, "", false)
	k, other := e.userKey(-1), e.userKey(-1)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	m := goShare(t, ed, "prompt", "one", "1.0.0", nil)
	tampered := strings.Replace(m, "Summary of one", "Summary of two", 1)
	for name, body := range map[string]Map{
		"tampered": {"manifest": tampered},
		"empty":    {"manifest": ""},
		"extra":    {"manifest": m, "x": "y"},
		"not json": {"manifest": "{"},
	} {
		if r := e.call("POST", "/v1/hub/listings", k, body); r.status != 400 {
			t.Errorf("%s: want 400, got %d %s", name, r.status, r.text)
		}
	}
	r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m})
	if r.status != 201 {
		t.Fatalf("list: %s", r.text)
	}
	cid := r.json["cid"].(string)
	// Rate: one listing per 2 s per key.
	if r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": goShare(t, ed, "prompt", "two", "1.0.0", nil)}); r.status != 429 {
		t.Fatalf("rate: %d", r.status)
	}
	// Same publisher, name and version, different text: equivocation.
	eq := goShare(t, ed, "prompt", "one", "1.0.0", func(m map[string]any) { m["summary"] = "Different" })
	if r := e.call("POST", "/v1/hub/listings", other, Map{"manifest": eq}); r.status != 409 {
		t.Fatalf("equivocation: %d", r.status)
	}
	// Leases.
	now := time.Now().Unix()
	root := "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y"
	_, p1, _ := ed25519.GenerateKey(rand.Reader)
	if r := e.call("POST", "/v1/hub/leases", other, Map{"lease": goLease(t, p1, cid, root, now-60, now+86400)}); r.status != 201 {
		t.Fatalf("lease: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/hub/leases", other, Map{"lease": goLease(t, p1, cid, root, now-120, now+86400)}); r.status != 409 {
		t.Fatalf("older lease must not replace: %d", r.status)
	}
	if r := e.call("POST", "/v1/hub/leases", other, Map{"lease": goLease(t, p1, cid, root, now-30, now+2*86400)}); r.status != 201 {
		t.Fatalf("newer lease: %d", r.status)
	}
	unlisted := sharepkg.CIDOf([]byte("nothing"))
	if r := e.call("POST", "/v1/hub/leases", other, Map{"lease": goLease(t, p1, unlisted, root, now-60, now+86400)}); r.status != 404 {
		t.Fatalf("unlisted: %d", r.status)
	}
	if r := e.call("POST", "/v1/hub/leases", other, Map{"lease": goLease(t, p1, cid, unlisted, now-60, now+86400)}); r.status != 400 {
		t.Fatalf("root mismatch: %d", r.status)
	}
	if r := e.call("POST", "/v1/hub/leases", other, Map{"lease": goLease(t, p1, cid, root, now-2*86400, now-86400)}); r.status != 400 {
		t.Fatalf("ended: %d", r.status)
	}
	ls := e.call("GET", "/v1/hub/listings/"+cid+"/leases", other, nil)
	if ls.status != 200 || len(ls.json["data"].([]any)) != 1 || ls.json["availability"].(map[string]any)["providers"].(float64) != 1 {
		t.Fatalf("leases: %s", ls.text)
	}
	// Delete: uploader only (or admin).
	if r := e.call("DELETE", "/v1/hub/listings/"+cid, other, nil); r.status != 403 {
		t.Fatalf("other delete: %d", r.status)
	}
	if r := e.call("DELETE", "/v1/hub/listings/"+cid, k, nil); r.status != 200 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := e.call("GET", "/v1/hub/listings/"+cid, k, nil); r.status != 404 {
		t.Fatalf("after delete: %d", r.status)
	}
}

func TestHubMatureHiddenAndDiskReload(t *testing.T) {
	dir := t.TempDir()
	e := shareHubEnv(t, dir, false)
	k := e.userKey(-1)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	m := goShare(t, ed, "prompt", "adult", "1.0.0", func(m map[string]any) {
		m["labels"] = map[string]any{"contains_scripts": false, "mature": true}
	})
	r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m})
	if r.status != 201 {
		t.Fatalf("list: %s", r.text)
	}
	cid := r.json["cid"].(string)
	if r := e.call("GET", "/v1/hub/listings", k, nil); len(r.json["data"].([]any)) != 0 {
		t.Fatal("mature listing shown without mature=true")
	}
	if r := e.call("GET", "/v1/hub/listings?mature=true", k, nil); len(r.json["data"].([]any)) != 1 {
		t.Fatal("mature=true must show it")
	}
	// Reload from disk: same listing.
	h, err := newCommunityHub(dir, time.Now())
	if err != nil || h.listings[cid] == nil {
		t.Fatalf("reload: %v", err)
	}
	// A manifest changed on disk stops start-up (fail closed).
	p := filepath.Join(dir, "manifests", cid+".json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "Summary of adult", "Summary of adulT", 1)), 0o600)
	if _, err := newCommunityHub(dir, time.Now()); err == nil {
		t.Fatal("changed manifest must stop start-up")
	}
}

// TestHubModelQueuesBenchmark: the automatic benchmark jobs of a listed model belong to the API key that listed it, which
// can watch and cancel them. It never gets a benchmark of that model to run, whoever asked for it, and neither does a
// provider that signs its results with the key that signed the listing.
func TestHubModelQueuesBenchmark(t *testing.T) {
	for _, assign := range []string{"fifo", "random"} {
		t.Run(assign, func(t *testing.T) {
			dir := t.TempDir()
			e := setup(t, func(c *Config) {
				c.Fabric = defaultFabric()
				c.Fabric.Hub, c.Fabric.HubDir, c.Fabric.Bench, c.Fabric.BenchAssign = "on", dir, "on", assign
			})
			lister, other := e.userKey(-1), e.userKey(-1)
			pub, ed, _ := ed25519.GenerateKey(rand.Reader)
			m := goShare(t, ed, "model", "tiny-model", "1.0.0", func(m map[string]any) {
				m["categories"] = []any{"models/text"}
			})
			r := e.call("POST", "/v1/hub/listings", lister, Map{"manifest": m})
			if r.status != 201 {
				t.Fatalf("list: %s", r.text)
			}
			suites := len(benchQuickSuites["text"])
			bench := r.json["bench"].(map[string]any)
			if bench["queued"] != float64(suites) || bench["modality"] != "text" || bench["reason"] != nil {
				t.Fatalf("bench: %s", r.text)
			}
			jobs := e.call("GET", "/v1/bench/jobs", lister, nil).json["data"].([]any)
			if n := len(e.call("GET", "/v1/bench/jobs", other, nil).json["data"].([]any)); len(jobs) != suites || n != 0 {
				t.Fatalf("%d jobs for the key that listed the model, %d for another", len(jobs), n)
			}
			// Somebody else asks for the same model.
			asked := e.call("POST", "/v1/bench/jobs", other, Map{"model_cid": r.json["cid"], "suite": "gsm8k",
				"needs": Map{"disk_mb": 1, "ram_mb": 1, "modality": "text"}})
			if asked.status != 201 {
				t.Fatalf("job: %s", asked.text)
			}
			signer, signerID := keyWithID(t, e)
			now := time.Now().Unix()
			if a := e.call("POST", "/v1/bench/adverts", signer, signAdvert(ed, BenchAdvert{KeyID: signerID, NodePub: hex.EncodeToString(pub),
				DiskMB: 1 << 20, RAMMB: 1 << 20, Modalities: []string{"text"}, Slots: 4, IssuedAt: now, ExpiresAt: now + 3600})); a.status != 200 {
				t.Fatalf("advert: %d %s", a.status, a.text)
			}
			caps := Map{"caps": Map{"disk_mb": 1 << 20, "ram_mb": 1 << 20, "vram_mb": 0, "modalities": []any{"text"}}}
			for name, k := range map[string]string{"listed the model": lister, "signed the listing": signer} {
				if c := e.call("POST", "/v1/bench/claim", k, caps); c.status != 204 {
					t.Fatalf("the key that %s may benchmark it: %d %s", name, c.status, c.text)
				}
			}
			// Both have just asked for work. With the random assignment no shard waits for one of them.
			if c := e.call("POST", "/v1/bench/claim", e.userKey(-1), caps); c.status != 200 {
				t.Fatalf("another provider gets nothing: %d %s", c.status, c.text)
			}
			id := jobs[0].(map[string]any)["id"].(string)
			if d := e.call("DELETE", "/v1/bench/jobs/"+id, lister, nil); d.status != 200 || d.json["state"] != "cancelled" {
				t.Fatalf("cancel: %d %s", d.status, d.text)
			}
		})
	}
}

// TestHubNeedsKeepers: the list of items too few people keep (CSH-51) starts with the item nobody keeps, leaves out what
// three people keep long enough, what is hosted elsewhere, what came from another member, and mature items.
func TestHubNeedsKeepers(t *testing.T) {
	e := shareHubEnv(t, "", false)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().Unix()
	list := func(name string, mod func(map[string]any)) string {
		t.Helper()
		r := e.call("POST", "/v1/hub/listings", e.userKey(-1), Map{"manifest": goShare(t, ed, "prompt", name, "1.0.0", mod)})
		if r.status != 201 {
			t.Fatalf("list %s: %s", name, r.text)
		}
		return r.json["cid"].(string)
	}
	keep := func(cid string, n int, days int64) {
		t.Helper()
		for range n {
			_, p, _ := ed25519.GenerateKey(rand.Reader)
			lease := goLease(t, p, cid, "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y", now-60, now+days*86400)
			if r := e.call("POST", "/v1/hub/leases", e.userKey(-1), Map{"lease": lease}); r.status != 201 {
				t.Fatalf("lease: %s", r.text)
			}
		}
	}
	healthy, ends := list("healthy", nil), list("ends", nil)
	two, none, newest := list("two", nil), list("none", nil), list("newest", nil)
	learned := list("learned", nil)
	adult := list("adult", func(m map[string]any) { m["labels"] = map[string]any{"contains_scripts": false, "mature": true} })
	keep(healthy, 3, 14)
	keep(ends, 3, 1)
	keep(two, 2, 14)
	e.gw.share.mu.Lock()
	e.gw.share.listings[learned].Origin = "m-0123456789ab"
	// Listings of the same second are ordered by their address, which is random here. One second apart, the order is known.
	for i, cid := range []string{healthy, ends, two, none, newest, learned, adult} {
		l := e.gw.share.listings[cid]
		l.AddedAt, e.gw.share.order[i] = now+int64(i), l
	}
	e.gw.share.mu.Unlock()

	got := func(query string) (cids []string) {
		t.Helper()
		r := e.call("GET", "/v1/hub/listings?needs_keepers=true"+query, e.userKey(-1), nil)
		if r.status != 200 {
			t.Fatalf("needs_keepers%s: %d %s", query, r.status, r.text)
		}
		for _, x := range r.json["data"].([]any) {
			cids = append(cids, x.(map[string]any)["cid"].(string))
		}
		return cids
	}
	want := []string{newest, none, two, ends}
	if g := got(""); strings.Join(g, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", g, want)
	}
	// The ordinary filters and pages work on this list too.
	if g := got("&limit=2&offset=1"); strings.Join(g, " ") != none+" "+two {
		t.Fatalf("page: %v", g)
	}
	if g := got("&mature=true"); len(g) != 5 {
		t.Fatalf("mature=true shows the adult item too: %v", g)
	}
	if g := got("&kind=skill"); len(g) != 0 {
		t.Fatalf("kind: %v", g)
	}
}
