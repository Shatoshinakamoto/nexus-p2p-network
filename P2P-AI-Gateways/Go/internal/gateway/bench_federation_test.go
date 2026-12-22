// bench_federation_test.go -- tests of NBS-27 benchmark federation (bench_federation.go): signed nexus-bench result
// records exchanged between trusted federation members.
//
// Covers: start-up refuses unknown words, federation without GATEWAY_BENCH and sharing without a results folder
// (CWE-20); the hello feature bench_v1; end to end, a sender's own record (signed by the Rust nexus-bench) reaches an
// accepting trusted member byte-identical with the hub's provenance, is listed and served by digest, and is never
// passed on; members of public trust are refused and stop asking (NIST AC-3); the hub refuses a tampered record
// (CWE-347) and limits calls to one a minute (CWE-770); the receiver refuses bad bodies and caps learned records per
// origin (CWE-400); unsafe read paths and filters are refused (CWE-22, CWE-20).
package gateway

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func benchFedVector(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/bench-result-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func benchFedMember(t *testing.T, he *hubEnv, label, mode string) *memberGW {
	t.Helper()
	dir := t.TempDir()
	mg := he.realMemberWith(t, he.token(t, label), func(c *Config) {
		c.Fabric.Bench, c.Fabric.BenchAssign, c.Fabric.BenchResultsDir = "on", "fifo", filepath.Join(dir, "results")
		c.Fabric.BenchFederation = mode
		d := defaultFabric() // the member config is not built from the defaults: copy the bench ones
		c.Fabric.BenchVerifyTolerance, c.Fabric.BenchMaxStrikes, c.Fabric.BenchShardItems = d.BenchVerifyTolerance, d.BenchMaxStrikes, d.BenchShardItems
		c.Fabric.BenchMaxJobsPerKey, c.Fabric.BenchLeaseSec, c.Fabric.BenchAdverts = d.BenchMaxJobsPerKey, d.BenchLeaseSec, d.BenchAdverts
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("%s connect: %v", label, err)
	}
	beatMember(t, mg)
	he.approve(t, mg.m.memberID, "trusted")
	return mg
}

// benchFedOwn stores raw as a finished one-shard job of the member's own queue (as a provider upload would).
func benchFedOwn(t *testing.T, mg *memberGW, id string, raw []byte, verdict string) string {
	t.Helper()
	b := mg.gw.benchBook()
	if b.loadErr != nil {
		t.Fatal(b.loadErr)
	}
	d := sha256Hex(raw)
	if err := writeFileAtomic(filepath.Join(b.resultsDir, d+".json"), raw); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	j := &benchJob{ID: id, ModelCID: "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa", Suite: "gsm8k",
		Tier: "quick", Primary: 1, Verify: verdict != "", Shards: []*benchShard{{State: "submitted", Result: d, Verdict: verdict}}}
	b.jobs[id] = j
	b.order = append(b.order, j)
	b.mu.Unlock()
	return d
}

func benchFedNow(t *testing.T, he *hubEnv, mg *memberGW) {
	t.Helper()
	f := mg.gw.benchFed
	f.mu.Lock()
	f.next = time.Time{}
	f.mu.Unlock()
	if hf := he.gw.benchFed; hf != nil {
		hf.mu.Lock()
		delete(hf.hubLast, mg.m.memberID)
		hf.mu.Unlock()
	}
	beatMember(t, mg)
}

func TestBenchFedConfig(t *testing.T) {
	f := defaultFabric()
	f.BenchFederation = "yes"
	if f.validate() == nil {
		t.Fatal("unknown word must fail start-up")
	}
	f.BenchFederation = "accept"
	if f.validate() == nil {
		t.Fatal("federation without GATEWAY_BENCH must fail start-up")
	}
	f.Bench, f.BenchFederation = "on", "share"
	if f.validate() == nil {
		t.Fatal("sharing without GATEWAY_BENCH_RESULTS_DIR must fail start-up")
	}
	f.BenchFederation, f.BenchFederationHub = "off", "maybe"
	if f.validate() == nil {
		t.Fatal("unknown hub word must fail start-up")
	}
	f.BenchResultsDir, f.BenchFederation, f.BenchFederationHub = t.TempDir(), "both", "on"
	if err := f.validate(); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		he := newHubEnv(t, func(c *Config) {
			if on {
				c.Fabric.BenchFederationHub = "on"
			}
		})
		if got := strings.Contains(strings.Join(he.h.benchFedFeatures(nil), ","), fedBenchFeature); got != on {
			t.Fatalf("relay %v: bench_v1 announced %v", on, got)
		}
	}
}

func TestBenchFedEndToEnd(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.BenchFederationHub = "on" })
	sender := benchFedMember(t, he, "gw-a", "share")
	receiver := benchFedMember(t, he, "gw-b", "both")
	if !sender.gw.benchFed.hubV1 {
		t.Fatal("member must note bench_v1 from the hello answer")
	}
	raw := benchFedVector(t)
	d := benchFedOwn(t, sender, "bj_fed_one", raw, "")
	// A disputed result and a tampered upload are never sent.
	tampered := bytes.Replace(raw, []byte(`"value_micro":510000`), []byte(`"value_micro":990000`), 1)
	benchFedOwn(t, sender, "bj_fed_two", tampered, "")
	alt := bytes.Replace(raw, []byte(`"created_at":"2026-12-21T11:15:27Z"`), []byte(`"created_at":"2026-12-21T11:15:28Z"`), 1)
	benchFedOwn(t, sender, "bj_fed_three", alt, "disputed")

	benchFedNow(t, he, receiver) // tells the hub: accepts
	benchFedNow(t, he, sender)   // sends its own records
	beatMember(t, receiver)      // picks up fed_bench_records

	k := receiver.userKey(-1)
	r := receiver.call("GET", "/v1/bench/federated", k, nil)
	if r.status != 200 {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	data := r.json["data"].([]any)
	if len(data) != 1 {
		t.Fatalf("receiver must hold exactly the one good record, got %v", data)
	}
	v := data[0].(map[string]any)
	if v["sha256"] != d || v["from"] != "m-"+sender.m.memberID[:12] || v["benchmark"] != "gsm8k" ||
		v["value_micro"] != float64(510000) || v["n_items"] != float64(100) {
		t.Fatalf("record view: %v", v)
	}
	one := receiver.call("GET", "/v1/bench/federated/"+d, k, nil)
	if one.status != 200 || one.text != string(raw) {
		t.Fatalf("relayed record must be byte-identical: %d", one.status)
	}
	if r := receiver.call("GET", "/v1/bench/federated?model=bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa&benchmark=mmlu", k, nil); r.status != 200 || len(r.json["data"].([]any)) != 0 {
		t.Fatalf("filter: %d %s", r.status, r.text)
	}
	for _, p := range []string{"/v1/bench/federated/../../etc/passwd", "/v1/bench/federated/" + strings.ToUpper(d)} {
		if r := receiver.call("GET", p, k, nil); r.status != 404 {
			t.Fatalf("%s: %d", p, r.status)
		}
	}
	if r := receiver.call("GET", "/v1/bench/federated?model=x'--", k, nil); r.status != 400 {
		t.Fatalf("bad filter: %d", r.status)
	}
	// The sender does not accept: its read route stays off. Learned records are never passed on.
	if r := sender.call("GET", "/v1/bench/federated", sender.userKey(-1), nil); r.status != 404 {
		t.Fatalf("share-only member read: %d", r.status)
	}
	if got, _ := receiver.gw.ownBenchRecords("", benchFedMaxRecords); len(got) != 0 {
		t.Fatalf("learned records must never be re-shared: %d", len(got))
	}
}

func TestBenchFedHubRefusals(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.BenchFederationHub = "on" })
	sender := benchFedMember(t, he, "gw-a", "share")
	he.approve(t, sender.m.memberID, "public")
	benchFedOwn(t, sender, "bj_fed_pub", benchFedVector(t), "")
	benchFedNow(t, he, sender)
	f := sender.gw.benchFed
	f.mu.Lock()
	off := f.offSession != ""
	f.mu.Unlock()
	if !off {
		t.Fatal("a public member must stop asking after not_trusted")
	}

	// Direct hub checks: a tampered record is refused, a second call within a minute is limited.
	raw := benchFedVector(t)
	recs, refused, ok := verifyBenchFedRecords([]any{string(raw), strings.Replace(string(raw), "gsm8k", "gsm8l", 1), 7, string(raw)})
	if !ok || len(recs) != 1 || refused != 3 {
		t.Fatalf("batch check: %d kept, %d refused", len(recs), refused)
	}
	if _, _, ok := verifyBenchFedRecords(make([]any, benchFedMaxRecords+1)); ok {
		t.Fatal("an over-long batch must be refused")
	}
	he.approve(t, sender.m.memberID, "trusted")
	f.mu.Lock()
	f.offSession, f.next = "", time.Time{}
	f.mu.Unlock()
	beatMember(t, sender)
	hf := he.gw.benchFed
	hf.mu.Lock()
	_, called := hf.hubLast[sender.m.memberID]
	hf.mu.Unlock()
	if !called {
		t.Fatal("trusted member must reach the hub")
	}
	f.mu.Lock()
	f.next = time.Time{}
	f.mu.Unlock()
	beatMember(t, sender) // inside the hub's one-a-minute gate: answered 429, member retries later
	f.mu.Lock()
	retry := f.next.Sub(time.Now())
	f.mu.Unlock()
	if retry <= 0 || retry > benchFedHubGap+time.Second {
		t.Fatalf("429 must push the next try to the hub's gap: %v", retry)
	}
}

func TestBenchFedReceiverBounds(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.BenchFederationHub = "on" })
	receiver := benchFedMember(t, he, "gw-b", "accept")
	m := receiver.m
	raw := string(benchFedVector(t))
	m.acceptBenchRecords("c1", Map{"from": "m-aaaaaaaaaaaa", "records": []any{raw}, "extra": 1})
	m.acceptBenchRecords("c2", Map{"from": "../x", "records": []any{raw}})
	if n := len(receiver.gw.benchFed.learned); n != 0 {
		t.Fatalf("bad bodies must store nothing: %d", n)
	}
	m.acceptBenchRecords("c3", Map{"from": "m-aaaaaaaaaaaa", "records": []any{raw}})
	m.acceptBenchRecords("c4", Map{"from": "m-bbbbbbbbbbbb", "records": []any{raw}})
	f := receiver.gw.benchFed
	if len(f.learned) != 1 || f.learned[sha256Hex([]byte(raw))].from != "m-aaaaaaaaaaaa" {
		t.Fatal("the same record twice keeps one copy and its first origin")
	}
	// Per-origin cap: fill one origin with synthetic entries, the oldest goes first.
	f.mu.Lock()
	base := time.Now().Add(-time.Hour)
	for i := 0; i < benchFedPerOrigin; i++ {
		d := sha256Hex([]byte{byte(i), byte(i >> 8), 1})
		f.learned[d] = &fedBenchRecord{digest: d, from: "m-cccccccccccc", seen: base.Add(time.Duration(i) * time.Second), raw: []byte("x")}
		f.bytes++
	}
	oldest := sha256Hex([]byte{0, 0, 1})
	f.pruneLocked("m-cccccccccccc", 1)
	_, stillOld := f.learned[oldest]
	n := 0
	for _, x := range f.learned {
		if x.from == "m-cccccccccccc" {
			n++
		}
	}
	f.mu.Unlock()
	if stillOld || n != benchFedPerOrigin-1 {
		t.Fatalf("per-origin cap: oldest kept %v, %d left", stillOld, n)
	}
}
