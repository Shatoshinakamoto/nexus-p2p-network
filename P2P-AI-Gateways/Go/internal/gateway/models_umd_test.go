package gateway

// models_umd_test.go -- tests for the optional UMD block and the Auto recommendation engine
// (brainstorm 02 §4/§5, plan 15): pure function, deterministic, fail-closed on licence, memory
// fit correct, unknown priors labelled, and the HTTP route bounds and 401/403 behaviour.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

// recCat builds a small catalog for tests: a permissive 7B, a permissive 14B (bigger, faster
// on a big machine), a permissive 32B (only fits a big machine), a non-permissive NC model
// (must never appear under a permissive policy) and an entry with no UMD (neutral priors).
func recCat(t *testing.T) *ModelCatalog {
	t.Helper()
	doc := catalogFile{
		Version:        1,
		AllowedSources: []string{"registry.ollama.ai"},
		Models: []CatalogModel{
			{
				Name:    "rec:7b",
				Digest:  strings.Repeat("a", 64),
				Licence: "Apache-2.0",
				UMD: &ModelUMD{ParamsB: 7, KVHeads: 4, HeadDim: 64, NativeCtx: 8192,
					WeightsGB: 4.5, Quality: 60, DecodeTPS: 40, Slots: 4},
			},
			{
				Name:    "rec:14b",
				Digest:  strings.Repeat("b", 64),
				Licence: "Apache-2.0",
				UMD: &ModelUMD{ParamsB: 14, KVHeads: 4, HeadDim: 64, NativeCtx: 8192,
					WeightsGB: 9, Quality: 80, DecodeTPS: 20, Slots: 4},
			},
			{
				Name:    "rec:32b",
				Digest:  strings.Repeat("c", 64),
				Licence: "Apache-2.0",
				UMD: &ModelUMD{ParamsB: 32, KVHeads: 8, HeadDim: 128, NativeCtx: 8192,
					WeightsGB: 20, Quality: 90, DecodeTPS: 8, Slots: 2},
			},
			{
				Name:    "rec:nc",
				Digest:  strings.Repeat("d", 64),
				Licence: "CC-BY-NC-4.0",
				UMD: &ModelUMD{ParamsB: 14, KVHeads: 4, HeadDim: 64, NativeCtx: 8192,
					WeightsGB: 9, Quality: 99, DecodeTPS: 999, Slots: 8},
			},
			{
				Name:    "rec:plain-7b",
				Digest:  strings.Repeat("e", 64),
				Licence: "MIT",
				VRAMGB:  5,
			},
		},
	}
	cat, err := parseModelCatalog(mustJSON(doc))
	if err != nil {
		t.Fatalf("parseModelCatalog: %v", err)
	}
	return cat
}

func TestRecommendDeterministicAndOrdered(t *testing.T) {
	cat := recCat(t)
	a := cat.Recommend(RecommendInputs{UsableMemoryGB: 32, Use: "chat"})
	b := cat.Recommend(RecommendInputs{UsableMemoryGB: 32, Use: "chat"})
	if len(a.Picks) == 0 {
		t.Fatal("no picks")
	}
	// Same inputs => identical output (pure, deterministic).
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if string(ab) != string(bb) {
		t.Fatalf("recommendation not deterministic:\n%s\n%s", ab, bb)
	}
	// Ranked by score descending, ties by name.
	for i := 1; i < len(a.Picks); i++ {
		if a.Picks[i-1].Score < a.Picks[i].Score {
			t.Fatalf("picks not sorted at %d: %+v then %+v", i, a.Picks[i-1], a.Picks[i])
		}
	}
	// The non-permissive NC model must be absent under a permissive policy.
	req := licence.Requirement{Required: []string{licence.FlagPermissive, licence.FlagCommercialOK}, MaxEntries: 8}
	acc := licence.Accepted{Licences: []string{licence.LicenceApache2, licence.LicenceMIT}, MaxEntries: 8}
	p := cat.Recommend(RecommendInputs{UsableMemoryGB: 256, Use: "chat", Requirement: req, Accepted: acc})
	for _, x := range p.Picks {
		if x.Model == "rec:nc" {
			t.Fatalf("NC model recommended under permissive policy: %+v", x)
		}
	}
	if p.SkippedLen == 0 {
		t.Fatal("skipped_licence should count the NC model (and any others refused)")
	}
}

func TestRecommendMemoryFit(t *testing.T) {
	cat := recCat(t)
	// 32B model is 20 GB weights; a 12 GB budget must exclude it (and keep 7B/14B with slots).
	small := cat.Recommend(RecommendInputs{UsableMemoryGB: 12, Use: "chat", MaxSlots: 1})
	for _, x := range small.Picks {
		if x.Model == "rec:32b" {
			t.Fatalf("32B (20 GB weights) fit a 12 GB budget: %+v", x)
		}
	}
	big := cat.Recommend(RecommendInputs{UsableMemoryGB: 100, Use: "chat", MaxSlots: 1})
	found32 := false
	for _, x := range big.Picks {
		if x.Model == "rec:32b" {
			found32 = true
			if x.Slots > 4 {
				t.Fatalf("slots exceed MaxSlots: %d", x.Slots)
			}
		}
	}
	if !found32 {
		t.Fatal("32B should fit a 100 GB budget")
	}
	// rec:plain-7b has no UMD: neutral priors, still recommended (QualityKnown/SpeedKnown false).
	for _, x := range big.Picks {
		if x.Model == "rec:plain-7b" {
			if x.QualityKnown || x.SpeedKnown {
				t.Fatalf("plain entry must not claim measured priors: %+v", x)
			}
		}
	}
}

func TestRecommendSpeedScaling(t *testing.T) {
	cat := recCat(t)
	// A caller-measured 40 tok/s on the reference 7B scales by params ratio (bandwidth bound).
	res := cat.Recommend(RecommendInputs{UsableMemoryGB: 100, Use: "chat", DecodeTPS: 40, ReferenceParamsB: 7})
	for _, x := range res.Picks {
		if x.Model == "rec:7b" {
			if x.SpeedTPS != 40 {
				t.Fatalf("7B speed should scale to 40: %v", x.SpeedTPS)
			}
		}
		if x.Model == "rec:14b" {
			if x.SpeedTPS != 20 {
				t.Fatalf("14B speed should be 40*7/14=20: %v", x.SpeedTPS)
			}
		}
	}
}

func TestRecommendUnknownUseDefaultsToChat(t *testing.T) {
	cat := recCat(t)
	a := cat.Recommend(RecommendInputs{UsableMemoryGB: 32, Use: ""})
	b := cat.Recommend(RecommendInputs{UsableMemoryGB: 32, Use: "CHAT"})
	if len(a.Picks) != len(b.Picks) {
		t.Fatalf("default use changed the pick count: %d vs %d", len(a.Picks), len(b.Picks))
	}
	for i := range a.Picks {
		if a.Picks[i].Score != b.Picks[i].Score || a.Picks[i].Model != b.Picks[i].Model {
			t.Fatalf("use case not normalised: %+v vs %+v", a.Picks[i], b.Picks[i])
		}
	}
	if a.Use != "chat" {
		t.Fatalf("Use echo = %q, want chat", a.Use)
	}
}

func TestRecommendLicenseGateSkipAndCount(t *testing.T) {
	cat := recCat(t)
	// No policy: every model except nothing is skipped by the licence gate.
	noPolicy := cat.Recommend(RecommendInputs{UsableMemoryGB: 100})
	if noPolicy.SkippedLen != 0 {
		t.Fatalf("no-policy run skipped %d, want 0", noPolicy.SkippedLen)
	}
	// A restrictive requirement refuses everything (including 7B/14B/32B which are Apache-2.0
	// but the accepted set is empty).
	req := licence.Requirement{Required: []string{licence.FlagPermissive}, MaxEntries: 8}
	acc := licence.Accepted{Licences: []string{licence.LicenceGPL3}, MaxEntries: 8}
	none := cat.Recommend(RecommendInputs{UsableMemoryGB: 100, Requirement: req, Accepted: acc})
	if len(none.Picks) != 0 {
		t.Fatalf("restrictive accepted set still had picks: %+v", none.Picks)
	}
	if none.SkippedLen != 5 {
		t.Fatalf("skipped count = %d, want 5", none.SkippedLen)
	}
	if none.Sentence == "" {
		t.Fatal("empty picks must have a sentence")
	}
}

func TestRecommendEmptyCatalog(t *testing.T) {
	cat := &ModelCatalog{} // zero value: no entries (byKey moved to internal/registry)
	r := cat.Recommend(RecommendInputs{UsableMemoryGB: 32})
	if r.Sentence == "" || len(r.Picks) != 0 {
		t.Fatalf("empty catalog: %+v", r)
	}
}

func TestValidateCatalogUMDBoundaries(t *testing.T) {
	good := &ModelUMD{ParamsB: 14, ActiveB: 3, KVHeads: 8, HeadDim: 128, NativeCtx: 32768,
		WeightsGB: 9, Quality: 80, DecodeTPS: 20, Slots: 4, QualitySource: "p2p-eval-2026-12"}
	if err := validateCatalogUMD(good); err != nil {
		t.Fatalf("valid UMD rejected: %v", err)
	}
	if err := validateCatalogUMD(nil); err != nil {
		t.Fatalf("nil UMD rejected: %v", err)
	}
	bad := []*ModelUMD{
		{ParamsB: -1},
		{ParamsB: 200000},
		{WeightsGB: 99999},
		{Quality: 101},
		{DecodeTPS: -5},
		{Slots: 2000},
		{NativeCtx: 1 << 30},
		{ParamsB: 10, ActiveB: 11},
		{QualitySource: string(make([]byte, 300))},
	}
	for i, u := range bad {
		if err := validateCatalogUMD(u); err == nil {
			t.Fatalf("case %d (%+v) accepted", i, u)
		}
	}
}

func TestRecommendHTTPBoundsAndAuth(t *testing.T) {
	// Reuse the admin test harness pattern: no catalog is installed by default, so a call
	// returns enabled=false but still 200 for an admin key. Query parameters go in the URL
	// (the route reads r.URL.Query()), not a body.
	e := setup(t, nil)
	if st := e.call("GET", "/v1/admin/recommend?memory_gb=32&use=chat", adminKey, nil).status; st != 200 {
		t.Fatalf("valid admin call = %d, want 200", st)
	}
	// 401 without a key; 403 for a user key (admin-only).
	e2 := setup(t, nil)
	if st := e2.call("GET", "/v1/admin/recommend?memory_gb=32", "", nil).status; st != 401 {
		t.Fatalf("no key = %d, want 401", st)
	}
	if st := e2.call("GET", "/v1/admin/recommend?memory_gb=32", "wrong-key-0123456789", nil).status; st != 401 {
		t.Fatalf("bad key = %d, want 401", st)
	}
	// A non-admin key is refused by the shared admin guard.
	if st := e2.call("GET", "/v1/admin/recommend?memory_gb=32", e2.userKey(-1), nil).status; st != 403 {
		t.Fatalf("user key = %d, want 403", st)
	}
	// Bad numbers are 400, never a guess.
	for _, bad := range []string{"memory_gb=-1", "memory_gb=999999999", "decode_tps=nan", "context_tokens=99999999", "max_slots=99999", "use=hacking"} {
		if st := e.call("GET", "/v1/admin/recommend?"+bad, adminKey, nil).status; st != 400 {
			t.Fatalf("%s = %d, want 400", bad, st)
		}
	}
	// The allow-list of tokens is bounded: an unknown require flag is a 400.
	if st := e.call("GET", "/v1/admin/recommend?require=not-a-flag", adminKey, nil).status; st != 400 {
		t.Fatalf("unknown require flag = %d, want 400", st)
	}
	// An unknown accepted licence id is also a 400 (never silently ignored).
	if st := e.call("GET", "/v1/admin/recommend?accepted=not-a-licence", adminKey, nil).status; st != 400 {
		t.Fatalf("unknown accepted licence = %d, want 400", st)
	}
}

func TestRecommendHTTPWithCatalog(t *testing.T) {
	// A catalog with one permissive and one NC model: a permissive policy must exclude NC
	// over the wire exactly as it does in-process.
	cat := recCat(t)
	e := setup(t, nil)
	if cat != nil {
		e.gw.Reg.catalog = cat
	}
	r := e.call("GET", "/v1/admin/recommend?memory_gb=200&use=chat&require=permissive,commercial-allowed&accepted=apache-2.0,mit", adminKey, nil)
	if r.status != 200 {
		t.Fatalf("status = %d: %s", r.status, r.text)
	}
	var out Map
	if err := json.Unmarshal([]byte(r.text), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	picks, _ := out["picks"].([]any)
	foundNC := false
	for _, x := range picks {
		m, _ := x.(Map)
		if m["model"] == "rec:nc" {
			foundNC = true
		}
	}
	if foundNC {
		t.Fatal("NC model recommended over the wire under a permissive policy")
	}
	if out["skipped_licence"] == 0 {
		t.Fatalf("skipped_licence should count NC: %v", out)
	}
	if out["licence_gate"] != true {
		t.Fatalf("licence_gate should be true when a policy is supplied: %v", out["licence_gate"])
	}
	// With no policy the gate is off and all five models are ranked (up to slots/fit).
	plain := e.call("GET", "/v1/admin/recommend?memory_gb=200", adminKey, nil)
	if plain.status != 200 {
		t.Fatalf("no-policy status = %d", plain.status)
	}
	var out2 Map
	_ = json.Unmarshal([]byte(plain.text), &out2)
	if out2["licence_gate"] != false {
		t.Fatalf("licence_gate should be false without a policy: %v", out2["licence_gate"])
	}
	if out2["enabled"] != true {
		t.Fatalf("enabled should be true when a catalog is installed: %v", out2["enabled"])
	}
}
