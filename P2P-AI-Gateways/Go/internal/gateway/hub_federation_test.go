// hub_federation_test.go — tests of CSH-15 community hub federation (hub_federation.go): signed nexus-share
// listings and their provider leases exchanged between trusted federation members.
//
// Covers: start-up refuses unknown words and federation without GATEWAY_HUB (CWE-20); the hello feature hub_v1;
// end to end, a sender's own listing and lease reach accepting trusted members with the hub's provenance, the
// relayed manifest still verifies, learned listings are never passed on, and listing the same manifest locally
// makes it local; members of public trust are refused and stop asking (NIST AC-3); the hub refuses tampered
// manifests (CWE-347) and leases for manifests outside the batch, limits calls to one a minute (CWE-770); the
// receiver refuses bad bodies and equivocation, and caps learned listings per origin (CWE-400).
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const hubFedRoot = "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y"

func hubFedMember(t *testing.T, he *hubEnv, label, mode string) *memberGW {
	t.Helper()
	mg := he.realMemberWith(t, he.token(t, label), func(c *Config) {
		c.Fabric.Hub, c.Fabric.HubFederation = "on", mode
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("%s connect: %v", label, err)
	}
	beatMember(t, mg)
	he.approve(t, mg.m.memberID, "trusted")
	return mg
}

// hubFedNow clears the member's ten-minute timer and the hub's one-a-minute gate, then heartbeats.
func hubFedNow(t *testing.T, he *hubEnv, mg *memberGW) {
	t.Helper()
	f := mg.gw.hubFed
	f.mu.Lock()
	f.next = time.Time{}
	f.mu.Unlock()
	if hf := he.gw.hubFed; hf != nil {
		hf.mu.Lock()
		delete(hf.hubLast, mg.m.memberID)
		hf.mu.Unlock()
	}
	beatMember(t, mg)
}

func hubListed(t *testing.T, mg *memberGW) []any {
	t.Helper()
	r := mg.call("GET", "/v1/hub/listings", mg.userKey(-1), nil)
	if r.status != 200 {
		t.Fatalf("hub list: %d %s", r.status, r.text)
	}
	return r.json["data"].([]any)
}

func TestHubFedConfig(t *testing.T) {
	f := defaultFabric()
	f.HubFederation = "yes"
	if f.validate() == nil {
		t.Fatal("unknown word must fail start-up")
	}
	f.HubFederation = "share"
	if f.validate() == nil {
		t.Fatal("federation without GATEWAY_HUB must fail start-up")
	}
	f.HubFederation, f.HubFederationHub = "off", "maybe"
	if f.validate() == nil {
		t.Fatal("unknown hub word must fail start-up")
	}
	f.Hub, f.HubFederation, f.HubFederationHub = "on", "both", "on"
	if err := f.validate(); err != nil {
		t.Fatal(err)
	}
	// The hello answer carries hub_v1 only when the relay is on.
	for _, on := range []bool{false, true} {
		he := newHubEnv(t, func(c *Config) {
			if on {
				c.Fabric.HubFederationHub = "on"
			}
		})
		if got := strings.Contains(strings.Join(he.h.hubFedFeatures(nil), ","), fedHubFeature); got != on {
			t.Fatalf("relay %v: hub_v1 announced %v", on, got)
		}
	}
}

func TestHubFedEndToEnd(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.HubFederationHub = "on" })
	sender := hubFedMember(t, he, "gw-a", "share")
	receiver := hubFedMember(t, he, "gw-b", "both")
	bystander := hubFedMember(t, he, "gw-c", "accept")
	if f := sender.gw.hubFed; !f.hubV1 {
		t.Fatal("member must note hub_v1 from the hello answer")
	}

	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	m := goShare(t, pub, "prompt", "fed-one", "1.0.0", nil)
	k := sender.userKey(-1)
	r := sender.call("POST", "/v1/hub/listings", k, Map{"manifest": m})
	if r.status != 201 {
		t.Fatalf("publish: %d %s", r.status, r.text)
	}
	cid := r.json["cid"].(string)
	now := time.Now().Unix()
	_, prov, _ := ed25519.GenerateKey(rand.Reader)
	if r := sender.call("POST", "/v1/hub/leases", k, Map{"lease": goLease(t, prov, cid, hubFedRoot, now-60, now+86400)}); r.status != 201 {
		t.Fatalf("lease: %d %s", r.status, r.text)
	}

	hubFedNow(t, he, receiver)  // tells the hub: accepts (and shares its own, none)
	hubFedNow(t, he, bystander) // accepts
	hubFedNow(t, he, sender)    // sends its listing and lease
	beatMember(t, receiver)     // picks up fed_hub_listings
	beatMember(t, bystander)

	got := hubListed(t, receiver)
	if len(got) != 1 {
		t.Fatalf("receiver must hold one listing, got %v", got)
	}
	v := got[0].(map[string]any)
	if v["cid"] != cid || v["from"] != "m-"+sender.m.memberID[:12] {
		t.Fatalf("listing view: %v", v)
	}
	if av := v["availability"].(map[string]any); av["providers"] != float64(1) {
		t.Fatalf("relayed lease must count: %v", av)
	}
	one := receiver.call("GET", "/v1/hub/listings/"+cid, receiver.userKey(-1), nil)
	if one.status != 200 || one.json["manifest"] != m {
		t.Fatalf("relayed manifest text must be byte-identical: %d", one.status)
	}
	if _, err := sharepkg.VerifyManifest([]byte(one.json["manifest"].(string)), sharepkg.Policy{}); err != nil {
		t.Fatalf("relayed manifest must verify: %v", err)
	}
	if len(hubListed(t, bystander)) != 1 {
		t.Fatal("bystander (accept) must hold the sender's listing")
	}
	if l := hubListed(t, sender); len(l) != 1 || l[0].(map[string]any)["from"] != nil {
		t.Fatalf("sender keeps only its own listing: %v", l)
	}

	// Never re-shared: the receiver shares again, but it uploaded nothing itself.
	hubFedNow(t, he, receiver)
	beatMember(t, bystander)
	if n := len(hubListed(t, bystander)); n != 1 {
		t.Fatalf("learned listings must not be passed on, bystander holds %d", n)
	}
	ms, _, _ := receiver.gw.ownListings("", hubFedMaxManifests, now)
	if len(ms) != 0 {
		t.Fatal("ownListings must leave out learned listings")
	}

	// Listing the same manifest locally makes it local (and shareable from here).
	rk := receiver.userKey(-1)
	if r := receiver.call("POST", "/v1/hub/listings", rk, Map{"manifest": m}); r.status != 201 || r.json["from"] != nil || r.json["mine"] != true {
		t.Fatalf("local listing of a learned manifest: %d %s", r.status, r.text)
	}
	if ms, _, _ := receiver.gw.ownListings("", hubFedMaxManifests, now); len(ms) != 1 {
		t.Fatal("a listing made local must be shareable")
	}
}

func TestHubFedTrustedOnly(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.HubFederationHub = "on" })
	sender := hubFedMember(t, he, "gw-a", "share")
	receiver := hubFedMember(t, he, "gw-b", "accept")
	he.approve(t, sender.m.memberID, "public")
	he.approve(t, receiver.m.memberID, "public")
	tok := sender.m.sessionToken()
	st, data, err := sender.m.call(context.Background(), "/v1/member/hub", tok, Map{"accept": false, "manifests": []any{}, "leases": []any{}}, 4<<10)
	if err != nil || st != 403 || !strings.Contains(string(data), "not_trusted") {
		t.Fatalf("public member: want 403 not_trusted, got %d %s", st, data)
	}
	hubFedNow(t, he, sender)
	f := sender.gw.hubFed
	f.mu.Lock()
	off := f.offSession
	f.mu.Unlock()
	if off == "" || off != sender.m.sessionToken() {
		t.Fatal("a refusal for trust must be remembered for this session")
	}
	// A trusted sender does not relay to a public receiver.
	he.approve(t, sender.m.memberID, "trusted")
	hubFedNow(t, he, receiver)
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	st, data, _ = sender.m.call(context.Background(), "/v1/member/hub", sender.m.sessionToken(),
		Map{"accept": false, "manifests": []any{goShare(t, pub, "prompt", "x", "1.0.0", nil)}, "leases": []any{}}, 4<<10)
	var ans Map
	_ = json.Unmarshal(data, &ans)
	if st != 200 || numOf(ans, "accepted") != 1 || numOf(ans, "relayed_to") != 0 {
		t.Fatalf("public receivers get nothing: %d %s", st, data)
	}
}

func TestHubFedHubRefusals(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.HubFederationHub = "on" })
	sender := hubFedMember(t, he, "gw-a", "share")
	receiver := hubFedMember(t, he, "gw-b", "accept")
	hubFedNow(t, he, receiver)
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	good := goShare(t, pub, "prompt", "good", "1.0.0", nil)
	goodCID := sharepkg.CIDOf([]byte(good))
	other := goShare(t, pub, "prompt", "other", "1.0.0", nil)
	now := time.Now().Unix()
	_, prov, _ := ed25519.GenerateKey(rand.Reader)
	manifests := []any{
		good,
		strings.Replace(other, "Summary of other", "Summary of tamper", 1), // tampered (CWE-347)
		strings.Repeat(" ", hubFedMaxManifest+1),                           // too large
		12,                                                                 // not a string
	}
	leases := []any{
		goLease(t, prov, goodCID, hubFedRoot, now-60, now+3600),                                                    // ok
		goLease(t, prov, sharepkg.CIDOf([]byte(other)), hubFedRoot, now-60, now+3600),                              // manifest not in batch
		goLease(t, prov, goodCID, "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3a", now-60, now+3600), // wrong root
	}
	tok := sender.m.sessionToken()
	st, data, err := sender.m.call(context.Background(), "/v1/member/hub", tok, Map{"accept": false, "manifests": manifests, "leases": leases}, 4<<10)
	var ans Map
	_ = json.Unmarshal(data, &ans)
	if err != nil || st != 200 || numOf(ans, "accepted") != 1 || numOf(ans, "leases") != 1 || numOf(ans, "refused") != 5 || numOf(ans, "relayed_to") != 1 {
		t.Fatalf("hub answer: %d %v %s", st, err, data)
	}
	// One call a minute (CWE-770).
	st, _, _ = sender.m.call(context.Background(), "/v1/member/hub", tok, Map{"accept": false, "manifests": []any{}, "leases": []any{}}, 4<<10)
	if st != 429 {
		t.Fatalf("rate: want 429, got %d", st)
	}
	// Bad shapes.
	delete(he.gw.hubFed.hubLast, sender.m.memberID)
	for _, b := range []Map{
		{"accept": false, "manifests": []any{}},                            // missing leases
		{"accept": "yes", "manifests": []any{}, "leases": []any{}},         // bad accept
		{"accept": false, "manifests": []any{}, "leases": []any{}, "x": 1}, // extra key
		{"accept": false, "manifests": make([]any, 9), "leases": []any{}},  // too many
	} {
		if st, _, _ := sender.m.call(context.Background(), "/v1/member/hub", tok, b, 4<<10); st != 400 {
			t.Errorf("bad shape %v: want 400, got %d", b, st)
		}
	}
}

func TestHubFedReceiverRefusalsAndCaps(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.HubFederationHub = "on" })
	rec := hubFedMember(t, he, "gw-b", "accept")
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	m := goShare(t, pub, "prompt", "eq", "1.0.0", nil)
	for _, b := range []any{
		Map{"from": "m-000000000000", "manifests": []any{m}},                            // missing leases
		Map{"from": "evil", "manifests": []any{m}, "leases": []any{}},                   // bad origin
		Map{"from": "m-000000000000", "manifests": "x", "leases": []any{}},              // bad list
		Map{"from": "m-000000000000", "manifests": []any{m}, "leases": []any{}, "x": 1}, // extra key
		Map{"from": "m-000000000000", "manifests": make([]any, 9), "leases": []any{}},   // too many
	} {
		rec.m.acceptHubListings("c1", b)
	}
	if n := len(hubListed(t, rec)); n != 0 {
		t.Fatalf("bad bodies must store nothing, got %d", n)
	}
	// Equivocation: a local listing holds publisher/name/version; a learned different manifest is refused.
	if r := rec.call("POST", "/v1/hub/listings", rec.userKey(-1), Map{"manifest": m}); r.status != 201 {
		t.Fatalf("local list: %d", r.status)
	}
	eq := goShare(t, pub, "prompt", "eq", "1.0.0", func(x map[string]any) { x["summary"] = "Different" })
	rec.m.acceptHubListings("c2", Map{"from": "m-0123456789ab", "manifests": []any{eq}, "leases": []any{}})
	if l := hubListed(t, rec); len(l) != 1 || l[0].(map[string]any)["from"] != nil {
		t.Fatalf("equivocating learned manifest must be refused: %v", l)
	}
	// Per-origin cap: oldest seen go first, local listings are never pruned.
	for _, name := range []string{"a1", "a2", "a3"} {
		rec.m.acceptHubListings("c3", Map{"from": "m-0123456789ab", "manifests": []any{goShare(t, pub, "prompt", name, "1.0.0", nil)}, "leases": []any{}})
		time.Sleep(2 * time.Millisecond)
	}
	if n := len(hubListed(t, rec)); n != 4 {
		t.Fatalf("want 1 local + 3 learned, got %d", n)
	}
	h := rec.gw.share
	h.mu.Lock()
	h.pruneFedLocked("m-0123456789ab", hubFedPerOrigin-1) // room for one learned listing from this origin
	names := []string{}
	for _, l := range h.listings {
		names = append(names, l.Name)
	}
	h.mu.Unlock()
	if strings.Join(sortedStrings(names), ",") != "a3,eq" {
		t.Fatalf("per-origin prune kept %v, want the newest learned and the local one", names)
	}
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
