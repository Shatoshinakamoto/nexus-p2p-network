// embodied_federation_test.go — tests of ENW-1 commons federation (embodied_federation.go): pack heads shared
// through a federation hub.
//
// Covers: start-up refuses unknown words and federation without the commons (CWE-20); end to end, a sender's own
// pack head reaches an accepting member with the hub's provenance and a fetch link, the head still verifies, and a
// member that only shares stores nothing; heads learned from others are never passed on (ENW-R5); the hub refuses
// tampered heads (CWE-347), non-https or odd sources and unknown fields (CWE-20), limits calls to one a minute
// (CWE-770), and a hub with the relay off is asked once per session; the receiver refuses a bad command body and
// caps heads per origin (CWE-400).
package gateway

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func embFedMember(t *testing.T, he *hubEnv, label, mode string) *memberGW {
	t.Helper()
	mg := he.realMemberWith(t, he.token(t, label), func(c *Config) {
		c.Fabric.EmbodiedCommons, c.Fabric.EmbodiedWarnK = "on", 5
		c.Fabric.EmbodiedFederation = mode
		c.DiscoveryPublicURL = "https://" + label + ".example.org"
	})
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("%s connect: %v", label, err)
	}
	beatMember(t, mg)
	he.approve(t, mg.m.memberID, "trusted")
	return mg
}

// embFedNow clears the member's ten-minute gate and the hub's one-minute gate, then heartbeats once.
func embFedNow(t *testing.T, he *hubEnv, mg *memberGW) {
	t.Helper()
	f := mg.gw.embFed
	f.mu.Lock()
	f.next = time.Time{}
	f.mu.Unlock()
	if hf := he.gw.embFed; hf != nil {
		hf.mu.Lock()
		delete(hf.hubLast, mg.m.memberID)
		hf.mu.Unlock()
	}
	beatMember(t, mg)
}

func federated(t *testing.T, mg *memberGW) []any {
	t.Helper()
	r := mg.call("GET", "/v1/embodied/federated", mg.userKey(-1), nil)
	if r.status != 200 {
		t.Fatalf("federated list: %d %s", r.status, r.text)
	}
	return r.json["data"].([]any)
}

func TestEmbodiedFedConfig(t *testing.T) {
	f := defaultFabric()
	f.EmbodiedFederation = "yes"
	if f.validate() == nil {
		t.Fatal("unknown word must fail start-up")
	}
	f.EmbodiedFederation = "share"
	if f.validate() == nil {
		t.Fatal("federation without the commons must fail start-up")
	}
	f.EmbodiedFederation, f.EmbodiedFederationHub = "off", "maybe"
	if f.validate() == nil {
		t.Fatal("unknown hub word must fail start-up")
	}
	e := setup(t, nil)
	if r := e.call("GET", "/v1/embodied/federated", e.userKey(-1), nil); r.status != 404 {
		t.Fatalf("off: want 404, got %d", r.status)
	}
}

func TestEmbodiedFedEndToEnd(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.EmbodiedFederationHub = "on" })
	sender := embFedMember(t, he, "gw-a", "share")
	receiver := embFedMember(t, he, "gw-b", "both")
	bystander := embFedMember(t, he, "gw-c", "accept")

	k := sender.userKey(-1)
	if r := sender.call("POST", "/v1/embodied/packs", k, Map{"pack": goPack(t, "notepad"), "app_version": "11.2"}); r.status != 201 {
		t.Fatalf("publish: %d %s", r.status, r.text)
	}
	packID := sender.call("GET", "/v1/embodied/packs", k, nil).json["data"].([]any)[0].(map[string]any)["id"].(string)

	embFedNow(t, he, receiver)  // tells the hub: accepts (and shares its own, none)
	embFedNow(t, he, bystander) // accepts
	embFedNow(t, he, sender)    // sends its head
	beatMember(t, receiver)     // picks up fed_embodied_heads
	beatMember(t, bystander)

	got := federated(t, receiver)
	if len(got) != 1 {
		t.Fatalf("receiver must hold one head, got %v", got)
	}
	h := got[0].(map[string]any)
	if h["id"] != packID || h["from"] != "m-"+sender.m.memberID[:12] || h["from_trust"] != "trusted" ||
		h["fetch"] != "https://gw-a.example.org/v1/embodied/packs/"+packID+"/pack" {
		t.Fatalf("head view: %v", h)
	}
	// The relayed head still verifies on its own (the receiver can pass it to a node).
	if _, _, _, ok := parseFedHead(h["head"], time.Now()); !ok {
		t.Fatal("relayed head must verify")
	}
	if len(federated(t, bystander)) != 1 {
		t.Fatal("bystander (accept) must hold the sender's head")
	}
	if r := sender.call("GET", "/v1/embodied/federated", k, nil); r.status != 404 {
		t.Fatalf("share-only member has no federated list: want 404, got %d", r.status)
	}

	// Never re-shared (ENW-R5): the receiver shares again, but it holds no pack of its own, so the bystander still
	// holds exactly one head and the sender none.
	embFedNow(t, he, receiver)
	beatMember(t, bystander)
	if n := len(federated(t, bystander)); n != 1 {
		t.Fatalf("learned heads must not be passed on, bystander holds %d", n)
	}
}

func TestEmbodiedFedHubRefusals(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.EmbodiedFederationHub = "on" })
	sender := embFedMember(t, he, "gw-a", "share")
	receiver := embFedMember(t, he, "gw-b", "accept")
	embFedNow(t, he, receiver)

	var pk struct {
		Head      string `json:"head"`
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(goPack(t, "notepad"), &pk); err != nil {
		t.Fatal(err)
	}
	good := Map{"head": pk.Head, "public_key": pk.PublicKey, "signature": pk.Signature}
	with := func(k string, v any) Map {
		m := Map{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	bad := []Map{
		with("head", strings.Replace(pk.Head, "notepad", "notepaf", 1)), // tampered (CWE-347)
		with("source", "http://gw-a.example.org"),                       // not https
		with("source", "https://user:pw@gw-a.example.org"),              // user info
		with("source", "https://gw-a.example.org/?x=1"),                 // query
		with("note", "hello"),                                           // unknown field
		with("signature", nil),                                          // missing
	}
	heads := []any{with("source", "https://gw-a.example.org")}
	for _, b := range bad {
		heads = append(heads, b)
	}
	tok := sender.m.sessionToken()
	st, data, err := sender.m.call(context.Background(), "/v1/member/embodied", tok, Map{"accept": false, "heads": heads}, 4<<10)
	if err != nil || st != 200 {
		t.Fatalf("batch: %d %v %s", st, err, data)
	}
	var ans Map
	_ = json.Unmarshal(data, &ans)
	if numOf(ans, "accepted") != 1 || numOf(ans, "refused") != float64(len(bad)) || numOf(ans, "relayed_to") != 1 {
		t.Fatalf("hub answer: %s", data)
	}
	// One call a minute (CWE-770).
	st, _, _ = sender.m.call(context.Background(), "/v1/member/embodied", tok, Map{"accept": false, "heads": []any{}}, 4<<10)
	if st != 429 {
		t.Fatalf("second call within a minute: want 429, got %d", st)
	}
	// Bad batch shapes.
	he.gw.embFed.mu.Lock()
	delete(he.gw.embFed.hubLast, sender.m.memberID)
	he.gw.embFed.mu.Unlock()
	st, _, _ = sender.m.call(context.Background(), "/v1/member/embodied", tok, Map{"accept": "yes", "heads": []any{}}, 4<<10)
	if st != 400 {
		t.Fatalf("bad shape: want 400, got %d", st)
	}
}

func TestEmbodiedFedRelayOffAskedOnce(t *testing.T) {
	he := newHubEnv(t, nil) // hub relay off
	sender := embFedMember(t, he, "gw-a", "share")
	embFedNow(t, he, sender)
	f := sender.gw.embFed
	f.mu.Lock()
	off := f.offSession
	f.mu.Unlock()
	if off == "" || off != sender.m.sessionToken() {
		t.Fatal("a hub without the relay must be remembered for this session")
	}
}

func TestEmbodiedFedReceiverRefusalsAndCaps(t *testing.T) {
	he := newHubEnv(t, func(c *Config) { c.Fabric.EmbodiedFederationHub = "on" })
	rec := embFedMember(t, he, "gw-b", "accept")
	var pk struct {
		Head      string `json:"head"`
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	}
	for _, b := range []any{
		Map{"from": "m-000000000000", "heads": []any{}},                                  // missing from_trust
		Map{"from": "evil", "from_trust": "trusted", "heads": []any{}},                   // bad origin
		Map{"from": "m-000000000000", "from_trust": "admin", "heads": []any{}},           // bad trust
		Map{"from": "m-000000000000", "from_trust": "trusted", "heads": "x"},             // bad list
		Map{"from": "m-000000000000", "from_trust": "trusted", "heads": []any{}, "x": 1}, // extra key
	} {
		rec.m.acceptEmbodiedHeads("c1", b)
	}
	if n := len(federated(t, rec)); n != 0 {
		t.Fatalf("bad bodies must store nothing, got %d", n)
	}
	// Cap per origin: 512 heads from one origin, the oldest go first.
	f := rec.gw.embFed
	for i := 0; i < embFedPerOrigin/embFedMaxHeads+1; i++ {
		var heads []any
		for j := 0; j < embFedMaxHeads; j++ {
			_ = json.Unmarshal(goPack(t, "app"+itoa(i)+"x"+itoa(j)), &pk)
			heads = append(heads, Map{"head": pk.Head, "public_key": pk.PublicKey, "signature": pk.Signature})
		}
		rec.m.acceptEmbodiedHeads("c2", Map{"from": "m-0123456789ab", "from_trust": "public", "heads": heads})
	}
	f.mu.Lock()
	n, total := len(f.foreign["m-0123456789ab"]), f.nForeig
	f.mu.Unlock()
	if n != embFedPerOrigin || total != embFedPerOrigin {
		t.Fatalf("per-origin cap: got %d (total %d), want %d", n, total, embFedPerOrigin)
	}
}

// sessionToken returns the member's current hub session token (test helper).
func (m *fedMember) sessionToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}
