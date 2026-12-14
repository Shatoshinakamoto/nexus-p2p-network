// embodied_consensus_test.go — tests of pack v2 in the commons and of consensus skills and recipes
// (embodied_commons.go v2 checks, embodied_consensus.go; rows ENW-3, ENW-11, ENW-14, EMB-45).
//
// Covers: the Rust-written v2 vector publishes and lists with its app fingerprints and the fp filter (ENW-11);
// recipes with personal values and voice-derived items without consent are refused (CWE-359, NIST AC-3); voice
// segments stop being served once the speaker's consent expires; consensus lists nothing under k distinct
// publishers, marks disputed steps, and leaks no publisher keys (CWE-359).
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

func publish(t *testing.T, e *env, pack json.RawMessage) resp {
	t.Helper()
	return e.call("POST", "/v1/embodied/packs", e.userKey(-1), Map{"pack": pack, "app_version": "1.0"})
}

func TestCommonsV2VectorAndFP(t *testing.T) {
	e := commonsEnv(t, "")
	b, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/embodiedpack/testdata/pack-v2-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	r := publish(t, e, b)
	if r.status != 201 || !strings.Contains(r.text, `"app_fps"`) {
		t.Fatalf("v2 vector publish: %d %s", r.status, r.text)
	}
	k := e.userKey(-1)
	if l := e.call("GET", "/v1/embodied/packs?fp=org.example.forms_3.1", k, nil); len(l.json["data"].([]any)) != 1 {
		t.Fatalf("fp filter: %s", l.text)
	}
	if l := e.call("GET", "/v1/embodied/packs?fp=other.package", k, nil); len(l.json["data"].([]any)) != 0 {
		t.Fatalf("fp filter miss: %s", l.text)
	}
	if l := e.call("GET", "/v1/embodied/packs?fp=bad%20fp", k, nil); l.status != 400 {
		t.Fatalf("bad fp: %d", l.status)
	}
	d := e.call("GET", "/v1/embodied/packs/"+r.json["id"].(string)+"/pack?segments=recipes", k, nil)
	if d.status != 200 || !strings.Contains(d.text, "renew-library-card") || strings.Contains(d.text, `"vocal"`) {
		t.Fatalf("recipes subset: %d %s", d.status, d.text[:min(200, len(d.text))])
	}
}

func v2Pack(t *testing.T, apps []string, segs map[string]string) json.RawMessage {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := embodiedpack.SignV2(priv, time.Now().Add(-time.Minute).UnixMilli(), apps, nil, segs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func recipeSeg(name string, steps ...string) string {
	var ss []string
	for _, s := range steps {
		ss = append(ss, fmt.Sprintf(`{"text":%q,"needs":[],"checkpoint":false}`, s))
	}
	return fmt.Sprintf(`{"recipes":[{"name":%q,"title":"Renew a card","app":"forms","doc_kinds":[],"steps":[%s],"contributors":1}]}`, name, strings.Join(ss, ","))
}

func consentVocal(t *testing.T, expires time.Time) string {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := embodiedpack.Consent{Kind: "nexus-voice-consent-v1", VoiceID: "spk", Speaker: "S", GrantedTo: "commons", Uses: []string{"share"},
		ExpiresMS: expires.UnixMilli(), PublicKey: hex.EncodeToString(pub)}
	seg := embodiedpack.VocalSegment{Gestures: []embodiedpack.VocalItem{{Program: embodiedpack.GestureProgram{Name: "hum", DurationMS: 600,
		SampleRate: 22050, F0StartHz: 220, F0EndHz: 180, AmHz: 6, NoiseMix: 0.3, Gain: 0.5}, VoiceDerived: true,
		Consent: &embodiedpack.SignedConsent{Consent: c, Signature: hex.EncodeToString(ed25519.Sign(priv, c.SigningBytes()))}}}}
	b, _ := json.Marshal(seg)
	return string(b)
}

func TestCommonsV2ContentRefusals(t *testing.T) {
	e := commonsEnv(t, "")
	if r := publish(t, e, v2Pack(t, []string{"forms"}, map[string]string{"recipes": recipeSeg("r", "Type card 4111 1111 1111 1111")})); r.status != 400 ||
		r.json["error"].(Map)["code"] != "recipe_has_values_or_bad_step" {
		t.Fatalf("recipe with a value: %d %s", r.status, r.text)
	}
	if r := publish(t, e, v2Pack(t, []string{"forms"}, map[string]string{"sounds": `{"events":[{"label":"hum","masks":[1],"voice_derived":true}]}`})); r.status != 400 ||
		r.json["error"].(Map)["code"] != "needs_consent" {
		t.Fatalf("voice without consent: %d %s", r.status, r.text)
	}
	// Consent that expires soon: accepted now, voice segment no longer served after expiry.
	r := publish(t, e, v2Pack(t, []string{"forms"}, map[string]string{"vocal": consentVocal(t, time.Now().Add(1500*time.Millisecond)),
		"recipes": recipeSeg("r", "Open the form")}))
	if r.status != 201 {
		t.Fatalf("publish with consent: %d %s", r.status, r.text)
	}
	k := e.userKey(-1)
	url := "/v1/embodied/packs/" + r.json["id"].(string) + "/pack"
	if d := e.call("GET", url, k, nil); !strings.Contains(d.text, `"vocal"`) {
		t.Fatal("vocal must be served while the consent holds")
	}
	time.Sleep(1600 * time.Millisecond)
	d := e.call("GET", url, k, nil)
	if d.status != 200 || strings.Contains(d.text, `"vocal":`) || !strings.Contains(d.text, `"recipes"`) {
		t.Fatalf("expired consent: vocal still served: %s", d.text)
	}
	if _, err := embodiedpack.Parse([]byte(d.text), 0, time.Now()); err != nil {
		t.Fatalf("served subset must still verify: %v", err)
	}
}

func skillSeg(app, name string, targets ...string) string {
	var st []string
	prev := "s0"
	for i, tg := range targets {
		next := fmt.Sprintf("s%d", i+1)
		st = append(st, fmt.Sprintf(`{"action":{"kind":"click","target":%q},"expect_from":%q,"expect_to":%q,"param":null}`, tg, prev, next))
		prev = next
	}
	return fmt.Sprintf(`{"skills":[{"sha256":"%s","skill":{"app":%q,"goal_state":%q,"kind":"nexus-embodb-skill-v1","name":%q,"params":[],"start_state":"s0","steps":[%s]}}]}`,
		strings.Repeat("0", 64), app, prev, name, strings.Join(st, ","))
}

func TestCommonsConsensus(t *testing.T) {
	e := commonsEnv(t, "") // k = 5
	// Six publishers of notepad/save: five agree on every step, one differs at step 2.
	for i := 0; i < 6; i++ {
		second := "button:Save"
		if i == 5 {
			second = "menu:SaveAs"
		}
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		b, err := embodiedpack.Sign(priv, time.Now().Add(-time.Minute).UnixMilli(), []string{"notepad"},
			map[string]string{"skills": skillSeg("notepad", "save", "menu:File", second)})
		if err != nil {
			t.Fatal(err)
		}
		if r := publish(t, e, b); r.status != 201 {
			t.Fatalf("publish %d: %d %s", i, r.status, r.text)
		}
	}
	// Only four publishers of notepad/print: under k, never listed.
	for i := 0; i < 4; i++ {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		b, _ := embodiedpack.Sign(priv, time.Now().Add(-time.Minute).UnixMilli(), []string{"notepad"},
			map[string]string{"skills": skillSeg("notepad", "print", "menu:File", "button:Print")})
		publish(t, e, b)
	}
	k := e.userKey(-1)
	c := e.call("GET", "/v1/embodied/consensus?kind=skills&app=notepad", k, nil)
	data := c.json["data"].([]any)
	if c.status != 200 || len(data) != 1 {
		t.Fatalf("consensus: %d %s", c.status, c.text)
	}
	got := data[0].(Map)
	steps := got["steps"].([]any)
	if got["name"] != "save" || got["publishers"] != float64(6) || got["agreeing"] != float64(5) || got["agreed"] != true ||
		steps[1].(Map)["agree"] != float64(5) || steps[1].(Map)["step"] != "click button:Save" {
		t.Fatalf("consensus entry: %s", c.text)
	}
	// SECURITY: no publisher keys or uploader ids in the answer (CWE-359).
	if strings.Contains(c.text, "publisher\"") || strings.Contains(c.text, "uploader") {
		t.Fatalf("consensus leaks identities: %s", c.text)
	}
	if r := e.call("GET", "/v1/embodied/consensus?kind=atlas", k, nil); r.status != 400 {
		t.Fatalf("bad kind: %d", r.status)
	}
	// Recipes: five publishers, two disagree on the last step -> listed, last step disputed.
	for i := 0; i < 5; i++ {
		last := "Check the summary before sending"
		if i >= 3 {
			last = "Print the receipt"
		}
		if r := publish(t, e, v2Pack(t, []string{"forms"}, map[string]string{"recipes": recipeSeg("renew-card", "Open the renewal form", last)})); r.status != 201 {
			t.Fatalf("recipe publish %d: %d %s", i, r.status, r.text)
		}
	}
	rc := e.call("GET", "/v1/embodied/consensus?kind=recipes", k, nil)
	rd := rc.json["data"].([]any)
	if len(rd) != 1 {
		t.Fatalf("recipes consensus: %s", rc.text)
	}
	ent := rd[0].(Map)
	rs := ent["steps"].([]any)
	if ent["agreed"] != false || rs[0].(Map)["agreed"] != true || rs[1].(Map)["disputed"] != true || rs[1].(Map)["agree"] != float64(3) {
		t.Fatalf("recipe entry: %s", rc.text)
	}
}
