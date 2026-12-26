// embodied_commons_test.go — tests of the embodied skill and atlas commons (embodied_commons.go, EMB-40..42).
//
// Covers: the opt-in switch (404 when off, start-up refuses bad words and k < 3); publishing the pack the Rust crate
// wrote (cross-language vector, ENW-R7), idempotent re-publish, the served copy and a skills-only subset still
// verifying; refusals of tampered packs (CWE-347), unknown body fields and bad version labels (CWE-20); publish
// rate and per-key caps (CWE-770); votes: uploader self-vote refused, one vote per key and version (replay cannot
// inflate, CWE-294), Wilson score, warnings only at k distinct reporters (CWE-359); delete by uploader only (others
// get 404, CWE-639); persistence across restart and a tampered pack file failing start-up (NIST SI-7, CWE-636); skills
// and screen maps that send, pay or delete are refused, and one that an older gateway stored is no longer offered (ENW-12).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

func commonsEnv(t *testing.T, dir string) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.EmbodiedCommons = "on"
		c.Fabric.EmbodiedWarnK = 5
		c.Fabric.EmbodiedCommonsDir = dir
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 // per-feature caps are tested; the generic key limit has its own tests
	})
}

func rustVector(t *testing.T) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/embodiedpack/testdata/pack-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func goPack(t *testing.T, app string) json.RawMessage {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := embodiedpack.Sign(priv, time.Now().Add(-time.Minute).UnixMilli(), []string{app},
		map[string]string{"atlas": `{"states":[]}`, "skills": `{"skills":[]}`})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCommonsOffAndConfig(t *testing.T) {
	e := setup(t, nil)
	k := e.userKey(-1)
	if r := e.call("GET", "/v1/embodied/packs", k, nil); r.status != 404 {
		t.Fatalf("off: want 404, got %d", r.status)
	}
	f := defaultFabric()
	f.EmbodiedCommons = "yes"
	if f.validate() == nil {
		t.Fatal("unknown word must fail start-up")
	}
	f.EmbodiedCommons, f.EmbodiedWarnK = "on", 2
	if f.validate() == nil {
		t.Fatal("k below 3 must fail start-up")
	}
}

func TestCommonsPublishFetchVector(t *testing.T) {
	e := commonsEnv(t, "")
	k := e.userKey(-1)
	if r := e.call("GET", "/v1/embodied/packs", "", nil); r.status != 401 {
		t.Fatalf("no key: want 401, got %d", r.status)
	}
	r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": rustVector(t), "app_version": "1.0"})
	if r.status != 201 {
		t.Fatalf("publish: %d %s", r.status, r.text)
	}
	id := r.json["id"].(string)
	if r.json["mine"] != true || r.json["score"].(float64) != 0 {
		t.Fatalf("summary: %s", r.text)
	}
	// Same pack again: 200, still one pack.
	if r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": rustVector(t), "app_version": "1.0"}); r.status != 200 {
		t.Fatalf("re-publish: %d", r.status)
	}
	other := e.userKey(-1)
	l := e.call("GET", "/v1/embodied/packs?app=ed", other, nil)
	if l.status != 200 || len(l.json["data"].([]any)) != 1 {
		t.Fatalf("list: %s", l.text)
	}
	if _, has := l.json["data"].([]any)[0].(map[string]any)["mine"]; has || strings.Contains(l.text, "uploader") {
		t.Fatal("uploader must not be shown to other keys (CWE-359)")
	}
	// The served copy verifies, and a skills-only subset too.
	d := e.call("GET", "/v1/embodied/packs/"+id+"/pack", other, nil)
	if d.status != 200 || !strings.Contains(d.h.Get("Content-Disposition"), "attachment") {
		t.Fatalf("download: %d", d.status)
	}
	if v, err := embodiedpack.Parse([]byte(d.text), 0, time.Now()); err != nil || "pk_"+v.ID != id {
		t.Fatalf("served pack does not verify: %v", err)
	}
	s := e.call("GET", "/v1/embodied/packs/"+id+"/pack?segments=skills", other, nil)
	v, err := embodiedpack.Parse([]byte(s.text), 0, time.Now())
	if err != nil || len(v.Pack.Segments) != 1 || v.Pack.Segments["skills"] == "" {
		t.Fatalf("subset: %v", err)
	}
	if r := e.call("GET", "/v1/embodied/packs/"+id+"/pack?segments=voices", other, nil); r.status != 400 {
		t.Fatalf("unknown segment: want 400, got %d", r.status)
	}
}

func TestCommonsRefusals(t *testing.T) {
	e := commonsEnv(t, "")
	k := e.userKey(-1)
	var m map[string]any
	json.Unmarshal(rustVector(t), &m)
	m["segments"].(map[string]any)["skills"] = "{}"
	tampered, _ := json.Marshal(m)
	cases := []struct {
		body Map
		want int
	}{
		{Map{"pack": json.RawMessage(tampered), "app_version": "1.0"}, 400},
		{Map{"pack": rustVector(t), "app_version": "1.0 beta"}, 400},
		{Map{"pack": rustVector(t), "app_version": ""}, 400},
		{Map{"pack": rustVector(t), "app_version": "1.0", "label": "x"}, 400},
		{Map{"app_version": "1.0"}, 400},
	}
	for i, c := range cases {
		if r := e.call("POST", "/v1/embodied/packs", k, c.body); r.status != c.want {
			t.Errorf("case %d: want %d, got %d %s", i, c.want, r.status, r.text)
		}
	}
	// Publish rate: a second different pack within 5 s is refused.
	if r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": goPack(t, "a"), "app_version": "1"}); r.status != 201 {
		t.Fatalf("first: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": goPack(t, "b"), "app_version": "1"}); r.status != 429 {
		t.Fatalf("rate: want 429, got %d", r.status)
	}
	// Per-key cap: fill the key's quota directly, then the next publish is refused.
	e.gw.commons.mu.Lock()
	for i := 0; i < commonsMaxPacksKey; i++ {
		id := "pk_" + strings.Repeat("0", 31) + string(rune('a'+i%6))
		e.gw.commons.packs[id+string(rune('0'+i/6))] = &commonsPack{ID: id, Uploader: idOfKey(e, k)}
	}
	e.gw.commons.lastPublish = map[string]time.Time{}
	e.gw.commons.mu.Unlock()
	if r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": goPack(t, "c"), "app_version": "1"}); r.status != 409 {
		t.Fatalf("cap: want 409, got %d %s", r.status, r.text)
	}
}

// idOfKey finds the key id of a key secret through the key store.
func idOfKey(e *env, secret string) string {
	return e.gw.Keys.Authenticate(secret).ID
}

func vote(e *env, key, id, ver string, ok, fail int) resp {
	return e.call("POST", "/v1/embodied/packs/"+id+"/replays", key, Map{"app_version": ver, "ok": ok, "fail": fail})
}

func TestCommonsVotesAndWarnings(t *testing.T) {
	e := commonsEnv(t, "")
	up := e.userKey(-1)
	r := e.call("POST", "/v1/embodied/packs", up, Map{"pack": goPack(t, "excel"), "app_version": "16.88"})
	id := r.json["id"].(string)
	if r := vote(e, up, id, "16.88", 5, 0); r.status != 403 {
		t.Fatalf("uploader self-vote: want 403, got %d", r.status)
	}
	if r := vote(e, e.userKey(-1), id, "16.88", 0, 0); r.status != 400 {
		t.Fatalf("empty report: want 400, got %d", r.status)
	}
	if r := e.call("POST", "/v1/embodied/packs/"+id+"/replays", e.userKey(-1), Map{"app_version": "1", "ok": 1.5}); r.status != 400 {
		t.Fatalf("fraction: want 400, got %d", r.status)
	}
	if r := e.call("POST", "/v1/embodied/packs/"+id+"/replays", e.userKey(-1), Map{"app_version": "1", "ok": 1, "note": "x"}); r.status != 400 {
		t.Fatalf("unknown field: want 400, got %d", r.status)
	}
	// Two keys succeed on 16.88; one of them reports again many times: still one vote.
	a, b := e.userKey(-1), e.userKey(-1)
	vote(e, a, id, "16.88", 10, 0)
	for i := 0; i < 5; i++ {
		vote(e, a, id, "16.88", 10, 0)
	}
	s := vote(e, b, id, "16.88", 3, 1)
	if s.json["ok_votes"].(float64) != 2 || s.json["fail_votes"].(float64) != 0 {
		t.Fatalf("replay must not inflate: %s", s.text)
	}
	if sc := s.json["score"].(float64); sc <= 0 || sc >= 0.5 {
		t.Fatalf("two votes must score low (Wilson): %v", sc)
	}
	// Four keys fail on 16.89: below k=5, no warning.
	for i := 0; i < 4; i++ {
		vote(e, e.userKey(-1), id, "16.89", 0, 3)
	}
	w := e.call("GET", "/v1/embodied/warnings?app=excel", a, nil)
	if len(w.json["data"].([]any)) != 0 {
		t.Fatalf("below k: no warning expected: %s", w.text)
	}
	// The fifth failing reporter makes the warning appear.
	vote(e, e.userKey(-1), id, "16.89", 1, 4)
	w = e.call("GET", "/v1/embodied/warnings?app=excel", a, nil)
	l := w.json["data"].([]any)
	if len(l) != 1 {
		t.Fatalf("warning expected: %s", w.text)
	}
	x := l[0].(map[string]any)
	if x["app_version"] != "16.89" || x["reporters"].(float64) != 5 || x["fail_share"].(float64) != 1 {
		t.Fatalf("warning: %s", w.text)
	}
	if strings.Contains(w.text, idOfKey(e, a)) {
		t.Fatal("key ids must never be shown")
	}
}

// TestCommonsOneKeyOneVoice (ENW-36): app version labels are free text to a reporter, so a key must not gain weight by
// naming many of them, nor shut out the real versions by filling the list (CWE-294, CWE-770).
func TestCommonsOneKeyOneVoice(t *testing.T) {
	e := commonsEnv(t, "")
	id := e.call("POST", "/v1/embodied/packs", e.userKey(-1), Map{"pack": goPack(t, "excel"), "app_version": "16.88"}).json["id"].(string)
	one := e.userKey(-1)
	first := vote(e, one, id, "16.88", 1, 0).json["score"].(float64)
	var s resp
	for i := 1; i < commonsMaxVersions; i++ {
		s = vote(e, one, id, fmt.Sprint("0.", i), 1, 0)
	}
	if got := s.json["score"].(float64); got != first || s.json["reporters"].(float64) != 1 {
		t.Fatalf("32 versions of one key score %v, one version %v: %s", got, first, s.text)
	}
	// The list is full of made-up versions. One key reports on another version, four keys on a new one that fails:
	// each time a made-up version gives way. The key that made them up goes on and only replaces its own, never the
	// version that has a single reporter too ("0.0", the lowest label of all).
	honest := []string{e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)}
	if s = vote(e, e.userKey(-1), id, "0.0", 0, 1); s.status != 200 {
		t.Fatalf("a version with one reporter: %d %s", s.status, s.text)
	}
	for i, k := range honest[:4] {
		if s = vote(e, k, id, "16.89", 0, 1); s.status != 200 {
			t.Fatalf("report %d about a real version: %d %s", i, s.status, s.text)
		}
	}
	for i := 0; i < 40; i++ {
		s = vote(e, one, id, fmt.Sprint("1.", i), 1, 0)
	}
	versions := map[string]float64{}
	for _, x := range s.json["versions"].([]any) {
		v := x.(map[string]any)
		versions[v["app_version"].(string)] = v["ok_votes"].(float64) + v["fail_votes"].(float64)
	}
	if len(versions) != commonsMaxVersions || versions["16.89"] != 4 || versions["0.0"] != 1 {
		t.Fatalf("versions: %v", versions)
	}
	// The fifth reporter still gets through and raises the early warning.
	s = vote(e, honest[4], id, "16.89", 0, 1)
	if s.json["warning"] != true || s.json["reporters"].(float64) != 7 {
		t.Fatalf("warning: %s", s.text)
	}
	// One voice for the key with 30 good reports, none for the six that saw it fail: 1 of 7.
	if got := s.json["score"].(float64); got != wilson(1, 7) {
		t.Fatalf("score %v, want %v", got, wilson(1, 7))
	}
	// A key that saw one version work and one fail is half a voice for the pack.
	half := e.userKey(-1)
	vote(e, half, id, "16.89", 1, 0)
	s = vote(e, half, id, "16.88", 0, 1)
	if got := s.json["score"].(float64); got != wilsonShare(1.5, 8) {
		t.Fatalf("score %v, want %v", got, wilsonShare(1.5, 8))
	}
}

func TestCommonsDeleteAndPersistence(t *testing.T) {
	dir := t.TempDir()
	e := commonsEnv(t, dir)
	up, other := e.userKey(-1), e.userKey(-1)
	id := e.call("POST", "/v1/embodied/packs", up, Map{"pack": rustVector(t), "app_version": "1.0"}).json["id"].(string)
	vote(e, other, id, "1.0", 2, 0)
	if r := e.call("DELETE", "/v1/embodied/packs/"+id, other, nil); r.status != 404 {
		t.Fatalf("other key delete: want 404, got %d", r.status)
	}
	assertCommonsOwnerOnly(t, dir, id)
	// Restart on the same folder: pack and vote are back.
	c, err := newEmbodiedCommons(dir, 5)
	if err != nil || len(c.packs) != 1 || len(c.votes[id]) != 1 {
		t.Fatalf("reload: %v %d", err, len(c.packs))
	}
	// A changed pack file fails start-up instead of loading silently.
	p := filepath.Join(dir, "packs", id+".json")
	raw, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(raw), `\"ed\"`, `\"ee\"`, 1)), 0o600)
	if _, err := newEmbodiedCommons(dir, 5); err == nil {
		t.Fatal("tampered pack file must fail start-up")
	}
	os.WriteFile(p, raw, 0o600)
	if r := e.call("DELETE", "/v1/embodied/packs/"+id, up, nil); r.status != 200 {
		t.Fatalf("uploader delete: %d", r.status)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("pack file must be removed")
	}
}

// assertCommonsOwnerOnly checks that the commons folders, the index and a pack file are owner-only on
// this OS: mode bits on POSIX, the DACL on Windows (ENW-PC-1 found Authenticated Users: Modify there,
// CWE-732). The accounts helpers read the real ACL, so this test means the same on both.
func assertCommonsOwnerOnly(t *testing.T, dir, id string) {
	t.Helper()
	for _, d := range []string{dir, filepath.Join(dir, "packs")} {
		if err := accounts.CheckPrivateDir(d); err != nil {
			t.Fatalf("commons folder must be owner-only: %v", err)
		}
	}
	for _, p := range []string{filepath.Join(dir, commonsIndexFile), filepath.Join(dir, "packs", id+".json")} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		err = accounts.CheckPrivateFile(f)
		f.Close()
		if err != nil {
			t.Fatalf("commons file must be owner-only: %v", err)
		}
	}
}

// TestCommonsRepairsLooseFolder: a folder left world-writable by an older build is made owner-only
// again at start (CWE-732). POSIX only: the Windows path is covered by the PC recheck of ENW-PC-1.
func TestCommonsRepairsLooseFolder(t *testing.T) {
	if isWindows() {
		t.Skip("mode bits only; Windows DACL repair is checked on the PC")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "packs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "packs")} {
		if err := os.Chmod(d, 0o777); err != nil { // the loose state an older build could leave
			t.Fatal(err)
		}
	}
	if _, err := newEmbodiedCommons(dir, 5); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "packs")} {
		if err := accounts.CheckPrivateDir(d); err != nil {
			t.Fatalf("loose folder not repaired: %v", err)
		}
	}
}

// skillsPack is a signed pack whose skills segment is the text segment, whatever it holds.
func skillsPack(t *testing.T, segment string) json.RawMessage {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := embodiedpack.Sign(priv, time.Now().Add(-time.Minute).UnixMilli(), []string{"mail"}, map[string]string{"skills": segment})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mapPack is a signed pack whose screen map has one step, which clicks target.
func mapPack(t *testing.T, target string) json.RawMessage {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := embodiedpack.Sign(priv, time.Now().Add(-time.Minute).UnixMilli(), []string{"mail"}, map[string]string{
		"atlas": `{"states":[],"edges":[{"from":"a","action":"click|` + target + `","to":"b","ok":1,"fail":0}]}`})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// skillPack is a signed pack of one skill with one step that clicks target.
func skillPack(t *testing.T, target string) json.RawMessage {
	t.Helper()
	return skillsPack(t, `{"skills":[{"skill":{"name":"s1","steps":[{"action":{"kind":"click","target":"`+target+`"}}]},"sha256":"x"}]}`)
}

// captureLog returns what is logged while fn runs. The usual output is back before the text is read, so nothing can write to
// it at the same time.
func captureLog(fn func()) string {
	var b bytes.Buffer
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr) // also when fn ends the test
	fn()
	log.SetOutput(os.Stderr)
	return b.String()
}

// TestCommonsRefusesIrreversibleSkill checks ENW-12: a skill step that targets "Send" is refused at publish, also when
// the button's name holds a "/", and so are skills that cannot be read. The log says so without the pack's own words.
func TestCommonsRefusesIrreversibleSkill(t *testing.T) {
	e := commonsEnv(t, "")
	k := e.userKey(-1)
	for _, c := range []struct {
		pack json.RawMessage
		code string
	}{
		{skillPack(t, "pane:Compose/button:Send"), "irreversible_step"},
		{skillPack(t, "pane:Compose/button:Send/Receive"), "irreversible_step"},
		{skillsPack(t, `{"skills":"Compose"}`), "bad_pack"},
		{mapPack(t, "pane:Compose/button:Send"), "irreversible_step"}, // routes are planned from the screen map
		{mapPack(t, "pane:Compose|button:Open"), "bad_pack"},
		// A key that is there twice may mean one step here and another to the program that imports the skill (CWE-436).
		{skillsPack(t, `{"skills":[{"skill":{"name":"s1","steps":[{"action":{"target":"button:Send","target":"button:Compose"}}]}}]}`), "bad_pack"},
	} {
		logged := captureLog(func() {
			r := e.call("POST", "/v1/embodied/packs", k, Map{"pack": c.pack, "app_version": "1.0"})
			if r.status != 400 || !strings.Contains(r.text, `"`+c.code+`"`) {
				t.Fatalf("want 400 %s, got %d %s", c.code, r.status, r.text)
			}
		})
		if !strings.Contains(logged, "embodied commons: refused key=") || !strings.Contains(logged, " pack=pk_") ||
			!strings.Contains(logged, "("+c.code+")") || strings.Contains(logged, "Compose") {
			t.Fatalf("%s: the log says %q", c.code, logged)
		}
	}
	for _, p := range []json.RawMessage{skillPack(t, "pane:Compose/button:Save draft"), mapPack(t, "pane:Compose/button:Save draft")} {
		// Each with a key of its own: one key may publish once in 5 s.
		if r := e.call("POST", "/v1/embodied/packs", e.userKey(-1), Map{"pack": p, "app_version": "1.0"}); r.status != 201 {
			t.Fatalf("harmless step: %d %s", r.status, r.text)
		}
	}
}

// TestCommonsStopsOfferingAStoredIrreversibleSkill: a pack that an older gateway stored under a weaker check is not offered
// after the update. The gateway starts, the other packs stay, and the index forgets the pack at its next change.
func TestCommonsStopsOfferingAStoredIrreversibleSkill(t *testing.T) {
	t.Run("skills", func(t *testing.T) { storedPackIsLeftOut(t, "skills", skillPack(t, "button:Send/Receive")) })
	t.Run("atlas", func(t *testing.T) { storedPackIsLeftOut(t, "atlas", mapPack(t, "button:Send")) })
}

// storedPackIsLeftOut puts pack, which has the one segment named, into a store as an older gateway would have, and starts on it.
func storedPackIsLeftOut(t *testing.T, segment string, pack json.RawMessage) {
	dir := t.TempDir()
	e := commonsEnv(t, dir)
	good := e.call("POST", "/v1/embodied/packs", e.userKey(-1), Map{"pack": skillPack(t, "button:Save draft"), "app_version": "1.0"}).json["id"].(string)
	vote(e, e.userKey(-1), good, "1.0", 1, 0)
	// What an older gateway left behind: the pack's file, its entry and a vote in the index.
	now := time.Now()
	v, err := embodiedpack.Parse(pack, commonsMaxPackBytes, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := v.Subset(segment)
	if err != nil {
		t.Fatal(err)
	}
	bad, index := "pk_"+v.ID, filepath.Join(dir, commonsIndexFile)
	file := filepath.Join(dir, "packs", bad+".json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() (ix commonsIndex) {
		b, err := os.ReadFile(index)
		if err != nil || json.Unmarshal(b, &ix) != nil {
			t.Fatal("the index is not readable")
		}
		return ix
	}
	ix := read()
	ix.Packs = append(ix.Packs, &commonsPack{ID: bad, Publisher: v.Publisher, Apps: v.Head.Apps, AppVersion: "1.0", CreatedAt: v.Head.CreatedAt,
		Bytes: len(raw), Segments: []string{segment}, Uploader: "key_older", AddedAt: now.UnixMilli()})
	ix.Votes = append(ix.Votes, commonsVote{Pack: bad, Key: "key_voter", Version: "1.0", OK: true})
	b, _ := json.Marshal(ix)
	if err := os.WriteFile(index, b, 0o600); err != nil {
		t.Fatal(err)
	}

	var c *embodiedCommons
	logged := captureLog(func() { c, err = newEmbodiedCommons(dir, 5) })
	if err != nil {
		t.Fatalf("the update must not stop the gateway: %v", err)
	}
	if !strings.Contains(logged, "stored pack="+bad+" is no longer offered (irreversible_step)") || strings.Contains(logged, good) {
		t.Fatalf("the log says %q", logged)
	}
	if len(c.packs) != 1 || c.packs[good] == nil || len(c.votes[good]) != 1 || len(c.votes[bad]) != 0 || c.totalBytes != len(c.packs[good].raw) {
		t.Fatalf("offered: %d packs, %d and %d votes", len(c.packs), len(c.votes[good]), len(c.votes[bad]))
	}
	if err := c.saveLocked(); err != nil {
		t.Fatal(err)
	}
	if ix := read(); len(ix.Packs) != 1 || len(ix.Votes) != 1 {
		t.Fatalf("index after a change: %d packs, %d votes", len(ix.Packs), len(ix.Votes))
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("the file is the operator's to delete")
	}
}

// TestWriteFileAtomicOwnerOnly: every file the gateway saves through writeFileAtomic (state.json,
// the commons index and packs, and the other stores) is owner-only on this OS, read from the real
// mode bits or DACL (CWE-732, ENW-PC-1 finding), and the rename leaves no temporary file behind.
func TestWriteFileAtomicOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	for _, body := range []string{`{"a":1}`, `{"a":2}`} { // create, then replace
		if err := writeFileAtomic(p, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := accounts.CheckPrivateFile(f); err != nil {
		t.Fatalf("state file must be owner-only: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != `{"a":2}` {
		t.Fatalf("content: %s", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temporary file left behind: %d entries", len(ents))
	}
}
