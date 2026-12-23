// skills_test.go -- tests of the ENW-29 skill intent tags (skills.go) against the vector shared with NXDB and
// nexus-embodb: testdata/nxdb-intent-pack-vectors.json, written by nexus-database crates/nxdb/tests/body_pack.rs
// (`enw29_intent_tag_in_packs`, file tests/data/enw29-intent-pack-vectors.json there). Copy it again when it changes.
//
// Covers: the Go reader computes the same skill digests as the Rust writer, tagged and untagged; the tagged skill
// of the vector pack is found and the untagged one is left alone; a tag that was changed, added or removed breaks
// the digest (CWE-345); a word off the menu is refused even with a matching digest (CWE-20); unknown, repeated or
// missing fields, a wrong kind, no steps, too many steps and a bad name are refused as NXDB's importer does
// (CWE-436); a skill for an app the head does not declare is not counted; unreadable segments fail closed.
package embodiedpack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type intentVectors struct {
	Publisher string                     `json:"publisher"`
	Intents   map[string]*string         `json:"intents"`
	Exports   map[string]json.RawMessage `json:"exports"`
	Pack      json.RawMessage            `json:"pack"`
}

func intentVec(t testing.TB) intentVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/nxdb-intent-pack-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v intentVectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Exports) != 2 || len(v.Intents) != 2 {
		t.Fatalf("intent vectors: %v", err)
	}
	return v
}

// genericCanonical is a second, independent writer of the digest input: encoding/json sorts map keys, and with
// HTML escaping off it writes ASCII strings exactly as serde_json does. The tests use it to re-sign changed skills,
// and it cross-checks the hand-written writer in skills.go.
func genericCanonical(t testing.TB, v any) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// resigned returns the export with its skill changed by f and the sha256 recomputed over the changed content, as a
// publisher who controls the pack could do.
func resigned(t testing.TB, export json.RawMessage, f func(skill map[string]any)) json.RawMessage {
	t.Helper()
	var e struct {
		Skill map[string]any `json:"skill"`
	}
	if err := json.Unmarshal(export, &e); err != nil {
		t.Fatal(err)
	}
	f(e.Skill)
	sum := sha256.Sum256([]byte(genericCanonical(t, e.Skill)))
	out, err := json.Marshal(map[string]any{"sha256": hex.EncodeToString(sum[:]), "skill": e.Skill})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// changed returns the export with its skill changed by f and the sha256 left as it was.
func changed(t testing.TB, export json.RawMessage, f func(skill map[string]any)) json.RawMessage {
	t.Helper()
	var e map[string]any
	if err := json.Unmarshal(export, &e); err != nil {
		t.Fatal(err)
	}
	f(e["skill"].(map[string]any))
	out, _ := json.Marshal(e)
	return out
}

func TestIntentVectorExportsVerify(t *testing.T) {
	v := intentVec(t)
	for name, want := range v.Intents {
		tag, err := VerifySkillExport(v.Exports[name])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		wantIntent := ""
		if want != nil {
			wantIntent = *want
		}
		if tag.Name != name || tag.App != "ed" || tag.Intent != wantIntent {
			t.Fatalf("%s: got %+v, want intent %q", name, tag, wantIntent)
		}
		// The independent writer gives the same digest as the Rust writer for the untouched skill.
		if got := resigned(t, v.Exports[name], func(map[string]any) {}); !bytes.Contains(got, []byte(`"sha256":"`+sha(t, v.Exports[name])+`"`)) {
			t.Fatalf("%s: the test's own canonical writer disagrees with the vector", name)
		}
	}
	// An untagged export has no intent key at all: older readers keep working.
	if bytes.Contains(v.Exports["open-save"], []byte(`"intent"`)) {
		t.Fatal("the untagged export must not carry an intent key")
	}
}

func sha(t testing.TB, export json.RawMessage) string {
	t.Helper()
	var e struct {
		SHA string `json:"sha256"`
	}
	if err := json.Unmarshal(export, &e); err != nil || len(e.SHA) != 64 {
		t.Fatalf("export digest: %v", err)
	}
	return e.SHA
}

func TestIntentVectorPack(t *testing.T) {
	v := intentVec(t)
	p, err := Parse(v.Pack, 1<<20, now)
	if err != nil {
		t.Fatalf("the vector pack must verify: %v", err)
	}
	if p.Pack.PublicKey != v.Publisher {
		t.Fatalf("publisher %s, vector says %s", p.Pack.PublicKey, v.Publisher)
	}
	seg := p.Pack.Segments["skills"]
	tags, refused, err := TaggedSkills(seg, p.Head.Apps)
	if err != nil || refused != 0 || len(tags) != 1 || tags[0] != (SkillTag{Name: "save-as", App: "ed", Intent: "create_file"}) {
		t.Fatalf("tags=%+v refused=%d err=%v", tags, refused, err)
	}
	// The same skill in a pack whose head declares another app is not counted (an importer skips it too).
	if tags, refused, err := TaggedSkills(seg, []string{"other"}); err != nil || len(tags) != 0 || refused != 1 {
		t.Fatalf("undeclared app: tags=%+v refused=%d err=%v", tags, refused, err)
	}
	// The pack still passes the ENW-12 check and the older readers.
	if bad, err := IrreversibleSkills(seg); err != nil || len(bad) != 0 {
		t.Fatalf("irreversible check: %v %v", bad, err)
	}
}

// repeatKey writes the tagged skill's intent twice with the same value. The digest input is unchanged, so only
// the repeated-key rule can refuse it.
func repeatKey(t testing.TB, export json.RawMessage) json.RawMessage {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, export); err != nil {
		t.Fatal(err)
	}
	const tag = `"intent":"create_file"`
	if strings.Count(buf.String(), tag) != 1 {
		t.Fatal("the vector's tagged export must hold its intent once")
	}
	return json.RawMessage(strings.Replace(buf.String(), tag, tag+","+tag, 1))
}

func TestSkillTagTamper(t *testing.T) {
	v := intentVec(t)
	tagged, plain := v.Exports["save-as"], v.Exports["open-save"]
	manySteps := func(n int) func(map[string]any) {
		return func(s map[string]any) {
			one := s["steps"].([]any)[0]
			var l []any
			for i := 0; i < n; i++ {
				l = append(l, one)
			}
			s["steps"] = l
		}
	}
	cases := []struct {
		name string
		raw  json.RawMessage
		want error
	}{
		// SECURITY: the tag is signed content (CWE-345).
		{"intent changed", changed(t, tagged, func(s map[string]any) { s["intent"] = "read" }), ErrSkillDigest},
		{"intent removed", changed(t, tagged, func(s map[string]any) { delete(s, "intent") }), ErrSkillDigest},
		{"intent added", changed(t, plain, func(s map[string]any) { s["intent"] = "print" }), ErrSkillDigest},
		{"step changed", changed(t, tagged, func(s map[string]any) {
			s["steps"].([]any)[0].(map[string]any)["action"].(map[string]any)["target"] = "button:Other"
		}), ErrSkillDigest},
		// SECURITY: allow-list (CWE-20). These are re-signed, so only the rule itself can refuse them.
		{"intent off the menu", resigned(t, tagged, func(s map[string]any) { s["intent"] = "pay" }), ErrIntent},
		{"intent in upper case", resigned(t, tagged, func(s map[string]any) { s["intent"] = "Print" }), ErrIntent},
		{"intent empty", resigned(t, tagged, func(s map[string]any) { s["intent"] = "" }), ErrIntent},
		{"intent not a string", resigned(t, tagged, func(s map[string]any) { s["intent"] = 7 }), ErrSkills},
		{"unknown field", resigned(t, tagged, func(s map[string]any) { s["note"] = "x" }), ErrSkills},
		{"name null", resigned(t, tagged, func(s map[string]any) { s["name"] = nil }), ErrSkills},
		{"name missing", resigned(t, tagged, func(s map[string]any) { delete(s, "name") }), ErrSkills},
		{"bad name", resigned(t, tagged, func(s map[string]any) { s["name"] = "a b" }), ErrSkills},
		{"wrong kind", resigned(t, tagged, func(s map[string]any) { s["kind"] = "nexus-embodb-skill-v9" }), ErrSkills},
		{"no steps", resigned(t, tagged, func(s map[string]any) { s["steps"] = []any{} }), ErrSkills},
		{"steps null", resigned(t, tagged, func(s map[string]any) { s["steps"] = nil }), ErrSkills},
		{"65 steps", resigned(t, tagged, manySteps(65)), ErrSkills},
		{"a null parameter", resigned(t, tagged, func(s map[string]any) { s["params"] = []any{nil} }), ErrSkills},
		{"step without action", resigned(t, tagged, func(s map[string]any) {
			delete(s["steps"].([]any)[0].(map[string]any), "action")
		}), ErrSkills},
		{"unknown field in a step", resigned(t, tagged, func(s map[string]any) {
			s["steps"].([]any)[0].(map[string]any)["wait_ms"] = 5
		}), ErrSkills},
		{"repeated key", repeatKey(t, tagged), ErrSkills},
		{"lone surrogate", resigned(t, tagged, func(s map[string]any) { s["goal_state"] = "x\ufffd" }), ErrSkills},
		{"not an export", json.RawMessage(`{"skill":7,"sha256":"00"}`), ErrSkills},
		{"no digest", json.RawMessage(`{"skill":{}}`), ErrSkills},
		{"not json", json.RawMessage(`{`), ErrSkills},
	}
	for _, c := range cases {
		if !json.Valid(c.raw) && c.name != "not json" {
			t.Fatalf("%s: the test case itself is not JSON", c.name)
		}
		if _, err := VerifySkillExport(c.raw); !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// 64 steps is the bound and passes; action fields are strict just like Rust.
	if _, err := VerifySkillExport(resigned(t, tagged, manySteps(64))); err != nil {
		t.Fatalf("64 steps: %v", err)
	}
	extra := changed(t, tagged, func(s map[string]any) {
		s["steps"].([]any)[0].(map[string]any)["action"].(map[string]any)["hint"] = "x"
	})
	if _, err := VerifySkillExport(extra); !errors.Is(err, ErrSkills) {
		t.Fatalf("unknown action field must be refused, got %v", err)
	}
	actionArray := changed(t, tagged, func(s map[string]any) {
		s["steps"].([]any)[0].(map[string]any)["action"] = []any{"click", "button:Save"}
	})
	if _, err := VerifySkillExport(actionArray); !errors.Is(err, ErrSkills) {
		t.Fatalf("action array must be refused, got %v", err)
	}
	targetNull := changed(t, tagged, func(s map[string]any) {
		s["steps"].([]any)[0].(map[string]any)["action"].(map[string]any)["target"] = nil
	})
	if _, err := VerifySkillExport(targetNull); !errors.Is(err, ErrSkills) {
		t.Fatalf("null action target must be refused, got %v", err)
	}
}

func TestCrossLanguageSkillBodyShapeVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/embodied-pack-cross-language-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name  string `json:"name"`
			Body  string `json:"body"`
			Valid bool   `json:"valid"`
		} `json:"skill_body_cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, tc := range vectors.Cases {
		var body skillBody
		dec := json.NewDecoder(strings.NewReader(tc.Body))
		dec.DisallowUnknownFields()
		err := dec.Decode(&body)
		if err == nil && !body.complete() {
			err = ErrSkills
		}
		if (err == nil) != tc.Valid {
			t.Errorf("%s: expected valid=%v, got err=%v", tc.Name, tc.Valid, err)
		}
	}
}

func TestTaggedSkillsSegments(t *testing.T) {
	v := intentVec(t)
	seg := func(exports ...json.RawMessage) string {
		b, _ := json.Marshal(map[string]any{"skills": exports})
		return string(b)
	}
	apps := []string{"ed"}
	// A tagged skill that fails a check is left out and counted; the good one beside it still counts.
	bad := changed(t, v.Exports["save-as"], func(s map[string]any) { s["intent"] = "read" })
	tags, refused, err := TaggedSkills(seg(bad, v.Exports["save-as"], v.Exports["open-save"]), apps)
	if err != nil || refused != 1 || len(tags) != 1 || tags[0].Intent != "create_file" {
		t.Fatalf("tags=%+v refused=%d err=%v", tags, refused, err)
	}
	// Older shapes without tags are not looked at: no error, nothing counted.
	for _, old := range []string{`{}`, `{"skills":null}`, `{"skills":[]}`, `{"skills":[{"skill":{"name":"x","steps":[]}}]}`,
		`{"skills":[{"skill":{"intent":null}}]}`, `{"skills":[7]}`} {
		if tags, refused, err := TaggedSkills(old, apps); err != nil || len(tags) != 0 || refused != 0 {
			t.Fatalf("%s: tags=%+v refused=%d err=%v", old, tags, refused, err)
		}
	}
	// A tag on something that is not an export counts as refused, never as a tag.
	if tags, refused, err := TaggedSkills(`{"skills":[{"skill":{"intent":"print"}}]}`, apps); err != nil || len(tags) != 0 || refused != 1 {
		t.Fatalf("bare tag: tags=%+v refused=%d err=%v", tags, refused, err)
	}
	// Fail closed on an unreadable segment and on more skills than are ever read (CWE-400).
	many := `{"skills":[` + strings.TrimSuffix(strings.Repeat("{},", maxSkillsRead+1), ",") + `]}`
	for _, s := range []string{"not json", `{"skills":7}`, many} {
		if _, _, err := TaggedSkills(s, apps); !errors.Is(err, ErrSkills) {
			t.Fatalf("%.30s: want ErrSkills, got %v", s, err)
		}
	}
	// Sorted by app, intent, name.
	second := resigned(t, v.Exports["save-as"], func(s map[string]any) { s["name"] = "a-first"; s["intent"] = "click" })
	tags, _, _ = TaggedSkills(seg(v.Exports["save-as"], second), apps)
	if len(tags) != 2 || tags[0].Intent != "click" || tags[1].Intent != "create_file" {
		t.Fatalf("order: %+v", tags)
	}
}

// FuzzVerifySkillExport: an export from anyone never panics, and whatever verifies carries a menu word or no tag.
func FuzzVerifySkillExport(f *testing.F) {
	v := intentVec(f)
	for _, e := range v.Exports {
		f.Add([]byte(e))
	}
	f.Add([]byte(`{"sha256":"","skill":{"steps":[{"action":null}],"params":[null]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		tag, err := VerifySkillExport(raw)
		if err == nil && tag.Intent != "" && indexOf([]string{"navigate", "read", "click", "type_handle", "select", "scroll",
			"edit_document", "create_file", "move_file", "rename_file", "print", "capture", "move_robot", "wait"}, tag.Intent) < 0 {
			t.Fatalf("verified an intent off the menu: %q", tag.Intent)
		}
		_, _, _ = TaggedSkills(`{"skills":[`+string(raw)+`]}`, []string{"ed"})
	})
}
