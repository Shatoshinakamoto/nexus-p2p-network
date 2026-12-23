// skills.go -- ENW-29 skill intent tags: which skills of a pack say what they do, checked the way an importer
// checks them (row ENW-29 of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-commons.md).
//
// A skill in a pack's skills segment is an export `{"sha256": <hex>, "skill": {...}}` (format
// nexus-embodb-skill-v1, written by nexus-embodb and by NXDB's body_skills.rs). Since 2026-12-22 the skill may carry
// `"intent"`: one word of the remote-hands menu (embodiedscope.Intents) that says what the whole skill does, for
// example create_file. The word sits inside the skill's own digest when present, so a pack without tags verifies
// exactly as before and a tag cannot be added or changed without breaking the digest.
//
// TaggedSkills answers "which (app, intent) pairs does this pack really carry?". A gateway uses it for the gap
// bounty board (a pack can only close a "cannot do <intent> in <app>" gap when it carries such a skill) and to show
// a pack's intents in listings.
//
// Inputs / trust boundary: the skills segment text is untrusted. It already passed Parse, so its bytes are the ones
// the publisher signed, but the publisher may be anyone. Output: names, apps and menu words only.
//
// Security controls:
//   - a tag is used only when the skill passes the checks NXDB's importer applies to an export (body_skills.rs
//     parse_import): exact fields, no repeated keys, SHA-256 over the canonical content (CWE-345), kind, name
//     pattern, 1 to 64 steps, at most 16 parameters, intent on the menu (allow-list, CWE-20). A skill an importer
//     would skip is never counted, so a pack cannot claim an intent with a skill nobody can import;
//   - the skill's app must be one the pack's signed head declares (same importer rule);
//   - fail closed: an unreadable segment is an error; a tagged skill that fails any check is left out and counted in
//     `refused` (CWE-636);
//   - bounded work: at most 4,096 skills are read; the segment size is already capped by Parse (CWE-400).
//
// Known limit: this checks that the tag is authentic and the export is well formed, not that the route works.
// Whether a skill works on an app version is what replay votes say.
//
// Dependencies: Go standard library; embodiedscope (same module) for the intent menu, the single source of truth.
package embodiedpack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

// SkillExportKind is the kind word of an exported skill.
const SkillExportKind = "nexus-embodb-skill-v1"

const (
	maxSkillsRead  = 4096 // skills read from one segment (as irreversible.go and NXDB)
	maxSkillSteps  = 64   // NXDB body_skills.rs MAX_STEPS
	maxSkillParams = 16   // NXDB body_skills.rs MAX_PARAMS
)

// ErrSkillDigest is returned by VerifySkillExport when the skill's sha256 is not the digest of its content.
var ErrSkillDigest = errors.New("digest_mismatch")

// ErrIntent is returned by VerifySkillExport for an intent that is not on the embodiedscope menu.
var ErrIntent = errors.New("bad_intent")

// skillNameRe is NXDB's check_name: 1 to 64 of A-Z a-z 0-9 . _ -
var skillNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// SkillTag is one skill whose intent tag verified.
type SkillTag struct {
	Name   string `json:"name"`
	App    string `json:"app"`
	Intent string `json:"intent"`
}

// skillAction is a step's action. Unknown keys and non-object encodings are refused to match the Rust importer.
type skillAction struct {
	Kind   *string `json:"kind"`
	Target string  `json:"target"`
}

// UnmarshalJSON applies the same strict object shape as serde: unknown keys,
// arrays, null targets, wrong types and trailing values are not accepted.
func (a *skillAction) UnmarshalJSON(b []byte) error {
	var v struct {
		Kind   *string         `json:"kind"`
		Target json.RawMessage `json:"target"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple action JSON values")
		}
		return err
	}
	a.Kind = v.Kind
	if len(v.Target) > 0 {
		if bytes.Equal(bytes.TrimSpace(v.Target), []byte("null")) {
			return errors.New("action target must be a string")
		}
		if err := json.Unmarshal(v.Target, &a.Target); err != nil {
			return err
		}
	}
	return nil
}

type skillStep struct {
	ExpectFrom *string      `json:"expect_from"`
	Action     *skillAction `json:"action"`
	ExpectTo   *string      `json:"expect_to"`
	Param      *string      `json:"param"`
}

// skillBody mirrors the `Body` struct of NXDB's parse_import. Pointers tell "missing or null" from "empty":
// serde refuses null for a String, encoding/json would silently read it as "".
type skillBody struct {
	Kind       *string      `json:"kind"`
	Name       *string      `json:"name"`
	App        *string      `json:"app"`
	StartState *string      `json:"start_state"`
	GoalState  *string      `json:"goal_state"`
	Steps      *[]skillStep `json:"steps"`
	Params     *[]*string   `json:"params"`
	Intent     *string      `json:"intent"`
}

// canonical writes the digest input: compact JSON with every object's keys sorted and strings written as
// serde_json writes them (NXDB body_skills.rs `canonical`). The intent is part of it only when present.
func (b *skillBody) canonical() string {
	var sb strings.Builder
	sb.WriteString(`{"app":` + rustString(*b.App) + `,"goal_state":` + rustString(*b.GoalState))
	if b.Intent != nil {
		sb.WriteString(`,"intent":` + rustString(*b.Intent))
	}
	sb.WriteString(`,"kind":` + rustString(*b.Kind) + `,"name":` + rustString(*b.Name) + `,"params":[`)
	for i, p := range *b.Params {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(rustString(*p))
	}
	sb.WriteString(`],"start_state":` + rustString(*b.StartState) + `,"steps":[`)
	for i, s := range *b.Steps {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"action":{"kind":` + rustString(*s.Action.Kind) + `,"target":` + rustString(s.Action.Target) +
			`},"expect_from":` + rustString(*s.ExpectFrom) + `,"expect_to":` + rustString(*s.ExpectTo) + `,"param":`)
		if s.Param == nil {
			sb.WriteString("null")
		} else {
			sb.WriteString(rustString(*s.Param))
		}
		sb.WriteByte('}')
	}
	sb.WriteString(`]}`)
	return sb.String()
}

// complete reports whether every field serde requires is there (not missing, not null).
func (b *skillBody) complete() bool {
	if b.Kind == nil || b.Name == nil || b.App == nil || b.StartState == nil || b.GoalState == nil || b.Steps == nil || b.Params == nil {
		return false
	}
	for _, p := range *b.Params {
		if p == nil {
			return false
		}
	}
	for _, s := range *b.Steps {
		if s.ExpectFrom == nil || s.ExpectTo == nil || s.Action == nil || s.Action.Kind == nil {
			return false
		}
	}
	return true
}

// VerifySkillExport checks one exported skill `{"sha256", "skill"}` the way NXDB's importer does and returns its
// name, app and intent ("" when the skill has no tag).
//
// Errors, in the importer's order: ErrSkills for a shape that is not an export (unknown or repeated key, missing
// field, wrong type, wrong kind, no steps, bad name, more than 64 steps or 16 parameters); ErrSkillDigest when the
// sha256 is not the digest of the canonical content; ErrIntent for an intent that is not on the menu.
//
// Security: the digest is computed over the re-written typed content, never over the bytes as sent, so key order,
// spacing cannot change the digest, while unknown extras are refused before canonicalization (CWE-345, CWE-436).
func VerifySkillExport(raw json.RawMessage) (SkillTag, error) {
	// SECURITY: repeated keys and keys with an upper-case letter are refused first; encoding/json would take the
	// last duplicate and match keys without regard to case, serde does neither (CWE-436 interpretation conflict).
	if strictKeys(string(raw)) != nil {
		return SkillTag{}, ErrSkills
	}
	var exp struct {
		SHA   *string          `json:"sha256"`
		Skill *json.RawMessage `json:"skill"`
	}
	if err := json.Unmarshal(raw, &exp); err != nil || exp.SHA == nil || exp.Skill == nil {
		return SkillTag{}, ErrSkills
	}
	var b skillBody
	dec := json.NewDecoder(strings.NewReader(string(*exp.Skill)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || !b.complete() {
		return SkillTag{}, ErrSkills
	}
	canon := b.canonical()
	// SECURITY: encoding/json turns a broken escape (a lone surrogate) into U+FFFD where serde refuses the text.
	// Such a skill can never be imported, so it is not an export here either.
	if strings.ContainsRune(canon, utf8.RuneError) {
		return SkillTag{}, ErrSkills
	}
	sum := sha256.Sum256([]byte(canon))
	if hex.EncodeToString(sum[:]) != *exp.SHA {
		return SkillTag{}, ErrSkillDigest
	}
	if *b.Kind != SkillExportKind || len(*b.Steps) == 0 || !skillNameRe.MatchString(*b.Name) {
		return SkillTag{}, ErrSkills
	}
	t := SkillTag{Name: *b.Name, App: *b.App}
	if b.Intent != nil {
		// SECURITY: allow-list from the one menu remote hands use; there is no pay, send, publish, delete or
		// credential word on it (ENW-12, CWE-20).
		if indexOf(embodiedscope.Intents, *b.Intent) < 0 {
			return SkillTag{}, ErrIntent
		}
		t.Intent = *b.Intent
	}
	if len(*b.Steps) > maxSkillSteps || len(*b.Params) > maxSkillParams {
		return SkillTag{}, ErrSkills
	}
	return t, nil
}

// TaggedSkills returns the skills of a skills segment that carry a verified intent tag, sorted by app, intent and
// name. apps is the list of apps the pack's signed head declares; a skill for another app is not counted (an
// importer skips it too). refused is the number of skills that carry an `intent` key but failed a check.
//
// Skills without a tag are not looked at: older packs behave exactly as before. The error is ErrSkills for a
// segment that is not readable or holds more than 4,096 skills.
func TaggedSkills(segment string, apps []string) (tags []SkillTag, refused int, err error) {
	var seg struct {
		Skills []json.RawMessage `json:"skills"`
	}
	if err := json.Unmarshal([]byte(segment), &seg); err != nil || len(seg.Skills) > maxSkillsRead {
		return nil, 0, ErrSkills
	}
	for _, raw := range seg.Skills {
		// A cheap look first: only skills that carry a non-null intent are verified.
		var peek struct {
			Skill struct {
				Intent json.RawMessage `json:"intent"`
			} `json:"skill"`
		}
		if json.Unmarshal(raw, &peek) != nil || len(peek.Skill.Intent) == 0 || string(peek.Skill.Intent) == "null" {
			continue
		}
		t, err := VerifySkillExport(raw)
		if err != nil || t.Intent == "" || indexOf(apps, t.App) < 0 {
			refused++
			continue
		}
		tags = append(tags, t)
	}
	sort.Slice(tags, func(i, j int) bool {
		a, b := tags[i], tags[j]
		if a.App != b.App {
			return a.App < b.App
		}
		if a.Intent != b.Intent {
			return a.Intent < b.Intent
		}
		return a.Name < b.Name
	})
	return tags, refused, nil
}
