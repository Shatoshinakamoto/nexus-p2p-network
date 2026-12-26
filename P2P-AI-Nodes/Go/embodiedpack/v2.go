// v2.go -- format nexus-embodb-pack-v2 additions (rows ENW-11 app fingerprints, EMB-45 errand recipes, ENW-14 sound
// and vocal gestures with signed consent; docs/roadmap/EMBODIED-NETWORK-PLAN.md). Mirrors nexus-engine
// crates/nexus-embodb/src/pack_v2.rs and voice.rs; testdata/pack-v2-vector.json (written by the Rust crate) pins
// the bytes.
//
// Parse already checks the head (app_fps) and segment integrity. CheckContent additionally reads the v2 segment
// texts, because the commons serves them to strangers:
//   - recipes: names and document kinds from a strict grammar, at most 200 steps, `needs` within `doc_kinds`,
//     contributors >= 1, and a value guard on titles and step text (no `@`, no run of 6+ digits, only
//     well-formed `{vault:name}` handles) so no personal value is published (CWE-200, CWE-359; a heuristic guard);
//   - sounds and vocal: bounded labels/masks and the renderer's exact parameter ranges (refused, not clamped);
//   - consent: an item marked voice_derived must carry the speaker's Ed25519-signed nexus-voice-consent-v1 record
//     that lists the use "share" and has not expired; an item that is not voice-derived must carry none (NIST AC-3,
//     EMB-47). The signed bytes are serde_json's output for the record (keys sorted, serde string escaping).
//
// Security controls: strict decoding (unknown fields refused, keys case-sensitive, duplicate keys refused, like
// serde deny_unknown_fields; CWE-20, CWE-436); bounded lists (2,000 items, CWE-400); every check fails closed.
//
// Dependencies: Go standard library only.
package embodiedpack

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// AppFP is one app version fingerprint in a v2 head (ENW-11).
type AppFP struct {
	App          string `json:"app"`
	VersionLabel string `json:"version_label"`
	// Kind is "sha256-main-binary" (Value = 64 lower-case hex) or "package-id" (Value = [A-Za-z0-9._+-]{1,128}).
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Content errors (fixed words, CWE-209).
var (
	ErrNeedsConsent   = errors.New("needs_consent")
	ErrConsentShare   = errors.New("consent_not_share")
	ErrConsentExpired = errors.New("consent_expired")
	ErrConsentSig     = errors.New("bad_signature")
	ErrRecipeValues   = errors.New("recipe_has_values_or_bad_step")
)

const (
	maxItems      = 2000
	maxSteps      = 200
	maxMaskFrames = 160
	maxHandles    = 64
	consentKind   = "nexus-voice-consent-v1"
)

var (
	pkgIDRe     = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
	voiceIDRe   = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	consentUses = []string{"speech", "singing", "measure", "share"}
)

// printable mirrors the Rust store::printable: non-empty, at most max bytes, no control characters.
func printable(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ident mirrors pack_v2.rs ident: [a-z0-9_.-]{1,max}.
func ident(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= 'a' && b <= 'z') && !(b >= '0' && b <= '9') && b != '_' && b != '-' && b != '.' {
			return false
		}
	}
	return true
}

func checkAppFPs(apps []string, fps []AppFP) error {
	seen := map[string]bool{}
	for _, f := range fps {
		ok := false
		switch f.Kind {
		case "sha256-main-binary":
			ok = hex64.MatchString(f.Value)
		case "package-id":
			ok = pkgIDRe.MatchString(f.Value)
		}
		if !ok || indexOf(apps, f.App) < 0 || !printable(f.VersionLabel, 64) || seen[f.App] {
			return ErrBad
		}
		seen[f.App] = true
	}
	return nil
}

// vaultName mirrors vault.rs valid_name.
func vaultName(n string) bool {
	if n == "" || len(n) > 96 {
		return false
	}
	for _, seg := range strings.Split(n, ".") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			if !(b >= 'a' && b <= 'z') && !(b >= '0' && b <= '9') && b != '_' && b != '-' {
				return false
			}
		}
	}
	return true
}

// NoValues mirrors pack_v2.rs no_values: true when text looks free of personal values.
//
// Security: refuses `@` and runs of 6+ digits (spaces, dots, slashes and dashes do not break a run); vault handles
// must be well-formed and are ignored by the digit check (CWE-359). A heuristic guard, documented as such.
func NoValues(text string) bool {
	if !printable(text, 256) || strings.Contains(text, "@") {
		return false
	}
	if strings.Count(text, "vault:") != strings.Count(text, "{vault:") {
		return false
	}
	var out strings.Builder
	rest, n := text, 0
	for {
		i := strings.Index(rest, "{vault:")
		if i < 0 {
			break
		}
		after := rest[i+7:]
		end := strings.IndexByte(after, '}')
		if end < 0 || !vaultName(after[:end]) {
			return false
		}
		if n++; n > maxHandles {
			return false
		}
		out.WriteString(rest[:i])
		rest = after[end+1:]
	}
	out.WriteString(rest)
	run := 0
	for _, c := range out.String() {
		switch {
		case c >= '0' && c <= '9':
			if run++; run >= 6 {
				return false
			}
		case c == ' ' || c == '-' || c == '.' || c == '/':
		default:
			run = 0
		}
	}
	return true
}

// Consent is a speaker's consent record (voice.rs Consent).
type Consent struct {
	Kind      string   `json:"kind"`
	VoiceID   string   `json:"voice_id"`
	Speaker   string   `json:"speaker"`
	GrantedTo string   `json:"granted_to"`
	Uses      []string `json:"uses"`
	ExpiresMS int64    `json:"expires_ms"`
	PublicKey string   `json:"public_key"`
}

// SignedConsent is a consent with the speaker's signature.
type SignedConsent struct {
	Consent   Consent `json:"consent"`
	Signature string  `json:"signature"`
}

// rustString writes a JSON string the way serde_json does: only `"`, `\` and control characters below 0x20 are
// escaped (\b \f \n \r \t or \u00XX); everything else, including <, >, & and U+2028, is written as is.
func rustString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// SigningBytes are the bytes the speaker signed: serde_json `json!` of the record, keys sorted.
func (c Consent) SigningBytes() []byte {
	uses := make([]string, len(c.Uses))
	for i, u := range c.Uses {
		uses[i] = rustString(u)
	}
	return []byte(`{"expires_ms":` + strconv.FormatInt(c.ExpiresMS, 10) + `,"granted_to":` + rustString(c.GrantedTo) +
		`,"kind":` + rustString(c.Kind) + `,"public_key":` + rustString(c.PublicKey) + `,"speaker":` + rustString(c.Speaker) +
		`,"uses":[` + strings.Join(uses, ",") + `],"voice_id":` + rustString(c.VoiceID) + `}`)
}

// Verify mirrors voice.rs Consent::check: fields, expiry, then the speaker's signature.
func (c Consent) Verify(sigHex string, now time.Time) error {
	if c.Kind != consentKind || !voiceIDRe.MatchString(c.VoiceID) || len(c.Speaker) > 128 || len(c.GrantedTo) > 128 || len(c.Uses) == 0 {
		return ErrBad
	}
	for _, u := range c.Uses {
		if indexOf(consentUses, u) < 0 {
			return ErrBad
		}
	}
	if c.ExpiresMS <= now.UnixMilli() {
		return ErrConsentExpired
	}
	pk, err1 := hex.DecodeString(c.PublicKey)
	sig, err2 := hex.DecodeString(sigHex)
	if err1 != nil {
		return ErrBad
	}
	if err2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return ErrConsentSig
	}
	// SECURITY: the speaker's own key must have signed exactly these terms (NIST AC-3, SI-7, CWE-347).
	if !ed25519.Verify(ed25519.PublicKey(pk), c.SigningBytes(), sig) {
		return ErrConsentSig
	}
	return nil
}

func checkConsent(voiceDerived bool, c *SignedConsent, now time.Time) error {
	switch {
	case !voiceDerived && c == nil:
		return nil
	case !voiceDerived:
		return ErrBad
	case c == nil:
		return ErrNeedsConsent
	}
	if err := c.Consent.Verify(c.Signature, now); err != nil {
		return err
	}
	if indexOf(c.Consent.Uses, "share") < 0 {
		return ErrConsentShare
	}
	return nil
}

// RecipeStep, Recipe and RecipesSegment are the EMB-45 recipes segment.
type RecipeStep struct {
	Text       string   `json:"text"`
	Needs      []string `json:"needs"`
	Checkpoint bool     `json:"checkpoint"`
}

type Recipe struct {
	Name         string       `json:"name"`
	Title        string       `json:"title"`
	App          *string      `json:"app,omitempty"`
	DocKinds     []string     `json:"doc_kinds"`
	Steps        []RecipeStep `json:"steps"`
	Contributors uint32       `json:"contributors"`
}

type RecipesSegment struct {
	Recipes []Recipe `json:"recipes"`
}

// SoundItem and SoundsSegment are the ENW-14 sounds segment.
type SoundItem struct {
	Label        string         `json:"label"`
	Masks        []uint32       `json:"masks"`
	VoiceDerived bool           `json:"voice_derived"`
	Consent      *SignedConsent `json:"consent,omitempty"`
}

type SoundsSegment struct {
	Events []SoundItem `json:"events"`
}

// GestureProgram, VocalItem and VocalSegment are the ENW-14 vocal segment.
type GestureProgram struct {
	Name       string  `json:"name"`
	DurationMS uint32  `json:"duration_ms"`
	SampleRate uint32  `json:"sample_rate"`
	F0StartHz  float64 `json:"f0_start_hz"`
	F0EndHz    float64 `json:"f0_end_hz"`
	AmHz       float64 `json:"am_hz"`
	NoiseMix   float64 `json:"noise_mix"`
	Gain       float64 `json:"gain"`
	Notes      string  `json:"notes"`
}

type VocalItem struct {
	Program      GestureProgram `json:"program"`
	VoiceDerived bool           `json:"voice_derived"`
	Consent      *SignedConsent `json:"consent,omitempty"`
}

type VocalSegment struct {
	Gestures []VocalItem `json:"gestures"`
}

// plainKey reports whether k is ASCII without an upper-case letter, as every field name of the pack formats is. Upper case
// alone is not enough to look for: encoding/json folds a few letters outside ASCII into ASCII ones as well.
func plainKey(k string) bool {
	for i := 0; i < len(k); i++ {
		if c := k[i]; c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			return false
		}
	}
	return true
}

// strictKeys refuses JSON whose objects repeat a key or use one that is not a plainKey (encoding/json matches keys without
// regard to case and keeps the last duplicate; serde does neither) (CWE-20, CWE-436).
func strictKeys(text string) error {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	type frame struct {
		obj    bool
		keys   map[string]bool
		expect bool // next string token in this object is a key
	}
	var st []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrBad
		}
		var top *frame
		if len(st) > 0 {
			top = st[len(st)-1]
		}
		if top != nil && top.obj && top.expect {
			if d, isDelim := tok.(json.Delim); isDelim && d == '}' {
				st = st[:len(st)-1]
				if len(st) > 0 && st[len(st)-1].obj {
					st[len(st)-1].expect = true
				}
				continue
			}
			k, isStr := tok.(string)
			if !isStr || top.keys[k] || !plainKey(k) {
				return ErrBad
			}
			top.keys[k] = true
			top.expect = false
			continue
		}
		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{':
				st = append(st, &frame{obj: true, keys: map[string]bool{}, expect: true})
				continue
			case '[':
				st = append(st, &frame{})
				continue
			default:
				st = st[:len(st)-1]
			}
		}
		if len(st) > 0 && st[len(st)-1].obj {
			st[len(st)-1].expect = true
		}
	}
	return nil
}

func decodeStrict(text string, v any) error {
	if err := strictKeys(text); err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrBad
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrBad
	}
	return nil
}

// Counts are the item counts of a pack's v2 segments.
type Counts struct{ Recipes, Sounds, Vocal int }

// CheckContent checks every v2 segment present in a verified pack (a v1 pack has none and passes).
//
// Errors: ErrBad, ErrRecipeValues, ErrNeedsConsent, ErrConsentShare, ErrConsentExpired, ErrConsentSig.
func CheckContent(v *Verified, now time.Time) (Counts, error) {
	var c Counts
	if t, ok := v.Pack.Segments["recipes"]; ok {
		var seg RecipesSegment
		if err := decodeStrict(t, &seg); err != nil {
			return c, err
		}
		if err := checkRecipes(seg, v.Head.Apps); err != nil {
			return c, err
		}
		c.Recipes = len(seg.Recipes)
	}
	if t, ok := v.Pack.Segments["sounds"]; ok {
		var seg SoundsSegment
		if err := decodeStrict(t, &seg); err != nil {
			return c, err
		}
		if len(seg.Events) > maxItems {
			return c, ErrBad
		}
		for _, e := range seg.Events {
			if !printable(e.Label, 64) || len(e.Masks) == 0 || len(e.Masks) > maxMaskFrames {
				return c, ErrBad
			}
			if err := checkConsent(e.VoiceDerived, e.Consent, now); err != nil {
				return c, err
			}
		}
		c.Sounds = len(seg.Events)
	}
	if t, ok := v.Pack.Segments["vocal"]; ok {
		var seg VocalSegment
		if err := decodeStrict(t, &seg); err != nil {
			return c, err
		}
		if len(seg.Gestures) > maxItems {
			return c, ErrBad
		}
		in := func(x, lo, hi float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) && x >= lo && x <= hi }
		for _, g := range seg.Gestures {
			p := g.Program
			if !ident(p.Name, 64) || (p.Notes != "" && !printable(p.Notes, 256)) || p.DurationMS < 20 || p.DurationMS > 5000 ||
				p.SampleRate < 8000 || p.SampleRate > 48000 || !in(p.F0StartHz, 50, 8000) || !in(p.F0EndHz, 50, 8000) ||
				!in(p.AmHz, 0, 40) || !in(p.NoiseMix, 0, 1) || !in(p.Gain, 0.05, 1) {
				return c, ErrBad
			}
			if err := checkConsent(g.VoiceDerived, g.Consent, now); err != nil {
				return c, err
			}
		}
		c.Vocal = len(seg.Gestures)
	}
	return c, nil
}

func checkRecipes(seg RecipesSegment, apps []string) error {
	if len(seg.Recipes) > maxItems {
		return ErrBad
	}
	for _, r := range seg.Recipes {
		if !ident(r.Name, 64) || !NoValues(r.Title) || (r.App != nil && indexOf(apps, *r.App) < 0) || len(r.DocKinds) > 32 ||
			len(r.Steps) == 0 || len(r.Steps) > maxSteps || r.Contributors == 0 {
			return ErrBad
		}
		for _, d := range r.DocKinds {
			if !ident(d, 48) {
				return ErrBad
			}
		}
		for _, s := range r.Steps {
			if !NoValues(s.Text) || len(s.Needs) > 32 {
				return ErrRecipeValues
			}
			for _, n := range s.Needs {
				if indexOf(r.DocKinds, n) < 0 {
					return ErrRecipeValues
				}
			}
		}
	}
	return nil
}

// Recipes returns the recipes of a verified pack's recipes segment (after CheckContent), sorted by name.
func Recipes(v *Verified) ([]Recipe, error) {
	t, ok := v.Pack.Segments["recipes"]
	if !ok {
		return nil, nil
	}
	var seg RecipesSegment
	if err := decodeStrict(t, &seg); err != nil {
		return nil, err
	}
	sort.SliceStable(seg.Recipes, func(i, j int) bool { return seg.Recipes[i].Name < seg.Recipes[j].Name })
	return seg.Recipes, nil
}

// compact is used by tests to build segment texts in serde's layout.
func compact(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSuffix(buf.String(), "\n")
}
