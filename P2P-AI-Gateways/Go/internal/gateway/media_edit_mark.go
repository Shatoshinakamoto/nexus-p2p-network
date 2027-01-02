// media_edit_mark.go -- checks the NEXUS edit mark of a file that media tools made from a person's own file
// (docs/features/media-jobs.md, "Tool jobs"). The same file exists in the gateway and in the node (the two modules
// share no code); keep them in step.
//
// Purpose: a picture or recording that was only edited carries NEXUS's `nexus-edit-mark/1` instead of the AI mark
// (nexus-engine crates/nexus-runtime/src/media_provenance.rs): a PNG tEXt chunk `NexusEdit` or a WAV `nxED` chunk,
// signed with the runtime's Ed25519 key over the mark without its signature, as serde_json writes it.
//
// Inputs / trust boundaries: file bytes from a runtime or a node (UNTRUSTED). Output: the checked mark or a reason.
// Security controls: CWE-345 / CWE-347 (signature, key pinned to the reporting runtime, digest of the unmarked file),
// CWE-20 (unknown fields refused), CWE-400 (sizes bounded before parsing). Fail closed on every path.
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	editMarkSchema = "nexus-edit-mark/1"
	editPNGKeyword = "NexusEdit"
	editWAVChunk   = "nxED"
)

// editMark is a NEXUS edit mark, fields in serialisation order.
type editMark struct {
	Schema        string        `json:"schema"`
	Edited        bool          `json:"edited"`
	Media         string        `json:"media"`
	Generator     string        `json:"generator"`
	Actions       []string      `json:"actions"`
	Models        []string      `json:"models"`
	Sources       []string      `json:"sources"`
	CreatedUTC    string        `json:"created_utc"`
	PayloadSHA256 string        `json:"payload_sha256"`
	Signature     *mediaMarkSig `json:"signature,omitempty"`
}

// checkToolOutput checks a file of format want ("png" or "wav") that a tool job made: it must carry either a valid AI
// mark or, when it has none, a valid edit mark, signed by pub. ai is the AI mark, edit the edit mark; one is nil.
//
// SECURITY: a file with a broken AI mark is refused; it never gets a second chance as "only edited" (CWE-345).
func checkToolOutput(b []byte, want string, pub ed25519.PublicKey) (ai *mediaMark, edit *editMark, err error) {
	ai, err = checkMediaOutput(b, want, pub)
	if !errors.Is(err, errMediaNoMark) {
		return ai, nil, err
	}
	var raw []byte
	var payloads [][]byte
	if want == "png" {
		raw, payloads, err = pngMarkNamed(b, editPNGKeyword)
	} else {
		raw, payloads, err = wavMarkNamed(b, editWAVChunk)
	}
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 || len(raw) > mediaMarkMaxBytes || !utf8.Valid(raw) {
		return nil, nil, errMediaBadMark
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var m editMark
	if d.Decode(&m) != nil || d.More() || m.Schema != editMarkSchema || !m.Edited || !mediaHex64.MatchString(m.PayloadSHA256) {
		return nil, nil, errMediaBadMark
	}
	if err := verifyMarkSignature(m.Signature, canonicalEditMark(&m), pub); err != nil {
		return nil, nil, err
	}
	for _, p := range payloads {
		sum := sha256.Sum256(p)
		if hex.EncodeToString(sum[:]) == m.PayloadSHA256 {
			return nil, &m, nil
		}
	}
	return nil, nil, errMediaBadDigest
}

// canonicalEditMark rebuilds the signed bytes.
func canonicalEditMark(m *editMark) []byte {
	var b strings.Builder
	key := func(k string) {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + k + `":`)
	}
	text := func(k, v string) { key(k); serdeString(&b, v) }
	list := func(k string, v []string) {
		key(k)
		b.WriteByte('[')
		for i, s := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			serdeString(&b, s)
		}
		b.WriteByte(']')
	}
	b.WriteByte('{')
	text("schema", m.Schema)
	key("edited")
	b.WriteString("true")
	text("media", m.Media)
	text("generator", m.Generator)
	list("actions", m.Actions)
	list("models", m.Models)
	list("sources", m.Sources)
	text("created_utc", m.CreatedUTC)
	text("payload_sha256", m.PayloadSHA256)
	b.WriteByte('}')
	return []byte(b.String())
}
