// media_mark.go -- checks a media output and its NEXUS provenance mark (ADR-062 MJ2, D3;
// docs/features/media-jobs.md).
//
// Purpose: a node's media job answer is untrusted bytes. Before the gateway stores it for the person it checks
// that the file is the kind asked for (PNG or WAV header and size), that it carries a NEXUS provenance mark, that
// the mark is signed with Ed25519 by the signing key the node reported in its authenticated capabilities, and that
// the mark's payload digest matches the file with the mark taken out. Anything else is refused (fail closed).
//
// The mark format is NEXUS Engine's `nexus-synthetic-mark/1` (crates/nexus-runtime/src/media_provenance.rs and
// media_signing.rs in nexus-engine): JSON with the fields below in this order, written into a PNG `tEXt` chunk with
// the keyword `NexusProvenance` (plus `AIGenerated=true`) before `IEND`, or into a WAV `nxPV` chunk (plus a
// `LIST/INFO` chunk) at the end. The signature covers the mark serialised without its `signature` field, compact,
// in field order, with serde_json's string escaping; canonicalMark rebuilds exactly those bytes.
//
// Inputs: the decoded file bytes (at most mediaMaxImageBytes / mediaMaxAudioBytes), the expected format and the
// node's 32-byte public key. Outputs: the checked mark (allow-listed facts only) or a fixed refusal reason.
//
// Security controls:
//   - CWE-345 / CWE-347 / NIST AU-10: the signature must verify against the key the node reported; a missing,
//     unsigned, foreign-key or edited mark is refused, never stored as "unverified".
//   - CWE-434: only PNG and WAV, checked by header, never by name; sizes bounded before any parse (CWE-400).
//   - CWE-125 / CWE-190: chunk walks are bounds-checked with overflow-safe arithmetic; the mark is at most 4 KiB.
//   - CWE-20: unknown mark fields, a wrong schema, ai_generated false or non-hex digests are refused.
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/json).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// mediaMarkSchema is the only mark schema NEXUS writes today.
	mediaMarkSchema = "nexus-synthetic-mark/1"
	// mediaMarkMaxBytes matches NEXUS's MAX_MARK_BYTES.
	mediaMarkMaxBytes = 4096
	// mediaMaxImageBytes and mediaMaxAudioBytes bound a decoded output (ADR-062 section 2).
	mediaMaxImageBytes = 8 << 20
	mediaMaxAudioBytes = 16 << 20
	// mediaPNGKeyword and mediaWAVChunk are where NEXUS writes the mark.
	mediaPNGKeyword = "NexusProvenance"
	mediaWAVChunk   = "nxPV"
)

var (
	mediaHex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	mediaHex16     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	mediaHex128    = regexp.MustCompile(`^[0-9a-f]{128}$`)
	mediaPNGHeader = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
)

// mediaMarkSig is the signature part of a mark (media_signing.rs MarkSignature).
type mediaMarkSig struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Sig       string `json:"sig"`
}

// mediaMark is a NEXUS provenance mark (media_provenance.rs SyntheticMark), fields in serialisation order.
type mediaMark struct {
	Schema        string        `json:"schema"`
	AIGenerated   bool          `json:"ai_generated"`
	Media         string        `json:"media"`
	Generator     string        `json:"generator"`
	Model         string        `json:"model"`
	ModelSHA256   string        `json:"model_sha256"`
	Backend       string        `json:"backend"`
	CreatedUTC    string        `json:"created_utc"`
	PayloadSHA256 string        `json:"payload_sha256"`
	Signature     *mediaMarkSig `json:"signature,omitempty"`
}

// errMark* are the fixed refusal reasons (shown to the job owner; no internals, ASVS V7.4).
var (
	errMediaFormat    = errors.New("output_format")
	errMediaNoMark    = errors.New("mark_missing")
	errMediaBadMark   = errors.New("mark_malformed")
	errMediaUnsigned  = errors.New("mark_unsigned")
	errMediaBadSig    = errors.New("mark_signature_invalid")
	errMediaWrongKey  = errors.New("mark_wrong_key")
	errMediaBadDigest = errors.New("mark_digest_mismatch")
)

// mediaGIFApp names the application extension NEXUS writes the video mark into (media_provenance.rs embed_gif).
const mediaGIFApp = "\x21\xff\x0bNEXUSMRK1.0"

// gifSize reads the logical screen size (caller checked mediaFormatOf == "gif").
func gifSize(b []byte) (int, int) {
	return int(binary.LittleEndian.Uint16(b[6:8])), int(binary.LittleEndian.Uint16(b[8:10]))
}

// gifSubBlocks reads the length-prefixed blocks at pos and returns their bytes and the position after the empty one.
// SECURITY: every length is checked against the file and the mark is at most 64 KiB (CWE-125, CWE-400).
func gifSubBlocks(b []byte, pos int) ([]byte, int, error) {
	var data []byte
	for pos < len(b) {
		n := int(b[pos])
		pos++
		if n == 0 {
			return data, pos, nil
		}
		if n > len(b)-pos || len(data)+n > 64<<10 {
			break
		}
		data = append(data, b[pos:pos+n]...)
		pos += n
	}
	return nil, 0, errMediaFormat
}

// gifMark finds the NEXUS mark, which stands right after the header and global colour table, followed by a comment.
// The payload is the file without those two extensions.
func gifMark(b []byte) ([]byte, [][]byte, error) {
	at := 13
	if b[10]&0x80 != 0 {
		at += 3 << ((b[10] & 0x07) + 1)
	}
	if at > len(b) || !bytes.HasPrefix(b[at:], []byte(mediaGIFApp)) {
		return nil, nil, errMediaNoMark
	}
	mark, pos, err := gifSubBlocks(b, at+len(mediaGIFApp))
	if err != nil {
		return nil, nil, err
	}
	if !bytes.HasPrefix(b[pos:], []byte{0x21, 0xfe}) {
		return nil, nil, errMediaBadMark
	}
	_, end, err := gifSubBlocks(b, pos+2)
	if err != nil {
		return nil, nil, err
	}
	payload := append(append([]byte{}, b[:at]...), b[end:]...)
	return mark, [][]byte{payload}, nil
}

// mediaFormatOf names the format of b by its header: "png", "wav", "gif" or "".
func mediaFormatOf(b []byte) string {
	switch {
	case len(b) >= 33 && bytes.Equal(b[:8], mediaPNGHeader) && string(b[12:16]) == "IHDR":
		return "png"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WAVE":
		return "wav"
	case len(b) >= 14 && string(b[:6]) == "GIF89a":
		return "gif"
	}
	return ""
}

// pngSize reads the width and height from a PNG's IHDR (caller checked mediaFormatOf == "png").
func pngSize(b []byte) (int, int) {
	return int(binary.BigEndian.Uint32(b[16:20])), int(binary.BigEndian.Uint32(b[20:24]))
}

// checkMediaOutput checks file b of format want ("png" or "wav") and returns its verified mark.
//
// Parameters: b the decoded bytes; want the format the job asked for; pub the node's 32-byte Ed25519 key.
// Errors: one of the errMedia* reasons. Security: see the file header (fail closed on every path).
func checkMediaOutput(b []byte, want string, pub ed25519.PublicKey) (*mediaMark, error) {
	limit := mediaMaxAudioBytes
	if want == "png" {
		limit = mediaMaxImageBytes
	}
	if len(b) > limit || mediaFormatOf(b) != want {
		return nil, errMediaFormat
	}
	var raw []byte
	var payloads [][]byte
	var err error
	switch want {
	case "png":
		raw, payloads, err = pngMark(b)
	case "gif":
		raw, payloads, err = gifMark(b)
	default:
		raw, payloads, err = wavMark(b)
	}
	if err != nil {
		return nil, err
	}
	m, err := parseMediaMark(raw)
	if err != nil {
		return nil, err
	}
	if err := verifyMediaMark(m, pub); err != nil {
		return nil, err
	}
	// The digest is of the file before the mark was written: one of the candidates must match.
	for _, p := range payloads {
		sum := sha256.Sum256(p)
		if hex.EncodeToString(sum[:]) == m.PayloadSHA256 {
			return m, nil
		}
	}
	return nil, errMediaBadDigest
}

// pngMark finds the NexusProvenance text and rebuilds the PNG without the two mark chunks.
// SECURITY: chunk lengths are checked against the remaining bytes before use (CWE-125, CWE-190).
func pngMark(b []byte) ([]byte, [][]byte, error) { return pngMarkNamed(b, mediaPNGKeyword) }

// pngMarkNamed does the same for the tEXt chunk with the given keyword.
func pngMarkNamed(b []byte, keyword string) ([]byte, [][]byte, error) {
	var mark []byte
	out := make([]byte, 0, len(b))
	out = append(out, b[:8]...)
	pos := 8
	for pos+12 <= len(b) {
		n := int(binary.BigEndian.Uint32(b[pos : pos+4]))
		if n < 0 || n > len(b)-pos-12 {
			return nil, nil, errMediaFormat
		}
		end := pos + 12 + n
		typ := string(b[pos+4 : pos+8])
		skip := false
		if typ == "tEXt" {
			body := b[pos+8 : pos+8+n]
			if i := bytes.IndexByte(body, 0); i > 0 {
				switch string(body[:i]) {
				case keyword:
					if mark != nil {
						return nil, nil, errMediaBadMark // two marks: refuse rather than pick one
					}
					mark, skip = body[i+1:], true
				case "AIGenerated":
					skip = true
				}
			}
		}
		if !skip {
			out = append(out, b[pos:end]...)
		}
		pos = end
		if typ == "IEND" {
			break
		}
	}
	if mark == nil {
		return nil, nil, errMediaNoMark
	}
	return mark, [][]byte{out}, nil
}

// wavMark finds the nxPV chunk; the payload before it (RIFF size restored) is the unmarked file. NEXUS pads an odd
// file with one zero byte before the mark, so the unpadded form is a second candidate.
func wavMark(b []byte) ([]byte, [][]byte, error) { return wavMarkNamed(b, mediaWAVChunk) }

// wavMarkNamed does the same for the chunk with the given id.
func wavMarkNamed(b []byte, id string) ([]byte, [][]byte, error) {
	pos := 12
	for pos+8 <= len(b) {
		n := int(binary.LittleEndian.Uint32(b[pos+4 : pos+8]))
		if n < 0 || n > len(b)-pos-8 {
			return nil, nil, errMediaFormat
		}
		if string(b[pos:pos+4]) == id {
			mark := b[pos+8 : pos+8+n]
			cands := [][]byte{riffWithSize(b[:pos])}
			if pos > 12 && b[pos-1] == 0 {
				cands = append(cands, riffWithSize(b[:pos-1]))
			}
			return mark, cands, nil
		}
		pos += 8 + n + n%2
	}
	return nil, nil, errMediaNoMark
}

// riffWithSize copies a RIFF prefix and sets its size field to len-8.
func riffWithSize(p []byte) []byte {
	c := append([]byte(nil), p...)
	binary.LittleEndian.PutUint32(c[4:8], uint32(len(c)-8))
	return c
}

// parseMediaMark decodes a mark strictly (known fields only, valid UTF-8, the fixed schema, ai_generated true).
func parseMediaMark(raw []byte) (*mediaMark, error) {
	if len(raw) == 0 || len(raw) > mediaMarkMaxBytes || !utf8.Valid(raw) {
		return nil, errMediaBadMark
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields() // SECURITY: an extra field would change what the signature covers (CWE-20)
	var m mediaMark
	if err := d.Decode(&m); err != nil || d.More() {
		return nil, errMediaBadMark
	}
	if m.Schema != mediaMarkSchema || !m.AIGenerated || !mediaHex64.MatchString(m.PayloadSHA256) ||
		(m.ModelSHA256 != "" && !mediaHex64.MatchString(m.ModelSHA256)) {
		return nil, errMediaBadMark
	}
	return &m, nil
}

// verifyMediaMark checks the mark's Ed25519 signature and that it was made with pub.
func verifyMediaMark(m *mediaMark, pub ed25519.PublicKey) error {
	return verifyMarkSignature(m.Signature, canonicalMark(m), pub)
}

// verifyMarkSignature checks signature s over signed with the pinned key pub.
func verifyMarkSignature(s *mediaMarkSig, signed []byte, pub ed25519.PublicKey) error {
	if s == nil {
		return errMediaUnsigned
	}
	if s.Alg != "ed25519" || !mediaHex16.MatchString(s.KeyID) || !mediaHex64.MatchString(s.PublicKey) || !mediaHex128.MatchString(s.Sig) {
		return errMediaBadSig
	}
	pk, _ := hex.DecodeString(s.PublicKey)
	sig, _ := hex.DecodeString(s.Sig)
	if mediaKeyID(pk) != s.KeyID {
		return errMediaBadSig
	}
	// SECURITY: the key must be the one the node reported, so a node cannot sign with a throwaway key (CWE-347).
	if len(pub) != ed25519.PublicKeySize || !bytes.Equal(pk, pub) {
		return errMediaWrongKey
	}
	if !ed25519.Verify(pk, signed, sig) {
		return errMediaBadSig
	}
	return nil
}

// mediaKeyID is NEXUS's key id: the first 16 hex characters of SHA-256 of the public key.
func mediaKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// canonicalMark rebuilds the bytes the signature covers: the mark without its signature, as serde_json writes it.
func canonicalMark(m *mediaMark) []byte {
	var b strings.Builder
	f := func(k, v string, first bool) {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(`"` + k + `":`)
		serdeString(&b, v)
	}
	b.WriteByte('{')
	f("schema", m.Schema, true)
	b.WriteString(`,"ai_generated":`)
	if m.AIGenerated {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	f("media", m.Media, false)
	f("generator", m.Generator, false)
	f("model", m.Model, false)
	f("model_sha256", m.ModelSHA256, false)
	f("backend", m.Backend, false)
	f("created_utc", m.CreatedUTC, false)
	f("payload_sha256", m.PayloadSHA256, false)
	b.WriteByte('}')
	return []byte(b.String())
}

// serdeString writes s as a JSON string the way serde_json does: `"` and `\` escaped, \b \f \n \r \t short forms,
// other control characters as \u00xx (lower-case hex), everything else (including non-ASCII) as raw UTF-8.
func serdeString(b *strings.Builder, s string) {
	const hexd = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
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
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexd[c>>4])
				b.WriteByte(hexd[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

// markView is the part of a mark the job owner sees (no signature bytes; the key id names the signer).
func markView(m *mediaMark) Map {
	return Map{"ai_generated": true, "schema": m.Schema, "media": clipRunes(m.Media, 32), "model": clipRunes(m.Model, 128),
		"backend": clipRunes(m.Backend, 64), "created_utc": clipRunes(m.CreatedUTC, 40), "key_id": m.Signature.KeyID, "signature": "valid"}
}

// clipRunes cuts s to at most n bytes on a rune boundary.
func clipRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
