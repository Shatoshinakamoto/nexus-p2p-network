// Package peerhost lets people publish static sites and keep private files on other people's computers (rows DSV-02,
// 03, 05, 10..13 and 71 of docs/roadmap/DECENTRALIZED-SERVICES-PLAN.md; feature page docs/features/peer-hosting.md).
//
// Two roles share it. The OWNER (owner.go, seal.go, client.go) builds signed releases and encrypted files and sends
// their blocks to providers. The PROVIDER (provider.go, pool.go, limits.go, web.go) stores blocks for the owners it
// accepted, within limits it set, and shows the public sites it holds. cmd/p2phost is the program around both.
//
// format.go: the records that cross between computers, and their strict readers.
//
//	nexus-site-head-v1   the signed pointer to the newest release of one site (or of one owner's private files)
//	nexus-site-v1        the list of files of one release; stored as ordinary blocks, so its hash covers it
//
// Inputs / trust boundaries: every record comes from another computer and is UNTRUSTED until its reader accepted it.
//
// Security controls: Ed25519 signature over a named domain and the exact bytes (CWE-347, NIST SC-13); one accepted
// spelling per head, so two programs cannot read one record differently (CWE-436); release numbers and an end date
// against old releases (CWE-294, CWE-613); allow-listed names, types and sizes (CWE-20, CWE-22, CWE-400).
//
// Dependencies: Go standard library and sharestore (CIDs) only.
package peerhost

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	headFormat = "nexus-site-head-v1"
	siteFormat = "nexus-site-v1"
	headDomain = "NEXUS-SITE-HEAD-v1\x00"

	// KindSite is a public site; KindVault is an owner's encrypted file list, which only that owner may read.
	KindSite  = "site"
	KindVault = "vault"

	// SiteChunk is the size of a site's file blocks; ListChunk that of release lists and encrypted files.
	SiteChunk = 256 << 10
	ListChunk = sharestore.MaxBlock

	maxHeadBytes   = 4 << 10
	maxListBlocks  = 16 // a release list is at most 16 MiB
	maxFiles       = 20_000
	maxSiteBytes   = int64(20) << 30
	maxPathBytes   = 512
	maxHeadDays    = 400
	clockSkew      = 300
	daySeconds     = 86_400
	maxVaultBlocks = 250_000
)

var idText = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// SiteID is the name of a site: "s" and its public key in base32, 53 characters, so it fits in one DNS label.
func SiteID(pub ed25519.PublicKey) string { return "s" + idText.EncodeToString(pub) }

// ParseSiteID returns the public key a site id stands for. Only the one canonical spelling is accepted (CWE-436).
func ParseSiteID(id string) (ed25519.PublicKey, error) {
	if len(id) != 53 || id[0] != 's' {
		return nil, errors.New("bad_site_id")
	}
	b, err := idText.DecodeString(id[1:])
	if err != nil || len(b) != ed25519.PublicKeySize || SiteID(b) != id {
		return nil, errors.New("bad_site_id")
	}
	return b, nil
}

// Head points at the release list of the newest release. Seq only ever grows.
type Head struct {
	Format string   `json:"format"`
	Kind   string   `json:"kind"`
	ID     string   `json:"id"`
	Seq    int64    `json:"seq"`
	At     int64    `json:"at"`
	Until  int64    `json:"until"`
	List   []string `json:"list"` // CIDs of the blocks that hold the release list, in order
	Size   int64    `json:"size"` // bytes of all files together
}

// signedHead is the envelope: the exact signed text and its signature.
type signedHead struct {
	Head string `json:"head"`
	Sig  string `json:"sig"`
}

func (h Head) check() error {
	if h.Format != headFormat || (h.Kind != KindSite && h.Kind != KindVault) {
		return errors.New("bad_head")
	}
	if h.Seq < 1 || h.At < 0 || h.Until <= h.At || h.Until-h.At > maxHeadDays*daySeconds || h.Size < 0 ||
		(h.Kind == KindSite && h.Size > maxSiteBytes) || len(h.List) < 1 || len(h.List) > maxListBlocks {
		return errors.New("bad_head")
	}
	if _, err := parseCIDs(h.List); err != nil {
		return errors.New("bad_head")
	}
	return nil
}

// SignHead fills in the format and the id of key and returns the envelope other computers store.
func SignHead(key ed25519.PrivateKey, h Head) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("bad_key")
	}
	h.Format, h.ID = headFormat, SiteID(key.Public().(ed25519.PublicKey))
	if err := h.check(); err != nil {
		return nil, err
	}
	text, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, append([]byte(headDomain), text...))
	return json.Marshal(signedHead{string(text), base64.StdEncoding.EncodeToString(sig)})
}

// OpenHead verifies an envelope and returns the head. now is Unix time; now 0 skips the date check, for a record that
// is only compared by its release number.
//
// Errors: bad_head, bad_signature, head_expired, head_from_future.
func OpenHead(raw []byte, now int64) (Head, error) {
	var env signedHead
	var h Head
	if len(raw) > maxHeadBytes || strictJSON(raw, &env) != nil || strictJSON([]byte(env.Head), &h) != nil {
		return Head{}, errors.New("bad_head")
	}
	if err := h.check(); err != nil {
		return Head{}, err
	}
	// SECURITY: the text must be the one spelling a writer makes, so doubled keys or odd spacing cannot mean one thing
	// here and another thing in a program written in another language (CWE-436).
	if again, err := json.Marshal(h); err != nil || string(again) != env.Head {
		return Head{}, errors.New("bad_head")
	}
	pub, err := ParseSiteID(h.ID)
	if err != nil {
		return Head{}, errors.New("bad_head")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Sig)
	// SECURITY: the id IS the key, so there is no key to look up and nothing a provider could swap (CWE-347).
	if err != nil || !ed25519.Verify(pub, append([]byte(headDomain), env.Head...), sig) {
		return Head{}, errors.New("bad_signature")
	}
	if now != 0 && now >= h.Until {
		return Head{}, errors.New("head_expired")
	}
	if now != 0 && h.At > now+clockSkew {
		return Head{}, errors.New("head_from_future")
	}
	return h, nil
}

// File is one file of a release.
type File struct {
	Path   string   `json:"path"`
	Size   int64    `json:"size"`
	Type   string   `json:"type"`
	Blocks []string `json:"blocks"`
}

// Release is the list of files of one release. NotFound and Fallback name files of the list: the page for a missing
// address, and the page a one-page app answers every unknown address with. At most one of the two is set.
type Release struct {
	Format   string `json:"format"`
	NotFound string `json:"not_found,omitempty"`
	Fallback string `json:"fallback,omitempty"`
	Files    []File `json:"files"`
}

// ParseRelease reads a release list whose blocks were already checked against their hashes.
//
// SECURITY: paths, types, sizes and block counts are checked although the owner signed them: a provider shows sites of
// owners it does not know (CWE-20, CWE-22, CWE-113, CWE-400).
func ParseRelease(raw []byte) (*Release, error) {
	bad := errors.New("bad_release")
	var r Release
	if len(raw) > maxListBlocks*ListChunk || strictJSON(raw, &r) != nil || r.Format != siteFormat ||
		len(r.Files) < 1 || len(r.Files) > maxFiles || (r.NotFound != "" && r.Fallback != "") {
		return nil, bad
	}
	var total int64
	names := make(map[string]bool, len(r.Files))
	last := ""
	for _, f := range r.Files {
		if CheckPath(f.Path) != nil || f.Path <= last || f.Size < 0 || f.Size > maxSiteBytes || !typeOK(f.Type) ||
			int64(len(f.Blocks)) != blocksFor(f.Size, SiteChunk) {
			return nil, bad
		}
		if _, err := parseCIDs(f.Blocks); err != nil {
			return nil, bad
		}
		if total += f.Size; total > maxSiteBytes {
			return nil, bad
		}
		last, names[f.Path] = f.Path, true
	}
	if (r.NotFound != "" && !names[r.NotFound]) || (r.Fallback != "" && !names[r.Fallback]) {
		return nil, bad
	}
	return &r, nil
}

// blocks returns every distinct file block of r.
func (r *Release) blocks() []sharestore.CID {
	seen := map[sharestore.CID]bool{}
	var out []sharestore.CID
	for _, f := range r.Files {
		cs, _ := parseCIDs(f.Blocks) // checked by ParseRelease
		for _, c := range cs {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// CheckPath accepts the name of a file inside a site or a vault: relative, clean, valid UTF-8, no control characters.
func CheckPath(p string) error {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || path.IsAbs(p) || path.Clean(p) != p ||
		p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsAny(p, "\\:") ||
		strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return errors.New("bad_path")
	}
	return nil
}

func blocksFor(size int64, chunk int64) int64 { return (size + chunk - 1) / chunk }

func parseCIDs(texts []string) ([]sharestore.CID, error) {
	out := make([]sharestore.CID, len(texts))
	for i, t := range texts {
		c, err := sharestore.ParseCID(t)
		if err != nil || c.Codec != sharestore.CodecRaw {
			return nil, errors.New("bad_cid")
		}
		out[i] = c
	}
	return out, nil
}

func cidTexts(cs []sharestore.CID) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.String()
	}
	return out
}

// strictJSON decodes exactly one JSON value without unknown fields.
func strictJSON(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return errors.New("bad_json")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("bad_json")
	}
	return nil
}

// types is the fixed list of content types. The system's own list is not used: it differs between computers, and then the
// same folder would give another release on each (NIST CM-6).
var types = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
	".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".json": "application/json",
	".map": "application/json", ".webmanifest": "application/manifest+json", ".txt": "text/plain; charset=utf-8",
	".md": "text/markdown; charset=utf-8", ".xml": "application/xml", ".rss": "application/rss+xml", ".csv": "text/csv; charset=utf-8",
	".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon", ".woff": "font/woff", ".woff2": "font/woff2",
	".ttf": "font/ttf", ".otf": "font/otf", ".wasm": "application/wasm", ".pdf": "application/pdf", ".zip": "application/zip",
	".mp3": "audio/mpeg", ".wav": "audio/wav", ".ogg": "audio/ogg", ".opus": "audio/ogg", ".mp4": "video/mp4", ".webm": "video/webm",
	".vtt": "text/vtt; charset=utf-8",
}

const defaultType = "application/octet-stream"

func typeOf(name string) string {
	if t, ok := types[strings.ToLower(path.Ext(name))]; ok {
		return t
	}
	return defaultType
}

// typeOK accepts the types a writer can produce and nothing else, so no header text comes from a release (CWE-113).
func typeOK(t string) bool {
	if t == defaultType {
		return true
	}
	for _, v := range types {
		if v == t {
			return true
		}
	}
	return false
}
