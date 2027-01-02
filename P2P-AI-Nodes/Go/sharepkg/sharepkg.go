// File: P2P-AI-Nodes/Go/sharepkg/sharepkg.go
// Purpose: the Go reader of NEXUS community packages (community sharing hub, plan rows CSH-14..16; plan
// nexus-engine docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md, pointer docs/roadmap/COMMUNITY-SHARING-HUB.md). It
// verifies signed `nexus-share-v1` manifests and `nexus-share-lease-v1` provider leases exactly as the Rust crate
// nexus-share does (manifest.rs, lease.rs, cid.rs, canonical.rs), so the gateway hub (CSH-14) and Go nodes (CSH-16)
// can index, list and keep packages available without trusting the uploader.
//
// Inputs / trust boundary: manifest and lease bytes from any key holder or peer (UNTRUSTED).
// Outputs: verified summaries (listing fields, publisher key, manifest CID) or a fixed refusal code.
//
// Security controls:
//   - CWE-347 / NIST SC-13, SI-7: the signature covers the RFC 8785 canonical record without `sig`; v1 is Ed25519
//     over that payload, v2 (hybrid) is Ed25519 AND ML-DSA-65 (FIPS 204) over the NEXUS-HYBRID-SIG-V2 message with
//     the format's domain line (identical to nexus-pq-sign hybrid.rs). A half-present pq field set is malformed,
//     never read as v1 (CWE-757 downgrade); NEXUS_REQUIRE_PQ refuses v1 (fail closed on unknown values, CWE-636).
//   - One text per record (CWE-347): only the canonical bytes are accepted, so one manifest CID names one text.
//   - CWE-20 / CWE-400: size caps before parsing (manifest 256 KiB, lease 16 KiB), integers only (floats refused as
//     in canonical.rs), exact key sets (no unknown or null fields), allow-listed names, versions, categories, tags,
//     licences, CIDs and times; lowercase-hex lengths checked before any decoding.
//   - CWE-117 / CWE-150: titles and summaries must be plain text without control characters.
//   - The gateway is never a trust anchor: readers re-verify every manifest and hash every block themselves.
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/mldsa from Go 1.26, crypto/sha256,
// encoding/base32, encoding/json); the hybrid envelope helpers are shared with embodiedpack/hybrid.go's rules.
package sharepkg

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	// Format is the manifest format id and its signature domain (manifest.rs FORMAT / SIG_DOMAIN).
	Format = "nexus-share-v1"
	// LeaseFormat is the lease format id and its signature domain (lease.rs FORMAT / SIG_DOMAIN).
	LeaseFormat = "nexus-share-lease-v1"
	// MaxManifest is the largest manifest accepted (manifest.rs MAX_MANIFEST).
	MaxManifest = 256 * 1024
	// MaxLease is the largest lease accepted (lease.rs MAX_BYTES; a hybrid lease is about 11 KB).
	MaxLease = 16 * 1024
	// MaxLeaseDays is the longest lease period (lease.rs MAX_DAYS, plan decision CSH-D4).
	MaxLeaseDays = 30
	maxFiles     = 1000
	maxDepth     = 16
	hybridPrefix = "NEXUS-HYBRID-SIG-V2\n"
	pqAlg        = "ml-dsa-65"
	pqPubHexLen  = 3904
	pqSigHexLen  = 6618
	codecRaw     = 0x55
	codecDagPB   = 0x70
)

// Kinds are the package kinds of nexus-share kinds.rs.
var Kinds = []string{"quorum", "lora", "skill", "router", "settings", "mcp", "prompt", "runtime", "embodied-pack",
	"nxdb-pack", "model", "workflow", "dataset", "collection"}

// TopCategories are the allowed top categories (manifest.rs TOP_CATEGORIES).
var TopCategories = []string{"models", "adapters", "quorums", "routing", "skills", "tools", "prompts", "runtime",
	"embodied", "databases", "workflows", "setups", "datasets"}

// ErrPQRequired is returned for a v1 (Ed25519-only) record when the policy requires post-quantum signatures.
var ErrPQRequired = errors.New("pq_required")

// Policy is what a verifier accepts.
type Policy struct{ RequirePQ bool }

// PolicyFromEnv reads NEXUS_REQUIRE_PQ like the Rust reader: unset, "", 0, false, no, off = off; anything else on.
//
// Security: fail closed on a mistyped value (CWE-636).
func PolicyFromEnv() Policy {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NEXUS_REQUIRE_PQ"))) {
	case "", "0", "false", "no", "off":
		return Policy{}
	}
	return Policy{RequirePQ: true}
}

// Listing is a verified manifest's listing fields (the same names as nexus-share index.rs Listing).
type Listing struct {
	CID             string   `json:"cid"`
	Publisher       string   `json:"publisher"`
	PQ              bool     `json:"pq"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Kind            string   `json:"kind"`
	Title           string   `json:"title"`
	Summary         string   `json:"summary"`
	Licence         string   `json:"licence"`
	Bytes           int64    `json:"bytes"`
	Family          *string  `json:"family"`
	Mature          bool     `json:"mature"`
	ContainsScripts bool     `json:"contains_scripts"`
	PointerOnly     bool     `json:"pointer_only"`
	RootCID         string   `json:"root_cid"`
	CreatedAt       string   `json:"created_at"`
	Categories      []string `json:"categories"`
	Tags            []string `json:"tags"`
}

// PackageFile is one file of a package, as the signed manifest names it.
type PackageFile struct {
	Path  string `json:"path"` // relative, with forward slashes
	CID   string `json:"cid"`  // content id of the file's bytes
	Bytes int64  `json:"bytes"`
}

// Lease is a verified provider lease.
type Lease struct {
	ManifestCID string  `json:"manifest_cid"`
	RootCID     string  `json:"root_cid"`
	Node        *string `json:"node,omitempty"`
	From        int64   `json:"from"`
	Until       int64   `json:"until"`
	Provider    string  `json:"provider"`
	PQ          bool    `json:"pq"`
}

// CIDOf returns the CIDv1 text (base32, raw codec, sha2-256) of b: the manifest CID (cid.rs Cid::of(CODEC_RAW)).
func CIDOf(b []byte) string {
	d := sha256.Sum256(b)
	return cidText(codecRaw, d[:])
}

// CIDOfDigest is the CID of the bytes whose SHA-256 is digest (64 lowercase hex), for content too large to hold.
func CIDOfDigest(digest string) (string, error) {
	d, err := hex.DecodeString(digest)
	if err != nil || !lowerHex(digest, 64) {
		return "", errors.New("bad_digest")
	}
	return cidText(codecRaw, d), nil
}

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func cidText(codec byte, digest []byte) string {
	raw := append([]byte{0x01, codec, 0x12, 0x20}, digest...)
	return "b" + b32.EncodeToString(raw)
}

// ValidCID reports whether s is a CIDv1 sha2-256 (raw or dag-pb) in lowercase base32, the only form nexus-share
// writes.
//
// Security: length and alphabet are checked before decoding (CWE-20); the decoded header must be exact.
func ValidCID(s string) bool {
	if len(s) != 59 || s[0] != 'b' {
		return false
	}
	raw, err := b32.DecodeString(s[1:])
	if err != nil || len(raw) != 36 {
		return false
	}
	return raw[0] == 0x01 && (raw[1] == codecRaw || raw[1] == codecDagPB) && raw[2] == 0x12 && raw[3] == 0x20 &&
		cidText(raw[1], raw[4:]) == s
}

// CIDDigest returns the SHA-256 inside a content id as 64 hex characters, or "" when cid is not a valid one. For a raw
// id (CIDOf) it is the digest of the bytes themselves.
func CIDDigest(cid string) string {
	if !ValidCID(cid) {
		return ""
	}
	raw, _ := b32.DecodeString(cid[1:])
	return hex.EncodeToString(raw[4:])
}

// VerifyManifest checks manifest bytes and returns its listing. Refusal codes are fixed words (`too_big`,
// `bad_json`, `not_canonical`, `unsigned`, `bad_<field>`, `bad_signature`, `malformed`, `pq_required`).
//
// Security: see the file header. Field rules mirror manifest.rs Manifest::check for every field a listing shows.
func VerifyManifest(b []byte, pol Policy) (*Listing, error) {
	if len(b) > MaxManifest {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	// SECURITY: exact key set (Rust deny_unknown_fields + the writer's defaults), so the payload we rebuild is the
	// same text the Rust signer signed (CWE-347).
	if e := keys(obj, []string{"format", "kind", "name", "version", "title", "summary", "categories", "tags", "licence",
		"files", "root_cid", "labels", "pointer_only", "created_at", "sig"},
		[]string{"readme", "publisher", "compat", "redaction", "parent", "source_urls"}); e != nil {
		return nil, e
	}
	l := &Listing{}
	var ok bool
	str := func(k string) string { s, _ := obj[k].(string); return s }
	if str("format") != Format {
		return nil, errors.New("bad_format")
	}
	if l.Kind = str("kind"); !contains(Kinds, l.Kind) {
		return nil, errors.New("bad_kind")
	}
	if l.Name = str("name"); !slugOK(l.Name, 64) {
		return nil, errors.New("bad_name")
	}
	if l.Version = str("version"); !versionOK(l.Version) {
		return nil, errors.New("bad_version")
	}
	if l.Title = str("title"); !plainText(l.Title, 1, 120) {
		return nil, errors.New("bad_title")
	}
	if l.Summary = str("summary"); !plainText(l.Summary, 1, 500) {
		return nil, errors.New("bad_summary")
	}
	if l.Categories, ok = strList(obj["categories"], 4); !ok {
		return nil, errors.New("bad_categories")
	}
	for _, c := range l.Categories {
		top, sub, has := strings.Cut(c, "/")
		if !contains(TopCategories, top) || (has && !slugOK(sub, 32)) {
			return nil, errors.New("bad_categories")
		}
	}
	if l.Tags, ok = strList(obj["tags"], 16); !ok {
		return nil, errors.New("bad_tags")
	}
	for _, t := range l.Tags {
		if !slugOK(t, 32) {
			return nil, errors.New("bad_tags")
		}
	}
	if l.Licence = str("licence"); !licenceOK(l.Licence) {
		return nil, errors.New("bad_licence")
	}
	if l.RootCID = str("root_cid"); !ValidCID(l.RootCID) {
		return nil, errors.New("bad_root_cid")
	}
	files, _ := obj["files"].([]any)
	if len(files) == 0 || len(files) > maxFiles {
		return nil, errors.New("bad_files")
	}
	prev := ""
	for i, f := range files {
		fm, _ := f.(map[string]any)
		p, _ := fm["path"].(string)
		n, isNum := fm["bytes"].(int64)
		sh, _ := fm["sha256"].(string)
		c, _ := fm["cid"].(string)
		// SECURITY: sorted, unique, safe relative paths and well-formed digests (CWE-22, CWE-20).
		if fm == nil || len(fm) != 4 || !relPathOK(p) || (i > 0 && prev >= p) || !isNum || n < 0 ||
			!lowerHex(sh, 64) || !ValidCID(c) {
			return nil, errors.New("bad_files")
		}
		prev = p
		l.Bytes += n
	}
	labels, _ := obj["labels"].(map[string]any)
	cs, ok1 := labels["contains_scripts"].(bool)
	ma, ok2 := labels["mature"].(bool)
	if len(labels) != 2 || !ok1 || !ok2 {
		return nil, errors.New("bad_labels")
	}
	l.ContainsScripts, l.Mature = cs, ma
	if l.PointerOnly, ok = obj["pointer_only"].(bool); !ok {
		return nil, errors.New("bad_pointer_only")
	}
	if l.CreatedAt = str("created_at"); !timeOK(l.CreatedAt) {
		return nil, errors.New("bad_created_at")
	}
	if c, has := obj["compat"].(map[string]any); has {
		if base, _ := c["base"].(map[string]any); base != nil {
			if f, _ := base["family"].(string); f != "" && plainText(f, 1, 64) {
				l.Family = &f
			}
		}
	}
	pub, pq, err := verifySig(obj, Format, pol)
	if err != nil {
		return nil, err
	}
	l.Publisher, l.PQ, l.CID = pub, pq, CIDOf(b)
	return l, nil
}

// VerifyManifestFiles is VerifyManifest for a caller that also needs to know which files the package holds. They are no
// part of Listing, because a hub keeps thousands of listings in memory (CWE-770).
func VerifyManifestFiles(b []byte, pol Policy) (*Listing, []PackageFile, error) {
	l, err := VerifyManifest(b, pol)
	if err != nil {
		return nil, nil, err
	}
	// SECURITY: the bytes that were just checked: canonical JSON with known keys only, so this second reading can't see
	// other files than the first one did (CWE-436).
	var m struct {
		Files []PackageFile `json:"files"`
	}
	if json.Unmarshal(b, &m) != nil {
		return nil, nil, errors.New("bad_files")
	}
	return l, m.Files, nil
}

// VerifyLease checks lease bytes at Unix time now (seconds) and returns the lease and its provider key. Expired
// leases still verify (the caller counts only active ones); a lease starting more than 10 minutes ahead is refused.
//
// Security: mirrors lease.rs check (period at most 30 days, post-dated refused, CWE-613) and the signature rules.
func VerifyLease(b []byte, pol Policy, now int64) (*Lease, error) {
	if len(b) > MaxLease {
		return nil, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, err
	}
	if e := keys(obj, []string{"format", "manifest_cid", "root_cid", "from", "until", "sig"}, []string{"node"}); e != nil {
		return nil, e
	}
	l := &Lease{}
	if f, _ := obj["format"].(string); f != LeaseFormat {
		return nil, errors.New("bad_format")
	}
	l.ManifestCID, _ = obj["manifest_cid"].(string)
	l.RootCID, _ = obj["root_cid"].(string)
	if !ValidCID(l.ManifestCID) || !ValidCID(l.RootCID) {
		return nil, errors.New("bad_cid")
	}
	if n, has := obj["node"]; has {
		s, _ := n.(string)
		if !lowerHex(s, 64) {
			return nil, errors.New("bad_node")
		}
		l.Node = &s
	}
	from, ok1 := obj["from"].(int64)
	until, ok2 := obj["until"].(int64)
	if !ok1 || !ok2 || from < 0 || until <= from || until-from > MaxLeaseDays*86400 {
		return nil, errors.New("bad_period")
	}
	if from > now+600 {
		return nil, errors.New("post_dated")
	}
	l.From, l.Until = from, until
	pub, pq, err := verifySig(obj, LeaseFormat, pol)
	if err != nil {
		return nil, err
	}
	l.Provider, l.PQ = pub, pq
	return l, nil
}

// Active reports whether the lease covers now.
func (l *Lease) Active(now int64) bool { return l.From <= now && now < l.Until }

// canonicalObject parses b (integers only) and refuses anything that is not already its own canonical form.
func canonicalObject(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return nil, errors.New("bad_json")
	}
	v, err := ints(v, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("bad_json")
	}
	c, err := Canonical(obj)
	if err != nil || !bytes.Equal(c, b) {
		return nil, errors.New("not_canonical")
	}
	return obj, nil
}

// ints turns json.Number into int64 and refuses floats, big numbers, nulls and deep nesting (canonical.rs rules).
func ints(v any, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("too_deep")
	}
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil {
			return nil, errors.New("float_refused")
		}
		return n, nil
	case nil:
		// SECURITY: the Rust writer never emits null (Option fields are skipped), so null means another text.
		return nil, errors.New("bad_json")
	case []any:
		for i := range x {
			e, err := ints(x[i], depth+1)
			if err != nil {
				return nil, err
			}
			x[i] = e
		}
	case map[string]any:
		for k := range x {
			e, err := ints(x[k], depth+1)
			if err != nil {
				return nil, err
			}
			x[k] = e
		}
	}
	return v, nil
}

// Canonical encodes an object tree (strings, bools, int64, arrays, objects) per RFC 8785 with the key and escape
// rules of nexus-share canonical.rs (keys sorted by UTF-16 units; JSON.stringify escapes).
func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := jcs(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func jcs(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case string:
		jcsString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := jcs(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		ks := make([]string, 0, len(x))
		for k := range x {
			// SECURITY: ASCII keys only, as canonical.rs (CWE-20); sorting is then plain byte order.
			for i := 0; i < len(k); i++ {
				if k[i] >= 0x80 {
					return errors.New("bad_key")
				}
			}
			ks = append(ks, k)
		}
		sort.Strings(ks)
		b.WriteByte('{')
		for i, k := range ks {
			if i > 0 {
				b.WriteByte(',')
			}
			jcsString(b, k)
			b.WriteByte(':')
			if err := jcs(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported value %T", v)
	}
	return nil
}

func jcsString(b *bytes.Buffer, s string) {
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
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// verifySig checks the `sig` object over the record without it; returns the publisher key and whether it was v2.
func verifySig(obj map[string]any, domain string, pol Policy) (string, bool, error) {
	sig, _ := obj["sig"].(map[string]any)
	if sig == nil {
		return "", false, errors.New("unsigned")
	}
	if e := keys(sig, []string{"public_key", "signature"}, []string{"pq_alg", "pq_public_key", "pq_signature"}); e != nil {
		return "", false, errors.New("malformed")
	}
	str := func(k string) (string, bool) { s, ok := sig[k].(string); return s, ok }
	pk, _ := str("public_key")
	sg, _ := str("signature")
	alg, hasAlg := str("pq_alg")
	pqPub, hasPub := str("pq_public_key")
	pqSig, hasSig := str("pq_signature")
	rest := make(map[string]any, len(obj)-1)
	for k, v := range obj {
		if k != "sig" {
			rest[k] = v
		}
	}
	payload, err := Canonical(rest)
	if err != nil {
		return "", false, errors.New("bad_json")
	}
	if len(pk) != 64 || len(sg) != 128 {
		return "", false, errors.New("malformed")
	}
	pkb, err1 := hex.DecodeString(pk)
	sgb, err2 := hex.DecodeString(sg)
	if err1 != nil || err2 != nil {
		return "", false, errors.New("malformed")
	}
	switch {
	case !hasAlg && !hasPub && !hasSig:
		// SECURITY: the downgrade switch is checked before any signature work (fail closed, CWE-757).
		if pol.RequirePQ {
			return "", false, ErrPQRequired
		}
		if !ed25519.Verify(ed25519.PublicKey(pkb), payload, sgb) {
			return "", false, errors.New("bad_signature")
		}
		return strings.ToLower(pk), false, nil
	case hasAlg && hasPub && hasSig:
		if alg != pqAlg || !lowerHex(pk, 64) || !lowerHex(sg, 128) || !lowerHex(pqPub, pqPubHexLen) ||
			!lowerHex(pqSig, pqSigHexLen) {
			return "", false, errors.New("malformed")
		}
		msg := []byte(hybridPrefix + domain + "\n" + pk + "\n" + pqAlg + "\n" + pqPub + "\n")
		msg = append(msg, payload...)
		// SECURITY: BOTH signatures must verify (hybrid AND, CWE-347); the cheap classical check runs first.
		if !ed25519.Verify(ed25519.PublicKey(pkb), msg, sgb) || !verifyMLDSA65(pqPub, msg, pqSig) {
			return "", false, errors.New("bad_signature")
		}
		return pk, true, nil
	}
	// SECURITY: a partial pq set is never read as v1 (silent downgrade).
	return "", false, errors.New("malformed")
}

func verifyMLDSA65(pubHex string, msg []byte, sigHex string) bool {
	pkb, err1 := hex.DecodeString(pubHex)
	sgb, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pkb)
	if err != nil {
		return false
	}
	// SECURITY: pure ML-DSA with an empty context, the variant the Rust signer uses (CWE-347).
	return mldsa.Verify(pk, msg, sgb, nil) == nil
}

// keys refuses a missing required key or any key outside required+optional.
func keys(m map[string]any, required, optional []string) error {
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return errors.New("bad_" + k)
		}
	}
	for k := range m {
		if !contains(required, k) && !contains(optional, k) {
			return errors.New("unknown_field")
		}
	}
	return nil
}

func strList(v any, max int) ([]string, bool) {
	l, ok := v.([]any)
	if !ok || len(l) > max {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func slugOK(s string, max int) bool {
	if s == "" || len(s) > max || s[0] == '-' || s[len(s)-1] == '-' || strings.Contains(s, "--") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func plainText(s string, min, max int) bool {
	n := 0
	for _, r := range s {
		// SECURITY: no control characters (CWE-117, CWE-150).
		if unicode.IsControl(r) {
			return false
		}
		n++
	}
	return n >= min && n <= max && strings.TrimSpace(s) == s
}

func versionOK(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 6 || (len(p) > 1 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func licenceOK(l string) bool {
	if l == "" || len(l) > 128 {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte(" .+-()", c) >= 0) {
			return false
		}
	}
	return true
}

func timeOK(t string) bool {
	if len(t) != 20 || t[4] != '-' || t[7] != '-' || t[10] != 'T' || t[13] != ':' || t[16] != ':' || t[19] != 'Z' {
		return false
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
	}
	return true
}

func relPathOK(p string) bool {
	if len(p) > 512 {
		return false
	}
	segs := strings.Split(p, "/")
	if len(segs) > 8 {
		return false
	}
	for _, s := range segs {
		if !nameOK(s) {
			return false
		}
	}
	return true
}

// nameOK mirrors unixfs.rs name_ok: [A-Za-z0-9._-], 1..128 bytes, no leading dot.
func nameOK(s string) bool {
	if s == "" || len(s) > 128 || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// SignRecord signs a manifest, lease or vote object (without `sig`; integers as int64) with an Ed25519 key in the Rust
// writer's v1 form and returns the canonical bytes. It is for Go nodes signing their own leases (CSH-16) and for
// tests; it re-verifies its output, so it can never emit a record this package would refuse.
//
// Security: the caller's key never leaves memory here (CWE-522); the object is copied, never changed.
func SignRecord(obj map[string]any, ed ed25519.PrivateKey, now int64) ([]byte, error) {
	if _, has := obj["sig"]; has {
		return nil, errors.New("already_signed")
	}
	payload, err := Canonical(obj)
	if err != nil {
		return nil, err
	}
	pub := ed.Public().(ed25519.PublicKey)
	out := make(map[string]any, len(obj)+1)
	for k, v := range obj {
		out[k] = v
	}
	out["sig"] = map[string]any{"public_key": hex.EncodeToString(pub), "signature": hex.EncodeToString(ed25519.Sign(ed, payload))}
	b, err := Canonical(out)
	if err != nil {
		return nil, err
	}
	// SECURITY: self-check against the reader (NIST SI-7).
	switch obj["format"] {
	case Format:
		_, err = VerifyManifest(b, Policy{})
	case LeaseFormat:
		_, err = VerifyLease(b, Policy{}, now)
	case VoteFormat:
		_, err = VerifyVote(b, Policy{}, now)
	case BenchHostFormat: // NBS-46: a provider's card for its own model and hardware
		_, err = VerifyHostCard(b, Policy{})
	case BenchWitnessFormat: // NBS-35: a gateway says when it first saw a job
		_, err = VerifyBenchWitness(b, Policy{})
	case BenchClaimFormat: // NBS-36: a provider's short lease on one shard
		_, err = VerifyBenchClaim(b, Policy{})
	case BenchPartFormat: // NBS-36: a producer says which shard its result is
		_, err = VerifyBenchPart(b, Policy{})
	case BenchJobFormat: // NBS-35: a gateway hands one of its own jobs to the peers
		_, err = VerifyBenchJob(b, Policy{})
	default:
		err = errors.New("bad_format")
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}
