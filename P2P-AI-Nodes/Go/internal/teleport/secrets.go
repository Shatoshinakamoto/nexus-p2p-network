package teleport

// secrets.go -- the secret scan: which files look like they hold a key or a password.
//
// Purpose: a pack must not spread keys to another machine by accident. Two kinds of rules look at every uncommitted file
// and at every file and message of a commit that no remote has yet: names that by custom hold secrets (secretName), and
// the shapes of known keys and tokens (keyRules). The names follow the list the owner's IDE uses for its checkpoints, so
// the same file counts as a secret in both programs.
//
// What a finding does: the pack is not made. A person can leave an uncommitted file out by name, and can say that a NAME
// is harmless (Options.NamesOK). There is no such answer for a detected key: it has to go.
//
// Limits: a scan finds known shapes only. A password in plain words, a key inside an archive or an encrypted file, and a
// key format nobody told it about pass. It is a safety net, not a promise.
//
// Inputs / trust boundaries: names and content of the person's files, untrusted. Outputs: path, line and kind of a
// finding; never any part of the content (CWE-532).
//
// Security controls: CWE-312 / CWE-522 / CWE-200 (keys do not leave the machine), CWE-1333 (Go's regexp runs in linear
// time), CWE-770 (files, findings and lines are capped).
//
// Dependencies: Go standard library.

import (
	"bytes"
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Finding is one place where the scan sees a secret.
type Finding struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"` // 0 when the name alone is the reason
	Kind string `json:"kind"`
	// Commit is set when the file (or the message) is in a commit that no remote has: leaving a file out cannot help.
	Commit bool `json:"commit,omitempty"`
	// Name is set when only the name looks like a secret.
	Name bool `json:"name,omitempty"`
}

const (
	maxFindings     = 200
	kindName        = "a name that usually holds a secret"
	kindIdentity    = "a 32-byte key in hex (such as a device identity key)"
	kindAssigned    = "a password or key with its value"
	kindURLPassword = "an address with a password in it"
)

var (
	secretDirs  = []string{".ssh", ".gnupg", "secrets", ".aws", ".docker", ".kube"}
	secretNames = []string{".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "credentials.json", ".envrc", "credentials",
		".credentials", ".pgpass", ".htpasswd", ".vault-token"}
	secretKeyFiles = []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
	secretExts     = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".env", ".ppk", ".p8", ".pkcs12", ".kubeconfig"}
	secretStems    = []string{"credentials", ".credentials", "secret", "secrets", "service-account", "service_account"}
	dataExts       = []string{".json", ".yml", ".yaml", ".toml", ".ini", ".xml", ".csv", ".txt", ".properties", ".conf"}
	envExamples    = []string{".env.example", ".env.sample", ".env.template"}
)

// secretName reports whether the name of a file is one that by custom holds a secret.
func secretName(p string) bool {
	parts := strings.Split(strings.ToLower(p), "/")
	last := parts[len(parts)-1]
	if slices.ContainsFunc(parts[:len(parts)-1], func(d string) bool { return slices.Contains(secretDirs, d) }) {
		return true
	}
	if strings.HasPrefix(last, ".env.") {
		return !slices.Contains(envExamples, last)
	}
	hasName := func(n string) bool { return last == n || strings.HasPrefix(last, n+".") }
	isKey := func(n string) bool {
		rest, ok := strings.CutPrefix(last, n)
		return ok && (rest == "" || strings.ContainsAny(rest[:1], "_-."))
	}
	ext := path.Ext(last)
	return slices.ContainsFunc(secretNames, hasName) || slices.ContainsFunc(secretKeyFiles, isKey) ||
		slices.ContainsFunc(secretExts, func(e string) bool { return strings.HasSuffix(last, e) }) ||
		(slices.Contains(dataExts, ext) && slices.Contains(secretStems, strings.TrimSuffix(last, ext))) ||
		(strings.HasPrefix(last, "client_secret") && ext == ".json")
}

// keyRule is one known shape. hints are plain texts of which at least one is in every match: the regular expression only
// runs when one is there, which keeps the scan fast. ok, when set, looks at the first group of a match.
type keyRule struct {
	kind  string
	hints []string
	re    *regexp.Regexp
	ok    func(value []byte) bool
}

var assignHints = []string{"assw", "ASSW", "ecret", "ECRET", "oken", "OKEN", "pi_key", "PI_KEY", "piKey", "pikey", "PIKEY",
	"pi-key", "ess_key", "ESS_KEY", "essKey", "ate_key", "ATE_KEY", "ateKey"}

var keyRules = []keyRule{
	{kind: "a private key", hints: []string{"PRIVATE KEY"},
		re: regexp.MustCompile(`-----BEGIN[ A-Z0-9_-]{0,60}PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,300}?[A-Za-z0-9+/]{40}`)},
	{kind: "a PuTTY private key", hints: []string{"PuTTY-User-Key-File-"}, re: regexp.MustCompile(`PuTTY-User-Key-File-[0-9]+:`)},
	{kind: "an age private key", hints: []string{"AGE-SECRET-KEY-"}, re: regexp.MustCompile(`AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{50}`)},
	{kind: "a GitHub token", hints: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60})`)},
	{kind: "a GitLab token", hints: []string{"glpat-", "gldt-", "glrt-"}, re: regexp.MustCompile(`\bgl(?:pat|dt|rt)-([A-Za-z0-9_-]{20,})`), ok: looksRandom},
	{kind: "a Slack token", hints: []string{"xox", "xapp-", "hooks.slack.com/"},
		re: regexp.MustCompile(`\b(?:xox[abeoprs]-[A-Za-z0-9-]{20}|xapp-[0-9]-[A-Za-z0-9-]{20}|hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20})`)},
	{kind: "a Google key", hints: []string{"AIza", "GOCSPX-"}, re: regexp.MustCompile(`\b(?:AIza[0-9A-Za-z_-]{35}|GOCSPX-[0-9A-Za-z_-]{28})`)},
	{kind: "an AWS key", hints: []string{"AKIA", "ASIA"}, re: regexp.MustCompile(`\b((?:AKIA|ASIA)[A-Z2-7]{16})\b`),
		ok: func(v []byte) bool { return !bytes.HasSuffix(v, []byte("EXAMPLE")) }}, // the made-up key of AWS's own manuals
	{kind: "an AWS secret", hints: []string{"ecret"}, re: regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s{0,3}[:=]\s{0,3}["']?([A-Za-z0-9/+]{40})\b`), ok: looksRandom},
	{kind: "an API key of an AI service", hints: []string{"sk-", "hf_", "gsk_", "xai-", "r8_"},
		re: regexp.MustCompile(`\b(?:sk-(?:ant-|proj-|svcacct-|admin-|or-v1-)?|hf_|gsk_|xai-|r8_)([A-Za-z0-9_-]{32,})`), ok: looksRandom},
	{kind: "a package registry token", hints: []string{"npm_", "pypi-", "rubygems_", "cio"},
		re: regexp.MustCompile(`\b(?:npm_|pypi-AgE|rubygems_|cio)([A-Za-z0-9_-]{32,})`), ok: looksRandom},
	{kind: "a payment service key", hints: []string{"_live_"}, re: regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{20}`)},
	{kind: "a P2P-AI account token", hints: []string{"p2pac_", "p2prt_"}, re: regexp.MustCompile(`\bp2p(?:ac|rt)_([A-Za-z0-9_-]{20,})`), ok: looksRandom},
	{kind: "a signed login token (JWT)", hints: []string{"eyJ"}, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}`)},
	{kind: kindURLPassword, hints: []string{"://"},
		re: regexp.MustCompile("[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\\s/:@\"'<>`]{0,100}:([^\\s/@\"'<>`]{6,200})@[A-Za-z0-9\\[]"), ok: realPassword},
	{kind: kindAssigned, hints: assignHints,
		re: regexp.MustCompile("(?i)(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_-]{0,20}[\"']?\\s{0,4}(?::=|=>|=|:)\\s{0,4}[\"'`]?([A-Za-z0-9+/=_~-]{20,200})"), ok: looksRandom},
}

// identityFile is a file that holds nothing but 64 hex characters: the form of this network's identity keys.
var identityFile = regexp.MustCompile(`^[0-9a-fA-F]{64}\s*$`)

// looksRandom tells a generated key from a word, a placeholder or a name in a program.
func looksRandom(v []byte) bool {
	var count [256]int
	digits, upper, lower, hexes := 0, 0, 0, 0
	for _, c := range v {
		count[c]++
		switch {
		case c >= '0' && c <= '9':
			digits++
			hexes++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		}
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hexes++
		}
	}
	bits := 0.0 // Shannon entropy per character
	for _, n := range count {
		if n > 0 {
			p := float64(n) / float64(len(v))
			bits -= p * math.Log2(p)
		}
	}
	if hexes == len(v) {
		return len(v) >= 32 && digits > 0 && digits < len(v) && bits >= 3
	}
	return digits >= 2 && upper >= 1 && lower >= 1 && bits >= 3.6
}

// realPassword tells a password in an address from the placeholders of manuals and test set-ups.
func realPassword(v []byte) bool {
	low := strings.ToLower(string(v))
	if slices.ContainsFunc([]string{"pass", "secret", "example", "changeme", "test", "user", "token", "xxx", "redacted"},
		func(w string) bool { return strings.Contains(low, w) }) {
		return false
	}
	return len(v) >= 8 && !strings.ContainsAny(low, "${}*%") && strings.ContainsAny(low, "0123456789") &&
		strings.ContainsAny(low, "abcdefghijklmnopqrstuvwxyz")
}

// ScanFile is the scan for other programs of this module (publishing a site, internal/peerhost): the name rule and the
// content rules on one file. rel is the slash-separated path below the scanned folder. No content is ever returned.
func ScanFile(rel string, b []byte) []Finding {
	out := scanContent(rel, b)
	if secretName(rel) {
		out = append(out, Finding{Path: rel, Kind: kindName, Name: true})
	}
	return out
}

// scanContent returns the keys it sees in one file, at most a few per kind.
func scanContent(p string, b []byte) []Finding {
	var out []Finding
	found := func(kind string, at int) {
		out = append(out, Finding{Path: p, Line: 1 + bytes.Count(b[:at], []byte("\n")), Kind: kind})
	}
	if len(b) <= 128 && identityFile.Match(b) && !hashFile(p) {
		found(kindIdentity, 0)
	}
	for _, r := range keyRules {
		if !slices.ContainsFunc(r.hints, func(h string) bool { return bytes.Contains(b, []byte(h)) }) {
			continue
		}
		n := 0
		for _, m := range r.re.FindAllSubmatchIndex(b, 1000) {
			if r.ok != nil && !r.ok(b[m[2]:m[3]]) {
				continue
			}
			if found(r.kind, m[0]); n >= 4 {
				break
			}
			n++
		}
	}
	return out
}

// hashFile reports names that hold a checksum, which has the same shape as an identity key.
func hashFile(p string) bool {
	return slices.Contains([]string{".sha256", ".sha256sum", ".sum", ".digest", ".hash"}, strings.ToLower(path.Ext(p)))
}
