package teleport

// ci.go -- what the local-CI runners of a fleet (internal/fleetci, SHP-N14) take from this package besides packs: the words
// of a refusal with their sentences, and the key shapes of the secret scan, used here to black out keys in a log.
//
// Inputs / trust boundaries: words and logs are untrusted. Outputs: fixed sentences; the log without the keys it showed.
// Security controls: CWE-117 (only known words are explained), CWE-532 / CWE-200 (keys do not leave in a log), CWE-1333
// (linear-time expressions). Dependencies: Go standard library.

import (
	"bytes"
	"regexp"
	"slices"
)

// Explain returns the sentence for a refusal word that came from another machine. known is false for any other text.
func Explain(word string) (sentence string, known bool) {
	if !slices.Contains(refusalWords, word) {
		return "", false
	}
	return refusalText(word), true
}

// keyBlock is a private key with everything up to its end line, or to the end of the text. keyRest is the end of one whose
// beginning was cut off.
var (
	keyBlock = regexp.MustCompile(`-----BEGIN[ A-Z0-9_-]{0,60}PRIVATE KEY(?: BLOCK)?-----(?:[^-]|-[^-]|--[^-]|---[^-]|----[^-])*(?:-----END[ A-Z0-9_-]{0,60}-----)?`)
	keyRest  = regexp.MustCompile(`^(?:[^-]|-[^-]|--[^-]|---[^-]|----[^-])*-----END[ A-Z0-9_-]{0,60}PRIVATE KEY(?: BLOCK)?-----`)
)

// Redact replaces everything in b that the secret scan takes for a key or a password by its kind, for example
// "[a GitHub token]". It returns a new slice.
//
// Security: CWE-532; the same shapes as the scan and the same limit: a password in plain words is not recognized. A match
// is widened to the whole word, because some shapes only describe the beginning of a key.
func Redact(b []byte) []byte {
	out := keyRest.ReplaceAll(b, []byte("[a private key]"))
	out = keyBlock.ReplaceAll(out, []byte("[a private key]"))
	word := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || bytes.IndexByte([]byte("_-+/=.~"), c) >= 0
	}
	for _, r := range keyRules {
		if !slices.ContainsFunc(r.hints, func(h string) bool { return bytes.Contains(out, []byte(h)) }) {
			continue
		}
		var next []byte
		at := 0
		for _, m := range r.re.FindAllSubmatchIndex(out, -1) {
			if m[0] < at || (r.ok != nil && !r.ok(out[m[2]:m[3]])) {
				continue
			}
			end := m[1]
			for end < len(out) && word(out[end]) {
				end++
			}
			next = append(append(append(next, out[at:m[0]]...), '['), r.kind...)
			next, at = append(next, ']'), end
		}
		out = append(next, out[at:]...)
	}
	return out
}
