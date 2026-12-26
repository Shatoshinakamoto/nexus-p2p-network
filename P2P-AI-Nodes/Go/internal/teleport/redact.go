package teleport

// redact.go -- the secret scan of secrets.go for text that a person shows to somebody else (SHP-N13, SHP-N10).
//
// Purpose: a pack is refused when a key is in it. A conversation of many pages is not refused: the key is taken out and a
// note stands in its place, so that the rest can still be shown. The rules are the same ones.
//
// Inputs / trust boundaries: text of a conversation, untrusted. Outputs: the text without the keys, and the kinds of what
// was taken out; never the content (CWE-532).
//
// Security controls: CWE-200 / CWE-522 (keys do not leave the machine). A match is made longer until the token really
// ends, because some rules stop after the part that is enough to recognise a key; of a private key block everything up to
// its last line goes. The limits of secrets.go hold here too: only known shapes are found.
//
// Dependencies: Go standard library.

import (
	"bytes"
	"path"
	"slices"
)

// SecretName reports whether the name of a file (slashes between folders) is one that by custom holds a secret.
func SecretName(p string) bool { return secretName(path.Clean(p)) }

// tokenByte reports the characters keys and tokens are written with.
func tokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || bytes.IndexByte([]byte("_-+/=.~"), c) >= 0
}

// RedactSecrets returns s with every key the scan knows replaced by a note, and the kinds of what it replaced.
func RedactSecrets(s string) (string, []string) {
	b, kinds := []byte(s), []string(nil)
	for _, r := range keyRules {
		if !slices.ContainsFunc(r.hints, func(h string) bool { return bytes.Contains(b, []byte(h)) }) {
			continue
		}
		var out []byte
		last := 0
		for _, m := range r.re.FindAllSubmatchIndex(b, -1) {
			from, to := m[0], m[1]
			if from < last || r.ok != nil && !r.ok(b[m[2]:m[3]]) {
				continue
			}
			switch r.kind {
			case "a private key", "a PuTTY private key":
				to = len(b) // SECURITY: without a last line the rest of the text may be the rest of the key
				if i := bytes.Index(b[m[1]:], []byte("-----END")); i >= 0 {
					to = m[1] + i + len("-----END")
					if j := bytes.IndexByte(b[to:], '\n'); j >= 0 {
						to += j
					} else {
						to = len(b)
					}
				}
			case kindURLPassword:
				from, to = m[2], m[3] // the address itself may stay
			case kindAssigned:
				from = m[2]
				fallthrough
			default:
				for to < len(b) && tokenByte(b[to]) {
					to++
				}
			}
			out = append(append(out, b[last:from]...), "[removed: "+r.kind+"]"...)
			last = to
			kinds = append(kinds, r.kind)
		}
		if last > 0 {
			b = append(out, b[last:]...)
		}
	}
	return string(b), kinds
}
