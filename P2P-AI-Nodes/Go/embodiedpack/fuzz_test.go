// Fuzz targets for untrusted-input decoders (PRC-A-26 / PRC-B-05).
// Trust boundary: bytes arriving from a peer, file or network. Invariant: the decoder must
// never panic or hang; it returns an error for anything it does not accept.
// SECURITY: CWE-20 / CWE-400 / CWE-248; ASVS V5.1; NIST SI-10. Run:
//   go test -run=^$ -fuzz=<Name> -fuzztime=20s <pkg>

package embodiedpack

import (
	"testing"
	"time"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{"", "{}", "null", "[]", `{"head":"","public_key":"","signature":"","segments":[]}`, `{"head":{},"public_key":1}`, "\x00\xff", `{"head":"{\"a\":1}","public_key":"zz","signature":"zz","segments":null}`} {
		f.Add([]byte(s))
	}
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, b []byte) {
		// SECURITY: a malformed pack must be rejected, never panic (CWE-248).
		_, _ = Parse(b, 0, now)
	})
}
