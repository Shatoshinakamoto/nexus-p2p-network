// Fuzz targets for untrusted-input decoders (PRC-A-26 / PRC-B-05).
// Trust boundary: bytes arriving from a peer, file or network. Invariant: the decoder must
// never panic or hang; it returns an error for anything it does not accept.
// SECURITY: CWE-20 / CWE-400 / CWE-248; ASVS V5.1; NIST SI-10. Run:
//   go test -run=^$ -fuzz=<Name> -fuzztime=20s <pkg>

package embodiedscope

import (
	"testing"
	"time"
)

func seeds(f *testing.F) {
	for _, s := range []string{"", "{}", "null", "[]", `{"scope":"{}","sig":"00"}`, `{"scope":123}`, "\x00\xff", `{"scope":"{\"a\":{\"b\":[1,2,3]}}"}`} {
		f.Add([]byte(s))
	}
}

func FuzzParse(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) })
}

func FuzzParseRevocations(f *testing.F) {
	seeds(f)
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseRevocations(b, []string{"00"}, now) })
}
