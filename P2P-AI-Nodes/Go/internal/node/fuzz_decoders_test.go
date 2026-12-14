// Fuzz targets for untrusted-input decoders (PRC-A-26 / PRC-B-05).
// Trust boundary: bytes arriving from a peer, file or network. Invariant: the decoder must
// never panic or hang; it returns an error for anything it does not accept.
// SECURITY: CWE-20 / CWE-400 / CWE-248; ASVS V5.1; NIST SI-10. Run:
//   go test -run=^$ -fuzz=<Name> -fuzztime=20s <pkg>

package node

import (
	"strings"
	"testing"
	"time"
)

func FuzzParseJoinFile(f *testing.F) {
	for _, s := range []string{"", "{}", "null", "[]", `{"x":1}`, "\x00\xff", strings.Repeat("{", 500)} {
		f.Add(s)
	}
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseJoinFile(strings.NewReader(s), now) })
}
