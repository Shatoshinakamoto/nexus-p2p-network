// Fuzz targets for untrusted-input decoders (PRC-A-26 / PRC-B-05).
// Trust boundary: bytes arriving from a peer, file or network. Invariant: the decoder must
// never panic or hang; it returns an error for anything it does not accept.
// SECURITY: CWE-20 / CWE-400 / CWE-248; ASVS V5.1; NIST SI-10. Run:
//   go test -run=^$ -fuzz=<Name> -fuzztime=20s <pkg>

package labattest

import "testing"

func FuzzVerify(f *testing.F) {
	f.Add("00", "", "")
	f.Add("zz", "e30=", "00")
	f.Add("0000000000000000000000000000000000000000000000000000000000000000", "bnVsbA==", "00")
	f.Fuzz(func(t *testing.T, pub, rec, sig string) {
		_, _ = Verify(pub, map[string]any{"record_b64": rec, "sig": sig})
	})
}
