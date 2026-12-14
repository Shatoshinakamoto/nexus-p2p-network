// Fuzz targets for untrusted-input decoders (PRC-A-26 / PRC-B-05).
// Trust boundary: bytes arriving from a peer, file or network. Invariant: the decoder must
// never panic or hang; it returns an error for anything it does not accept.
// SECURITY: CWE-20 / CWE-400 / CWE-248; ASVS V5.1; NIST SI-10. Run:
//   go test -run=^$ -fuzz=<Name> -fuzztime=20s <pkg>

package receiptlog

import "testing"

func FuzzVerifySTH(f *testing.F) {
	for _, s := range []string{"", "{}", "null", `{"sth":{},"sig":"","log_key":""}`, `{"sth":"x","sig":1}`, "\x00\xff", `{"sth":{"size":18446744073709551615},"sig":"zz","log_key":"zz"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = VerifySTH(b, []string{"00"}) })
}

func FuzzVerifyProofs(f *testing.F) {
	f.Add(uint64(0), uint64(0), "00")
	f.Add(uint64(5), uint64(3), "zz")
	f.Add(^uint64(0), ^uint64(0), "")
	f.Fuzz(func(t *testing.T, idx, size uint64, p string) {
		// SECURITY: extreme indices/sizes must not overflow or loop forever (CWE-190).
		var root [32]byte
		_ = VerifyInclusion(make([]byte, 32), idx, size, []string{p}, root)
		_ = VerifyConsistency(idx, size, []string{p}, root, root)
	})
}
