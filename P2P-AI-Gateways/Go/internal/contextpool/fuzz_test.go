// Fuzz target for the vector decoder (PRC-A-26 / PRC-B-05).
// SECURITY: untrusted base64 from peers (CWE-20, CWE-190); must never panic.
package contextpool

import "testing"

func FuzzDecodeVec(f *testing.F) {
	f.Add("", 4)
	f.Add("AAAAAAAAAAA=", 4)
	f.Add("////", 0)
	f.Add("!!!", -1)
	f.Fuzz(func(t *testing.T, s string, dims int) { _, _ = DecodeVec(s, dims) })
}
