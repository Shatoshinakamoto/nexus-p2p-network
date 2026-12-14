// Fuzz target for the shared-board decoder (PRC-A-26 / PRC-B-05).
// SECURITY: peer-supplied bytes (CWE-20, CWE-400); decoder must never panic.
package syncfabric

import "testing"

func FuzzDecodeBoard(f *testing.F) {
	for _, s := range []string{"", "{}", "null", "[]", `{"x":1}`, "\x00\xff", `{"cards":null}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = DecodeBoard(b) })
}
