// Fuzz targets for gateway file/config decoders (PRC-A-26 / PRC-B-05).
// Trust boundary: operator- or peer-supplied documents. Invariant: never panic or hang.
// SECURITY: CWE-20 / CWE-400 / CWE-248; ASVS V5.1; NIST SI-10.
//
//	go test -run='^$' -fuzz=<Name> -fuzztime=20s ./internal/gateway
package gateway

import (
	"strings"
	"testing"
)

func FuzzParseRoutingProfile(f *testing.F) {
	for _, s := range []string{"", "{}", "null", "[]", `{"licence":{}}`, "\x00", "{\"a\":\"\x01\"}", strings.Repeat("[", 300)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseRoutingProfile(b) })
}

func FuzzParseReplayFleet(f *testing.F) {
	for _, s := range []string{"", "{}", "null", `{"light_on_ollama":1e999}`, `{"x":1}`, "\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseReplayFleet(strings.NewReader(s)) })
}

func FuzzParseReplayTrace(f *testing.F) {
	for _, s := range []string{"", "{}\n{}\n", "null\n", "\n\n", `{"at":-1}` + "\n", "\xff\n", strings.Repeat("a", 70000)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseReplayTrace(strings.NewReader(s)) })
}
