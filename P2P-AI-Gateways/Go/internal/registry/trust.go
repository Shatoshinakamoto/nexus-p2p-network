// trust.go — ADR-051 R-3 leaf: Trust level value type and allow-list parsing.
//
// Security controls:
//   - CWE-20: exact, case-sensitive allow-list ("Private" is refused).
//   - CWE-1188: zero value is TrustPublic (least trusted, fail closed).
//   - NIST AC-4: StricterTrust raises, never lowers, a required level.
//
// Dependencies: Go standard library only.
package registry

// Trust is a trust level. The zero value is TrustPublic (the least trusted level), so a node
// whose level was never set cannot meet a stricter requirement (fail closed).
type Trust uint32

const (
	TrustPublic  Trust = iota // anyone who enrolled; prompts may be read by strangers
	TrustTrusted              // a contributor the operator knows
	TrustPrivate              // the gateway operator's own node
)

// trustNames is the exact allow-list, in ascending order of trust.
var trustNames = [...]string{TrustPublic: "public", TrustTrusted: "trusted", TrustPrivate: "private"}

// String returns the level's wire name. An out-of-range value prints as "public", the level
// it is treated as everywhere else.
func (t Trust) String() string {
	if t > TrustPrivate {
		return trustNames[TrustPublic]
	}
	return trustNames[t]
}

// ParseTrust maps an exact level name to its Trust. ok is false for anything else, including
// different letter case and surrounding spaces.
//
// SECURITY: exact allow-list (CWE-20); a typo must be an error, never a weaker level.
func ParseTrust(s string) (t Trust, ok bool) {
	for i, n := range trustNames {
		if s == n {
			return Trust(i), true
		}
	}
	return TrustPublic, false
}

// Meets reports whether a node at level t may serve a request that needs required.
func (t Trust) Meets(required Trust) bool {
	if t > TrustPrivate { // never produced by SetTrust; treat as public (fail closed)
		t = TrustPublic
	}
	return t >= required
}

// StricterTrust returns the higher of two levels (used so a header can raise, never lower).
func StricterTrust(a, b Trust) Trust {
	if b > a && b <= TrustPrivate {
		return b
	}
	return a
}
