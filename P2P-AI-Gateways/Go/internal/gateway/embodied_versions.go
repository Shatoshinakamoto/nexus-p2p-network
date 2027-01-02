package gateway

// embodied_versions.go -- the order of app versions in the embodied commons (embodied_commons.go, row EMB-42 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md): a warning names the newest version on which a pack fails, and "10.0" is newer
// than "9.0", although it comes first as text.
//
// Inputs / trust boundary: version labels are free text of reporters, at most 40 characters of commonsVersionRe. Output:
// an order, nothing else. nexus-database orders them by the same rule (crates/nxdb/src/serve_votes.rs, cmp_versions).
//
// Security: digits are never turned into a number, so a long one cannot overflow (CWE-190). The order is total, so a
// listing and a warning do not depend on the order in which reports came in. One pass over the two labels (CWE-407).
//
// Dependencies: Go standard library only.

import "strings"

// compareAppVersions returns a negative number when version a is older than b, 0 when the labels are equal, and a positive
// number when a is newer.
//
// Runs of digits compare as numbers (1.9 before 1.10), the rest as text. A version that goes on with "-" and a letter is a
// pre-release, so older than one that ends there (2.0-beta before 2.0). Labels that this rule finds equal (1.1 and 1.01)
// compare as text. Versions are free text, so no rule is always right: 1.0a counts as newer than 1.0.
func compareAppVersions(a, b string) int {
	x, y := a, b
	for {
		if c := versionClass(x) - versionClass(y); c != 0 {
			return c
		}
		if x == "" || y == "" { // the same class, so both ended
			return strings.Compare(a, b)
		}
		switch {
		case isDigit(x[0]) && isDigit(y[0]):
			var m, n string
			m, x = cutNumber(x)
			n, y = cutNumber(y)
			if len(m) != len(n) { // without leading zeros the longer number is the larger one
				return len(m) - len(n)
			}
			if c := strings.Compare(m, n); c != 0 {
				return c
			}
		case x[0] != y[0]:
			return int(x[0]) - int(y[0])
		default:
			x, y = x[1:], y[1:]
		}
	}
}

// versionClass says how a version goes on from here: 0 with a pre-release tag, 1 it ends, 2 with anything else.
func versionClass(rest string) int {
	switch {
	case rest == "":
		return 1
	case len(rest) > 1 && rest[0] == '-' && ('a' <= rest[1]|0x20 && rest[1]|0x20 <= 'z'):
		return 0
	}
	return 2
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// cutNumber takes the digits off the front of s and returns them without leading zeros, and the rest.
func cutNumber(s string) (number, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return strings.TrimLeft(s[:i], "0"), s[i:]
}
