// File: P2P-AI-Nodes/Go/quantity/quantity.go
// Purpose: numbers with a unit ("24GiB", "12.5MB/s", "20ms") for what a node says about itself (OMS-N2). The node uses
// it to check its own settings, the gateway to check what arrives, so both sides agree on every unit. The unit names
// are those of the one .nxs sheet format (nexus-engine docs/files/nxs-sheet-format.md, OMS-X1), nothing added.
//
// Inputs / trust boundary: Parse reads UNTRUSTED text (a node's capabilities message, an operator's config file).
// Outputs: an exact value in base units (bytes, seconds, bytes per second) or one of a few fixed errors.
//
// Security controls:
//   - CWE-1284: the caller names the dimension it expects; a time where a size belongs, a bare number or an unknown
//     unit is refused, never guessed or converted. "Mbit" and "Mbps" are refused with a hint, because taking them for
//     megabytes would be wrong by a factor of eight.
//   - CWE-20 / CWE-400 / CWE-1333: at most 32 bytes, plain decimal digits, no exponent, no sign, a linear parser (RE2).
//   - CWE-681 / CWE-190: values are exact fractions (math/big), never floats.
//   - CWE-117: errors never repeat the input.
//   - NIST SI-10 (input validation).
//
// Dependencies: Go standard library only.
package quantity

import (
	"errors"
	"math/big"
	"regexp"
	"strings"
)

// Dim is what a quantity measures.
type Dim int

// The dimensions a node may state.
const (
	Data Dim = iota + 1 // bytes
	Time                // seconds
	Rate                // bytes per second
)

// String names the dimension for people.
func (d Dim) String() string {
	switch d {
	case Data:
		return "an amount of data (for example 24GiB)"
	case Time:
		return "a time (for example 20ms)"
	case Rate:
		return "a data rate (for example 12.5MB/s)"
	}
	return "unknown"
}

// maxText is the longest accepted text, in bytes.
const maxText = 32

// Errors are fixed texts: safe to send back and to log (CWE-117).
var (
	ErrForm = errors.New("must be a number with a unit, like 24GiB, 12.5MB/s or 20ms")
	ErrUnit = errors.New("unknown unit: use B kB KB MB GB TB KiB MiB GiB TiB bit, ns us ms s min h d, or one of each as in MB/s")
	ErrBits = errors.New("unknown unit: write a line speed in bytes, 100 Mbit/s is 12.5MB/s")
)

// textRe: digits, an optional fraction, one optional space, a unit, optionally "/" and a unit.
var textRe = regexp.MustCompile(`^([0-9]{1,15}(?:\.[0-9]{1,9})?) ?([A-Za-zµ]{1,5})(?:/([A-Za-zµ]{1,5}))?$`)

// atoms holds each unit's dimension and size in base units, equal to nexus-engine crates/nexus-sheet/src/units.rs.
var atoms = map[string]struct {
	dim  Dim
	size *big.Rat
}{
	"ns": {Time, big.NewRat(1, 1_000_000_000)}, "us": {Time, big.NewRat(1, 1_000_000)}, "µs": {Time, big.NewRat(1, 1_000_000)},
	"ms": {Time, big.NewRat(1, 1000)}, "s": {Time, big.NewRat(1, 1)}, "min": {Time, big.NewRat(60, 1)},
	"h": {Time, big.NewRat(3600, 1)}, "d": {Time, big.NewRat(86400, 1)},
	"bit": {Data, big.NewRat(1, 8)}, "B": {Data, big.NewRat(1, 1)},
	"kB": {Data, big.NewRat(1000, 1)}, "KB": {Data, big.NewRat(1000, 1)}, "MB": {Data, big.NewRat(1_000_000, 1)},
	"GB": {Data, big.NewRat(1_000_000_000, 1)}, "TB": {Data, big.NewRat(1_000_000_000_000, 1)},
	"KiB": {Data, big.NewRat(1<<10, 1)}, "MiB": {Data, big.NewRat(1<<20, 1)}, "GiB": {Data, big.NewRat(1<<30, 1)},
	"TiB": {Data, big.NewRat(1<<40, 1)},
}

// Quantity is a checked value: exact, in base units, with the text it was read from.
type Quantity struct {
	base *big.Rat
	text string
}

// Parse reads text as a quantity of dimension want.
//
// Security: text is untrusted. Any other dimension, a missing or unknown unit, a sign, an exponent or stray characters
// are an error (CWE-1284, CWE-20). The error is one of the fixed texts above or names only the expected dimension.
func Parse(text string, want Dim) (Quantity, error) {
	if len(text) > maxText { // SECURITY: bounded before the pattern runs (CWE-400)
		return Quantity{}, ErrForm
	}
	m := textRe.FindStringSubmatch(text)
	if m == nil {
		return Quantity{}, ErrForm
	}
	a, ok := atoms[m[2]]
	if !ok {
		if l := strings.ToLower(m[2]); strings.HasSuffix(l, "bit") || strings.HasSuffix(l, "bps") {
			return Quantity{}, ErrBits
		}
		return Quantity{}, ErrUnit
	}
	dim, size := a.dim, new(big.Rat).Set(a.size)
	if m[3] != "" {
		b, okB := atoms[m[3]]
		if !okB {
			return Quantity{}, ErrUnit
		}
		if dim != Data || b.dim != Time {
			return Quantity{}, errors.New("must be " + want.String())
		}
		dim = Rate
		size.Quo(size, b.size)
	}
	if dim != want { // SECURITY: the wrong kind of number is refused, never read as the right one (CWE-1284)
		return Quantity{}, errors.New("must be " + want.String())
	}
	n, ok := new(big.Rat).SetString(m[1])
	if !ok {
		return Quantity{}, ErrForm
	}
	return Quantity{base: n.Mul(n, size), text: text}, nil
}

// IsZero reports whether q was never set or is zero.
func (q Quantity) IsZero() bool { return q.base == nil || q.base.Sign() == 0 }

// Text is the text q was read from ("" when unset). It passed the pattern, so it holds only digits, letters, ".", "/"
// and at most one space.
func (q Quantity) Text() string { return q.text }

// Base is the exact value in bytes, seconds or bytes per second. The caller owns the copy.
func (q Quantity) Base() *big.Rat {
	if q.base == nil {
		return new(big.Rat)
	}
	return new(big.Rat).Set(q.base)
}

// Cmp compares q with a whole number of base units: -1, 0 or +1.
func (q Quantity) Cmp(units int64) int { return q.Base().Cmp(new(big.Rat).SetInt64(units)) }
