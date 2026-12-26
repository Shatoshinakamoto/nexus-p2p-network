package shareddoc

// place.go -- places in an order that never need to be numbered again: between two places there is always another one.
//
// A place is a text of digits 0-9A-Za-z that is compared like a word and never ends in 0. New places at an end count on in a
// six-digit number, so a long document that grows at its end keeps short places. A random part makes it unlikely that two
// people who write at one spot offline get the same place; if they do, the name of the item decides the order.
//
// Security: math/rand would do, but one source of random numbers is enough (crypto/rand). No input from outside is parsed here.

import (
	"crypto/rand"
	"math/big"
	"strings"
)

const (
	digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	width  = 6
	step   = 4000
)

func value(c byte) int { return strings.IndexByte(digits, c) }

func random(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return n / 2 // only the chance of a tie grows
	}
	return v.Int64()
}

// NumText writes n >= 0 with the digits above.
func NumText(n int64) string {
	if n <= 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 62 {
		b = append([]byte{digits[n%62]}, b...)
	}
	return string(b)
}

// head reads the first six digits of a place as a number.
func head(s string) (n int64) {
	for i := range width {
		n *= 62
		if i < len(s) {
			n += int64(value(s[i]))
		}
	}
	return n
}

func full(n int64) string {
	if n%62 == 0 { // a place never ends in 0
		n++
	}
	s := NumText(n)
	return strings.Repeat("0", width-len(s)) + s
}

const top = 62 * 62 * 62 * 62 * 62 * 62

// between returns a place after a and before b. "" means no border on that side.
func between(a, b string) string {
	jump := 1 + random(step)
	switch {
	case a == "" && b == "":
		return full(top/2 + jump)
	case b == "" && head(a)+jump+1 < top:
		return full(head(a) + jump + 1)
	case a == "" && head(b)-jump > 62:
		return full(head(b) - jump - 1)
	}
	if b != "" && a >= b { // two items at one place: right behind both
		b = ""
	}
	var out []byte
	open := b == "" // from here on every larger text is fine
	for i := 0; ; i++ {
		lo, hi := 0, 62
		if i < len(a) {
			lo = value(a[i])
		}
		if !open && i < len(b) {
			hi = value(b[i])
		}
		if hi-lo > 1 {
			// Somewhere in the middle half, so that two writers rarely meet.
			mid := lo + 1 + (hi-lo-1)/4 + int(random(int64((hi-lo-1)/2+1)))
			return string(append(out, digits[mid]))
		}
		out = append(out, digits[lo])
		open = open || hi > lo
	}
}
