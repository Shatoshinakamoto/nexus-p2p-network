// Package dht — bencode.go
//
// Purpose: a bounded, fail-closed bencode (BitTorrent encoding) codec for the
// Mainline DHT (BEP-5) KRPC layer. Bencode is the wire encoding of every KRPC
// message, so this parser sits directly on the most hostile input surface in
// the DHT: arbitrary UDP datagrams from unauthenticated peers. It is
// deliberately a small, strict, allocation-bounded decoder rather than a
// general-purpose one.
//
// Inputs / outputs / trust boundary: Decode takes a single untrusted datagram
// payload ([]byte) and returns a Go value tree (int64, []byte, []any,
// map[string]any) or an error; Encode takes a trusted, code-built value tree and
// returns canonical bencode. Decoding never runs on partial input (a KRPC
// datagram is one complete message) and never trusts length or depth from the
// wire beyond the caps below.
//
// Security controls:
//   - Hard caps on input size, container depth and element count (CWE-400 /
//     CWE-770 resource exhaustion, CWE-674 uncontrolled recursion): a crafted
//     datagram cannot drive unbounded memory or stack use.
//   - Every length and integer is range- and overflow-checked before it is used
//     to slice or allocate (CWE-190 integer overflow, CWE-129 improper validation
//     of array index): a declared string length must fit the remaining buffer.
//   - Strict canonical form on decode where BEP-5 requires it: no leading zeros,
//     no "-0", integers only via 'i…e' (CWE-20 improper input validation),
//     trailing bytes after one top-level value are rejected.
//   - Encode emits canonical bencode with dictionary keys sorted by raw byte
//     order (BEP-5), so signed/compared messages are deterministic.
//   - No reflection, no third-party dependency: standard library only, matching
//     the minimal-dependency posture of this repository's other Go modules.
//
// Dependencies: Go standard library only (bytes, errors, fmt, sort, strconv).
package dht

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

// Decode limits. A Mainline DHT KRPC datagram is small (a few hundred bytes); a
// get_peers response with many compact nodes is the largest common case. These
// caps are generous for legitimate traffic yet strictly bound a hostile one.
const (
	// MaxBencodeBytes bounds a single datagram payload (CWE-400). Real KRPC
	// messages are well under 2 KiB; 64 KiB is the UDP practical ceiling.
	MaxBencodeBytes = 64 << 10
	// MaxBencodeDepth bounds nested containers (CWE-674 recursion). KRPC nests at
	// most dict -> dict/list -> scalars; 16 is far beyond any legitimate message.
	MaxBencodeDepth = 16
	// MaxBencodeElements bounds the total number of parsed values across the whole
	// message (CWE-770), so a datagram full of empty lists cannot explode element
	// counts even while staying under the byte cap.
	MaxBencodeElements = 8192
	// maxBencodeStringLen bounds a single bencoded string length before it is used
	// to slice the buffer (CWE-190/CWE-129); it can never exceed the input anyway.
	maxBencodeStringLen = MaxBencodeBytes
)

// ErrBencode is returned for any malformed or out-of-bounds input. Its message
// is generic and carries no attacker-controlled bytes (CWE-209 information
// exposure through an error message).
var ErrBencode = errors.New("bencode: malformed or out-of-bounds input")

// Decode parses one complete bencode value from buf and requires that the whole
// buffer is consumed (no trailing bytes). It returns one of: int64, []byte
// (bencoded strings are raw bytes, never assumed UTF-8), []any, or
// map[string]any with string keys.
//
// Security: fails closed on any cap breach, overflow, non-canonical integer, or
// trailing garbage (CWE-20/CWE-400/CWE-190/CWE-674). The input is never mutated.
func Decode(buf []byte) (any, error) {
	if len(buf) == 0 || len(buf) > MaxBencodeBytes {
		return nil, ErrBencode
	}
	d := &decoder{buf: buf}
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if d.pos != len(buf) {
		// Exactly one top-level value must consume the entire datagram; trailing
		// bytes are a sign of a malformed or smuggled message (CWE-20).
		return nil, ErrBencode
	}
	return v, nil
}

type decoder struct {
	buf      []byte
	pos      int
	elements int // total values parsed, bounded by MaxBencodeElements (CWE-770)
}

// value decodes one bencode value at the current position, tracking container
// depth to bound recursion (CWE-674).
func (d *decoder) value(depth int) (any, error) {
	if depth > MaxBencodeDepth {
		return nil, ErrBencode
	}
	d.elements++
	if d.elements > MaxBencodeElements {
		return nil, ErrBencode
	}
	if d.pos >= len(d.buf) {
		return nil, ErrBencode
	}
	switch c := d.buf[d.pos]; {
	case c == 'i':
		return d.integer()
	case c == 'l':
		return d.list(depth)
	case c == 'd':
		return d.dict(depth)
	case c >= '0' && c <= '9':
		return d.string()
	default:
		return nil, ErrBencode
	}
}

// integer decodes 'i<digits>e' with strict BEP-5 canonical rules: no leading
// zeros, no "-0", a lone "0" allowed. Parsed with ParseInt so overflow is an
// error, never a wrap (CWE-190).
func (d *decoder) integer() (int64, error) {
	// d.buf[d.pos] == 'i'
	end := bytes.IndexByte(d.buf[d.pos+1:], 'e')
	if end < 0 {
		return 0, ErrBencode
	}
	raw := d.buf[d.pos+1 : d.pos+1+end]
	if len(raw) == 0 {
		return 0, ErrBencode
	}
	// Canonical-form checks (CWE-20): reject "-0", "03", "-03"; allow "0" and "-1".
	s := string(raw)
	neg := false
	body := s
	if body[0] == '-' {
		neg = true
		body = body[1:]
		if body == "" || body == "0" { // "-" or "-0"
			return 0, ErrBencode
		}
	}
	if body == "" {
		return 0, ErrBencode
	}
	if len(body) > 1 && body[0] == '0' { // leading zero
		return 0, ErrBencode
	}
	for i := 0; i < len(body); i++ {
		if body[i] < '0' || body[i] > '9' {
			return 0, ErrBencode
		}
	}
	n, err := strconv.ParseInt(s, 10, 64) // overflow -> err, never wrap (CWE-190)
	if err != nil {
		return 0, ErrBencode
	}
	_ = neg
	d.pos += 1 + end + 1 // 'i' + digits + 'e'
	return n, nil
}

// string decodes '<len>:<bytes>'. len is parsed with overflow and bound checks
// before it is ever used to slice the buffer (CWE-190/CWE-129/CWE-400).
func (d *decoder) string() ([]byte, error) {
	colon := bytes.IndexByte(d.buf[d.pos:], ':')
	if colon < 0 {
		return nil, ErrBencode
	}
	lenRaw := d.buf[d.pos : d.pos+colon]
	if len(lenRaw) == 0 || len(lenRaw) > 19 { // 19 digits < max int64
		return nil, ErrBencode
	}
	// Canonical length: no leading zeros (except a lone "0").
	if len(lenRaw) > 1 && lenRaw[0] == '0' {
		return nil, ErrBencode
	}
	for i := 0; i < len(lenRaw); i++ {
		if lenRaw[i] < '0' || lenRaw[i] > '9' {
			return nil, ErrBencode
		}
	}
	n, err := strconv.Atoi(string(lenRaw))
	if err != nil || n < 0 || n > maxBencodeStringLen {
		return nil, ErrBencode
	}
	start := d.pos + colon + 1
	// start+n must not overflow and must fit the buffer (CWE-129/CWE-190).
	if start < 0 || start > len(d.buf) || n > len(d.buf)-start {
		return nil, ErrBencode
	}
	out := make([]byte, n)
	copy(out, d.buf[start:start+n]) // copy so the result never aliases the input
	d.pos = start + n
	return out, nil
}

// list decodes 'l…e'.
func (d *decoder) list(depth int) ([]any, error) {
	d.pos++ // 'l'
	out := []any{}
	for {
		if d.pos >= len(d.buf) {
			return nil, ErrBencode
		}
		if d.buf[d.pos] == 'e' {
			d.pos++
			return out, nil
		}
		v, err := d.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		if len(out) > MaxBencodeElements { // defence-in-depth (CWE-770)
			return nil, ErrBencode
		}
	}
}

// dict decodes 'd…e' with string keys. BEP-5 requires keys sorted and unique; we
// enforce strictly increasing raw-byte key order (CWE-20), which rejects both
// duplicate and out-of-order keys that could hide a smuggled value.
func (d *decoder) dict(depth int) (map[string]any, error) {
	d.pos++ // 'd'
	out := map[string]any{}
	var prevKey []byte
	havePrev := false
	for {
		if d.pos >= len(d.buf) {
			return nil, ErrBencode
		}
		if d.buf[d.pos] == 'e' {
			d.pos++
			return out, nil
		}
		// A key must be a bencoded string.
		if c := d.buf[d.pos]; c < '0' || c > '9' {
			return nil, ErrBencode
		}
		key, err := d.string()
		if err != nil {
			return nil, err
		}
		if havePrev && bytes.Compare(key, prevKey) <= 0 {
			return nil, ErrBencode // not strictly increasing => dup or unsorted
		}
		v, err := d.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out[string(key)] = v
		prevKey = key
		havePrev = true
		if len(out) > MaxBencodeElements {
			return nil, ErrBencode
		}
	}
}

// Encode serialises a trusted, code-built value tree into canonical bencode.
// Supported Go types: int, int64, string, []byte, []any, map[string]any (and
// map[string][]byte / map[string]string via the generic path). Any other type
// is an error (fail-closed, never a silent partial message).
//
// Security: dictionary keys are emitted in raw-byte sorted order so a signed or
// hashed message is deterministic regardless of Go map iteration order.
func Encode(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := encodeValue(&b, v, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func encodeValue(b *bytes.Buffer, v any, depth int) error {
	if depth > MaxBencodeDepth {
		return ErrBencode
	}
	switch t := v.(type) {
	case int:
		fmt.Fprintf(b, "i%de", t)
	case int64:
		fmt.Fprintf(b, "i%de", t)
	case string:
		fmt.Fprintf(b, "%d:", len(t))
		b.WriteString(t)
	case []byte:
		fmt.Fprintf(b, "%d:", len(t))
		b.Write(t)
	case []any:
		b.WriteByte('l')
		for _, e := range t {
			if err := encodeValue(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('e')
	case map[string]any:
		b.WriteByte('d')
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // raw-byte order (Go string compare) per BEP-5
		for _, k := range keys {
			fmt.Fprintf(b, "%d:", len(k))
			b.WriteString(k)
			if err := encodeValue(b, t[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('e')
	default:
		return fmt.Errorf("%w: unsupported encode type %T", ErrBencode, v)
	}
	return nil
}
