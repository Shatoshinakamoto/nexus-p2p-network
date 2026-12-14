// Package receiptlog verifies the receipt transparency log of the embodied P2P-AI network (row EMB-46 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/receipt-transparency-log.md). The log itself runs
// on the P2P-AI-Private master (master/registry/src/receipt_log.ts); this public package is what every node, gateway or
// person uses to check it, so nobody has to trust the master's word.
//
// What it checks:
//   - a signed tree head (STH): Ed25519 by a pinned log key over "P2P-RECEIPT-LOG-STH-V1\n" + canonical JSON
//     {"kind":"receipt_log_sth","root":hex,"size":n,"timestamp":s,"v":1} (keys sorted, no spaces);
//   - an inclusion proof: a receipt digest is leaf `index` of the tree of `size` leaves with that root
//     (RFC 9162 section 2.1.3.2; leaf hash = SHA-256(0x00 || digest), node = SHA-256(0x01 || left || right));
//   - a consistency proof: the tree of `second` leaves extends the tree of `first` leaves without changing it
//     (RFC 9162 section 2.1.4.2). A client that keeps its last STH and checks consistency to each new one catches a
//     log that rewrote history (NIST AU-9, AU-10).
//
// Inputs / trust boundary: STHs and proofs come from the network (untrusted); the pinned log keys are the caller's
// configuration. Security controls: domain-separated Ed25519 (CWE-347, NIST SC-13); strict JSON with an exact key set
// (CWE-20); bounded proof lengths (CWE-400); every function fails closed with false or an error (CWE-636).
//
// Dependencies: Go standard library only. The bytes are pinned by testdata/receipt-log-vector.json, written by the
// TypeScript log's own test (UPDATE_VECTOR=1 there).
package receiptlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// STHPrefix domain-separates tree-head signatures.
const STHPrefix = "P2P-RECEIPT-LOG-STH-V1\n"

// maxProof bounds a proof: a tree of 2^63 leaves needs at most 64 hashes (consistency at most 2*64).
const maxProof = 128

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrBad is returned for any malformed or wrongly signed tree head.
var ErrBad = errors.New("bad_sth")

// STH is a verified signed tree head.
type STH struct {
	Size      uint64
	Root      [32]byte
	Timestamp int64
}

type sthBody struct {
	V         int    `json:"v"`
	Kind      string `json:"kind"`
	Size      uint64 `json:"size"`
	Root      string `json:"root"`
	Timestamp int64  `json:"timestamp"`
}

type sthDoc struct {
	STH    json.RawMessage `json:"sth"`
	Sig    string          `json:"sig"`
	LogKey string          `json:"log_key"`
}

// VerifySTH checks a signed tree head document (GET /v1/receipts/sth) against the pinned log keys (hex).
//
// Errors: ErrBad for a malformed document, an unknown log key or a bad signature.
func VerifySTH(doc []byte, logKeys []string) (*STH, error) {
	if len(doc) == 0 || len(doc) > 4096 {
		return nil, ErrBad
	}
	var d sthDoc
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, ErrBad
	}
	var b sthBody
	d2 := json.NewDecoder(bytes.NewReader(d.STH))
	d2.DisallowUnknownFields()
	if err := d2.Decode(&b); err != nil || b.V != 1 || b.Kind != "receipt_log_sth" || !hex64.MatchString(b.Root) || b.Timestamp <= 0 {
		return nil, ErrBad
	}
	// SECURITY: the key must be pinned by the caller (deny by default, CWE-345).
	pinned := false
	for _, k := range logKeys {
		if strings.EqualFold(strings.TrimSpace(k), d.LogKey) {
			pinned = true
		}
	}
	pk, err := hex.DecodeString(d.LogKey)
	sig, err2 := hex.DecodeString(d.Sig)
	if !pinned || err != nil || err2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return nil, ErrBad
	}
	// SECURITY: re-build the canonical bytes from the parsed values (keys sorted, no spaces) and verify the
	// domain-separated signature over them (CWE-347).
	canon := fmt.Sprintf(`{"kind":"receipt_log_sth","root":"%s","size":%d,"timestamp":%d,"v":1}`, b.Root, b.Size, b.Timestamp)
	if !ed25519.Verify(ed25519.PublicKey(pk), []byte(STHPrefix+canon), sig) {
		return nil, ErrBad
	}
	s := &STH{Size: b.Size, Timestamp: b.Timestamp}
	r, _ := hex.DecodeString(b.Root)
	copy(s.Root[:], r)
	return s, nil
}

func leafHash(d []byte) [32]byte {
	return sha256.Sum256(append([]byte{0}, d...))
}

func nodeHash(l, r [32]byte) [32]byte {
	b := make([]byte, 0, 65)
	b = append(b, 1)
	b = append(b, l[:]...)
	b = append(b, r[:]...)
	return sha256.Sum256(b)
}

func decodeProof(p []string) ([][32]byte, bool) {
	if len(p) > maxProof {
		return nil, false
	}
	out := make([][32]byte, len(p))
	for i, h := range p {
		if !hex64.MatchString(h) {
			return nil, false
		}
		b, _ := hex.DecodeString(h)
		copy(out[i][:], b)
	}
	return out, true
}

// VerifyInclusion reports whether the receipt digest (32 bytes) is leaf `index` of the tree of `size` leaves with
// `root`, given the audit path (hex hashes). RFC 9162 section 2.1.3.2.
func VerifyInclusion(digest []byte, index, size uint64, proof []string, root [32]byte) bool {
	path, ok := decodeProof(proof)
	if !ok || len(digest) != 32 || index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leafHash(digest)
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn%2 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn%2 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// VerifyConsistency reports whether the tree of `second` leaves with root2 extends the tree of `first` leaves with
// root1, given the consistency proof (hex hashes). RFC 9162 section 2.1.4.2.
func VerifyConsistency(first, second uint64, proof []string, root1, root2 [32]byte) bool {
	path, ok := decodeProof(proof)
	if !ok || first == 0 || first > second {
		return false
	}
	if first == second {
		return len(path) == 0 && root1 == root2
	}
	if first&(first-1) == 0 {
		path = append([][32]byte{root1}, path...)
	}
	if len(path) == 0 {
		return false
	}
	fn, sn := first-1, second-1
	for fn%2 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := path[0], path[0]
	for _, c := range path[1:] {
		if sn == 0 {
			return false
		}
		if fn%2 == 1 || fn == sn {
			fr = nodeHash(c, fr)
			sr = nodeHash(c, sr)
			for fn%2 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = nodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == root1 && sr == root2
}
