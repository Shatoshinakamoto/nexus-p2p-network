package attach

// wire.go -- pure node-attachment auth/envelope framing, capability clamping, naming, and
// result-verification helpers (moved from package gateway node_attach.go by ADR-051 R-3,
// PRC-F-28b, 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"math"
	"regexp"
	"strings"
)

// Domain tags, allow-lists, and numeric bounds for attached nodes (NODE-SPEC sections 3 & 7).
var (
	AuthTag = []byte("P2PNODE-AUTH-V1")
	CmdTag  = []byte("P2PNODE-CMD-V1")
	// PeerIDRe matches the NODE-SPEC peer id: the first 40 lowercase hex chars of sha256(pub).
	PeerIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// NodeNameBad replaces characters the registry name pattern does not allow.
	NodeNameBad = regexp.MustCompile(`[^\w .@-]`)
)

// MaxNodeTimingNs is 2^53-1, the largest whole number every node language holds exactly.
const MaxNodeTimingNs = 1<<53 - 1

// AuthBytes builds the transcript a node signs in /v1/node/auth (NODE-SPEC section 3).
func AuthBytes(cn, sn []byte, gatewayID string) []byte {
	out := append(append([]byte{}, AuthTag...), cn...)
	out = append(out, sn...)
	return append(out, gatewayID...)
}

// EnvelopeBytes builds the canonical byte transcript covered by a node command signature.
func EnvelopeBytes(gid string, issued, expires int64, nonce, payload []byte) []byte {
	return TaggedEnvelopeBytes(CmdTag, gid, issued, expires, nonce, payload)
}

// TaggedEnvelopeBytes builds a domain-separated command signature transcript (NIST SP 800-57).
func TaggedEnvelopeBytes(tag []byte, gid string, issued, expires int64, nonce, payload []byte) []byte {
	var b bytes.Buffer
	b.Write(tag)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(gid)))
	b.WriteString(gid)
	_ = binary.Write(&b, binary.BigEndian, issued)
	_ = binary.Write(&b, binary.BigEndian, expires)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(nonce)))
	b.Write(nonce)
	b.Write(payload)
	return b.Bytes()
}

// RegistryName returns the node's routing name: nodeName plus the first 6 hex chars of peerID,
// sanitized and capped at 64 bytes.
func RegistryName(nodeName, peerID string) string {
	if nodeName == "" {
		nodeName = "node"
	}
	name := NodeNameBad.ReplaceAllString(nodeName+"-"+peerID[:6], "_")
	if len(name) > 64 {
		name = name[len(name)-64:]
	}
	return name
}

// NodeTiming parses a node-reported backend timing as whole nanoseconds in [0, 2^53-1].
func NodeTiming(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || f < 0 || f > MaxNodeTimingNs || f != math.Trunc(f) {
		return 0, false
	}
	return int64(f), true
}

// JobLimitsOf parses capabilities.limits {max_concurrent_jobs, rate_limit_per_min} strictly.
func JobLimitsOf(v any) (int, float64) {
	m, _ := v.(map[string]any)
	whole := func(k string, max float64) float64 {
		f, ok := m[k].(float64)
		if !ok || f != math.Trunc(f) || f < 1 || f > max {
			return 0
		}
		return f
	}
	return int(whole("max_concurrent_jobs", 1024)), whole("rate_limit_per_min", 100000)
}

// WholeUpTo returns v when it is a whole number in [1, max], else 0 (CWE-20).
func WholeUpTo(v any, max float64) float64 {
	f, _ := v.(float64)
	if math.IsNaN(f) || f < 1 || f > max || f != math.Trunc(f) {
		return 0
	}
	return f
}

// ClampNum clamps a node-reported number to finite [0, max] (CWE-20).
func ClampNum(v any, max float64) float64 {
	f, _ := v.(float64)
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	return math.Min(f, max)
}

// ResultHashMatches checks got (hex SHA-256) against optional ev["result_sha256"] in constant time.
func ResultHashMatches(ev map[string]any, got string) bool {
	want, _ := ev["result_sha256"].(string)
	if want == "" {
		return true
	}
	wantLower := strings.ToLower(want)
	return len(got) == len(wantLower) && subtle.ConstantTimeCompare([]byte(got), []byte(wantLower)) == 1
}

// TokenEventsMatch checks received against optional whole-number ev["token_events"] in [0, 1e9].
func TokenEventsMatch(ev map[string]any, received int) bool {
	v, present := ev["token_events"]
	if !present {
		return true
	}
	n, ok := v.(float64)
	return ok && n >= 0 && n <= 1e9 && n == math.Trunc(n) && int(n) == received
}
