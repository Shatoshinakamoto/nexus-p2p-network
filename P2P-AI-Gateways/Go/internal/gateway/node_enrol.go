// node_enrol.go - node enrolment helpers: protocol version negotiation (PRC-B-54) and the node's own job limits
// on the HTTP register/heartbeat path (PRC-B-52). Added 2026-12-12.
//
// Inputs: JSON bodies of POST /v1/nodes/register, /v1/nodes/heartbeat and /v1/node/hello (untrusted, but already
// past the enrollment-token check). Output: the chosen protocol version, or a stable refusal.
// Security: bounded whole-number parsing (CWE-20), unknown ranges refused with a fixed code and no internals
// (CWE-209), limits only narrow routing (NIST AC-6; they can never raise the gateway's own caps, SC-5/CWE-770).
// Attested hardware claims are NOT here: they need real TPM/GPU attestation (PRC-B-54 HW).
package gateway

import "math"

// Node protocol versions this gateway speaks (NODE-SPEC section 1.1). Only v1 exists today.
const (
	nodeProtoMin = 1
	nodeProtoMax = 1
)

// errUnsupportedProtocol is the stable error code a node gets when no version is common to both sides.
const errUnsupportedProtocol = "unsupported_protocol_version"

// enrolWhole returns v as an int when it is a whole JSON number in [lo, hi].
func enrolWhole(v any, lo, hi float64) (int, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || f != math.Trunc(f) || f < lo || f > hi {
		return 0, false
	}
	return int(f), true
}

// negotiateNodeProtocol picks the highest protocol version both sides support. A body with neither
// "protocol_min" nor "protocol_max" is a legacy node and gets v1 (backward compatible). A half-given or malformed
// range is a 400 invalid_request; a range with no overlap is a 426 with errUnsupportedProtocol.
// SECURITY: the answer depends only on two bounded integers; nothing else of the body is read.
func negotiateNodeProtocol(b Map) (int, *apiErr) {
	lov, hasLo := b["protocol_min"]
	hiv, hasHi := b["protocol_max"]
	if (!hasLo || lov == nil) && (!hasHi || hiv == nil) {
		return nodeProtoMin, nil
	}
	lo, ok1 := enrolWhole(lov, 1, 1000)
	hi, ok2 := enrolWhole(hiv, 1, 1000)
	if !ok1 || !ok2 || lo > hi {
		return 0, newErr(400, "invalid protocol version range", "invalid_request")
	}
	v := min(hi, nodeProtoMax)
	if v < lo || v < nodeProtoMin {
		return 0, newErr(426, "no common node protocol version", errUnsupportedProtocol)
	}
	return v, nil
}

const (
	// Max bounds for a node's own job limits (NODE-SPEC 7.1, PRC-B-52, PRC-F-30).
	maxNodeJobLimit   = 1024
	maxNodeRatePerMin = 100000
)

// nodeOwnLimits reads the node's own max_concurrent_jobs (1..1024) and rate_limit_per_min (1..100000) from a
// register or heartbeat body, the same bounds as the attach path (jobLimitsOf). Absent or null fields are "not
// reported" (0); a present but out-of-range or non-whole value is refused with ok=false.
func nodeOwnLimits(b Map) (jobs int, rate float64, ok bool) {
	if v, has := b["max_concurrent_jobs"]; has && v != nil {
		if jobs, ok = enrolWhole(v, 1, maxNodeJobLimit); !ok {
			return 0, 0, false
		}
	}
	if v, has := b["rate_limit_per_min"]; has && v != nil {
		r, ok2 := enrolWhole(v, 1, maxNodeRatePerMin)
		if !ok2 {
			return 0, 0, false
		}
		rate = float64(r)
	}
	return jobs, rate, true
}

// SetOwnLimits updates a node's own job limits (0 = leave as is). The scheduler already enforces them together
// with GATEWAY_NODE_MAX_INFLIGHT, so effective concurrency is min(gateway cap, node's own).
func (r *Registry) SetOwnLimits(n *Node, jobs int, rate float64) {
	if jobs == 0 && rate == 0 {
		return
	}
	r.mu.Lock()
	if jobs > 0 {
		n.JobLimit = jobs
	}
	if rate > 0 {
		n.RatePerMin = rate
	}
	r.mu.Unlock()
}
