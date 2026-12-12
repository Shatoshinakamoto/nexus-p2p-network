package federation

// nested.go (moved from package gateway federation_nested.go by ADR-051 R-3, 2026-12-12; no behaviour change) -- nested Federation Hubs, "gateways of gateways" (platform roadmap slice
// 7g, docs/features/federation-design.md section 9.3).
//
// Purpose: a Go gateway may run as a hub and as a member of another hub at once. The child hub's
// member client reports its pool upward like any member; its capacity record adds `gateways`
// (leaf gateways under it), `depth` (0 for a plain gateway, 1 + the deepest member for a hub) and
// `kind`. Every fed_infer carries `hub_path`, the ids of the hubs it passed (root first), so a
// loop between hubs is refused before any routing. This file holds the shared rules: the limits,
// the hub_path check, the request chain carried in the context from a member's fed_infer to its
// own hub's dispatch, and the nested facts a hub-member reports.
//
// Inputs / trust boundaries: hub_path in a signed fed_infer (from the hub above, verified by
// the member's strict verifier) and gateways/depth/kind in a member's capacity record (member
// data, self-reported). Both are bounded and pattern-checked before use.
//
// Security controls:
//   - CWE-835, CWE-400: a hub refuses a request whose hub_path holds its own id or already has 4
//     entries (failed_precondition / federation_loop), and a member record with depth above
//     MaxFederationDepth gets no routing entry, so a request crosses at most 4 hubs.
//   - CWE-20: hub_path is 1-4 distinct ids of [A-Za-z0-9._:-]{1,64}; gateways 1-100000, depth a
//     whole number, kind go, decentralized or hub; anything else refuses the command or record.
//   - NIST AC-4, CWE-807: nothing here raises trust. A child hub plans its members' work at the
//     level the request needs, raised to its own member minimum, so the effective level is the
//     lowest along the chain.
//   - Compatibility fail-safe: a hub announces "nested_v1" in its hello answer; a member adds the
//     new record fields only then, and a hub sends hub_path only to members whose record carried
//     depth, so older hubs and members keep working unchanged.
//
// Dependencies: Go standard library only. This leaf package imports nothing else of the gateway
// (internal/import_boundary_test.go in package gateway enforces it); nestedFacts, which needs fedHub, stays in
// package gateway (federation_nested.go).

import (
	"context"
	"regexp"
	"slices"
)

// IDRe is the pattern of the hub id, command ids, request ids and user pseudonyms. It keeps hub-supplied values
// short and printable before they reach a log (CWE-117). (Moved from federation_member.go.)
var IDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

const (
	// MaxFederationDepth is the deepest member record a hub routes (federation-design.md 9.3).
	MaxFederationDepth = 3
	// MaxHubPath bounds hub_path: at most 4 hubs on one request.
	MaxHubPath = 4
	// MaxGateways caps the gateways a member may report.
	MaxGateways = 100000
	// NestedFeature is the hello answer feature of a hub that takes the nested record fields.
	NestedFeature = "nested_v1"
	// TraceFeature is the hello answer feature of a hub that sends its trace context
	// ("traceparent") in fed_infer to members whose record carries trace_context (tracing.go).
	TraceFeature = "trace_v1"
	// LoopCode is the refusal code of a request that would loop between hubs.
	LoopCode = "federation_loop"
)

// HubKinds are the allowed `kind` values of a capacity record (display only).
var HubKinds = []string{"go", "decentralized", "hub"}

// Chain is what a member's fed_infer passes to its own hub's dispatch: the hubs the request
// already crossed and the hub user's pseudonym at the level above.
type Chain struct {
	Path []string
	User string
}

type chainKey struct{}

// WithChain returns ctx carrying the chain of a federated request.
func WithChain(ctx context.Context, c Chain) context.Context {
	return context.WithValue(ctx, chainKey{}, c)
}

// ChainFrom returns the chain in ctx (empty for a request from this hub's own users).
func ChainFrom(ctx context.Context) Chain {
	c, _ := ctx.Value(chainKey{}).(Chain)
	return c
}

// ParseHubPath checks a fed_infer hub_path: absent is nil; otherwise 1-4 distinct hub ids.
//
// SECURITY: an allow-list check on hub data (CWE-20); duplicates are a loop already (CWE-835).
func ParseHubPath(v any, has bool) ([]string, bool) {
	if !has {
		return nil, true
	}
	l, ok := v.([]any)
	if !ok || len(l) == 0 || len(l) > MaxHubPath {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, _ := x.(string)
		if !IDRe.MatchString(s) || slices.Contains(out, s) {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// Loops reports whether a hub with id self may not forward a request that crossed path.
func Loops(path []string, self string) bool {
	return len(path) >= MaxHubPath || slices.Contains(path, self)
}
