package federation

// operator.go -- ADR-051 R-3 leaf slice extracted from gateway/federation_hub_operator.go.
//
// Purpose: issuer URL validation and bounded fail-closed replay cache for operator access tokens
// on open federation hubs.
// Inputs / trust boundaries: issuer URLs come from configuration; jti strings come from verified
// operator tokens.
// Security controls: HTTPS-only URLs without userinfo/query/fragment (CWE-319, CWE-918); replay
// tracking prunes expired entries before refusing new tokens instead of clearing live entries
// (ADR-053, CWE-294, CWE-770).
// Dependencies: standard library only.

import "net/url"

const (
	// HubOperatorMaxKeys bounds the pinned account-service keys.
	HubOperatorMaxKeys = 8
	// HubOperatorMaxSeen bounds the operator token replay cache.
	HubOperatorMaxSeen = 4096
	// HubOperatorDefaultMax is the default member gateways allowed per person.
	HubOperatorDefaultMax = 3
)

// HTTPSIssuer reports whether s is an https URL with a host and no user info, query or fragment.
func HTTPSIssuer(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(s) <= 256
}

// OperatorSeen tracks operator token IDs (jti -> expiry unix seconds) without synchronization;
// callers guard it with their own mutex.
type OperatorSeen struct {
	max  int
	seen map[string]int64
}

// NewOperatorSeen allocates a bounded replay tracker with capacity max.
func NewOperatorSeen(max int) *OperatorSeen {
	return &OperatorSeen{max: max, seen: map[string]int64{}}
}

// Claim records jti until exp. It returns replay=true if already seen, or full=true if the table
// remains full after pruning entries expired at or before nowUnix.
func (s *OperatorSeen) Claim(jti string, exp, nowUnix int64) (replay bool, full bool) {
	if _, used := s.seen[jti]; used {
		return true, false
	}
	if len(s.seen) >= s.max {
		for id, e := range s.seen {
			if e <= nowUnix {
				delete(s.seen, id)
			}
		}
	}
	if len(s.seen) >= s.max {
		return false, true
	}
	s.seen[jti] = exp
	return false, false
}

// Len returns the number of entries currently recorded.
func (s *OperatorSeen) Len() int { return len(s.seen) }

// SetExpiry records or overrides jti's expiry (used by replay-limit tests).
func (s *OperatorSeen) SetExpiry(jti string, exp int64) { s.seen[jti] = exp }

// SetAllExpiry sets every recorded entry's expiry to exp (used by expiry-prune tests).
func (s *OperatorSeen) SetAllExpiry(exp int64) {
	for id := range s.seen {
		s.seen[id] = exp
	}
}
