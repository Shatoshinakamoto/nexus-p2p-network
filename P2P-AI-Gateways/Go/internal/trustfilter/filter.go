// =============================================================================
// File: P2P-AI-Gateways/Go/internal/trustfilter/filter.go
// Purpose: Enforces trust-level routing isolation (private/trusted/public) so
//          requests never fall onto lower-trust nodes or mixed-trust pools
//          (docs/security-model.md:22).
// Security:
//   - CWE-863 / NIST AC-4: fail-closed on unknown trust labels; pool trust is
//     strictly the minimum trust of all members.
// =============================================================================

package trustfilter

import (
	"errors"
	"strings"
)

// Level ranks node and request trust tiers.
type Level int

const (
	LevelUnknown Level = iota
	LevelPublic
	LevelTrusted
	LevelPrivate
)

// ErrInvalidLevel is returned for unrecognized trust tier labels.
var ErrInvalidLevel = errors.New("trustfilter: unknown trust level")

// ParseLevel maps canonical lowercase labels to trust tiers.
func ParseLevel(raw string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "public":
		return LevelPublic, nil
	case "trusted":
		return LevelTrusted, nil
	case "private":
		return LevelPrivate, nil
	default:
		return LevelUnknown, ErrInvalidLevel
	}
}

// PoolTrust returns the minimum trust tier across members (LevelUnknown if empty or any unknown).
func PoolTrust(members []Level) Level {
	if len(members) == 0 {
		return LevelUnknown
	}
	min := members[0]
	for _, m := range members {
		if m == LevelUnknown {
			return LevelUnknown
		}
		if m < min {
			min = m
		}
	}
	return min
}

// Candidate describes one eligible node or pool.
type Candidate struct {
	ID      string
	Members []Level
}

// FilterEligible keeps strictly candidates whose minimum member trust >= required.
func FilterEligible(required Level, candidates []Candidate) []Candidate {
	if required == LevelUnknown {
		return nil
	}
	out := make([]Candidate, 0, len(candidates))
	for _, c := range candidates {
		pt := PoolTrust(c.Members)
		if pt != LevelUnknown && pt >= required {
			out = append(out, c)
		}
	}
	return out
}
