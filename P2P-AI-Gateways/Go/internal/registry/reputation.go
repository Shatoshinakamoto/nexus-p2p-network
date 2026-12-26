// reputation.go — ADR-051 R-3 leaf: reputation config, record types, bounds and pure scoring/decay math.
//
// Security controls:
//   - CWE-400 / CWE-770: MaxRepEntries and MaxRepFileBytes bound state and file reads.
//   - CWE-20 / CWE-117: MaxStrikeWeight bounds strikes; RepWhyRe allow-lists reasons.
//
// Dependencies: Go standard library only.
package registry

import (
	"math"
	"regexp"
)

const (
	// RepPriorGood and RepPriorBad are the record every node starts from: score 1/5 = 0.2 (slow start).
	RepPriorGood = 1.0
	RepPriorBad  = 4.0
	// RepFault is the weight of one failed request; a completed request weighs 1.
	RepFault = 3.0
	// RepMinEvidence is how much record (good + bad, after decay) a node needs before it can be quarantined, so a
	// new node is not quarantined for its first failure.
	RepMinEvidence = 10.0
	// MaxRepEntries bounds the records (CWE-770); several times maxAttachedPeers.
	MaxRepEntries = 4096
	// MaxRepFileBytes bounds the state file read at start (CWE-400).
	MaxRepFileBytes = 4 << 20
	// MaxStrikeWeight bounds one Strike (CWE-20).
	MaxStrikeWeight = 100.0
	// WReputation is the weight of the reputation component in scoreLocked (public nodes, reputation on).
	WReputation = 30.0
)

// RepWhyRe is the allow-list for a Strike reason: a short fixed word from the gateway's own code (CWE-117).
var RepWhyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// ReputationConfig holds the reputation knobs (GATEWAY_REPUTATION*).
type ReputationConfig struct {
	On          bool    // GATEWAY_REPUTATION: score, slow-start and quarantine public nodes
	HalfLifeSec float64 // GATEWAY_REPUTATION_HALF_LIFE_DAYS in seconds: good and bad halve this often
	Threshold   float64 // GATEWAY_REPUTATION_QUARANTINE: quarantine below this score (with enough record)
	File        string  // GATEWAY_REPUTATION_FILE: where records are kept across restarts; empty = memory only
}

// RepEntry is one node's record. Good and Bad are decayed to At (registry clock).
type RepEntry struct {
	Good, Bad float64
	At        float64
	Strikes   int    // strikes from the gateway's checks (canary, duplicate, digest), never decayed
	LastWhy   string // reason of the newest strike or quarantine
	// QuarantinedAt is when reputation quarantined the node (registry clock); 0 = not by reputation.
	QuarantinedAt float64
	Dirty         bool
}

// Score is the record's score in (0, 1).
func (e *RepEntry) Score() float64 {
	return (e.Good + RepPriorGood) / (e.Good + e.Bad + RepPriorGood + RepPriorBad)
}

// Decay brings Good and Bad to now with the half-life hl.
func (e *RepEntry) Decay(now, hl float64) {
	if hl > 0 && now > e.At {
		f := math.Exp2(-(now - e.At) / hl)
		e.Good, e.Bad = e.Good*f, e.Bad*f
	}
	e.At = now
}

// RepFileRecord is one record in GATEWAY_REPUTATION_FILE. Good and Bad are decayed to SavedUnix (wall clock),
// because the registry clock is monotonic and does not survive a restart.
type RepFileRecord struct {
	Good        float64 `json:"good"`
	Bad         float64 `json:"bad"`
	Strikes     int     `json:"strikes"`
	LastWhy     string  `json:"last_reason,omitempty"`
	Quarantined bool    `json:"quarantined,omitempty"`
}

// RepFile is the versioned persistence envelope for GATEWAY_REPUTATION_FILE.
type RepFile struct {
	Version   int                      `json:"version"`
	SavedUnix int64                    `json:"saved_unix"`
	Nodes     map[string]RepFileRecord `json:"nodes"`
}
