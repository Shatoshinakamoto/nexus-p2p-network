// =============================================================================
// File: P2P-AI-Gateways/Go/internal/replayfilter/filter.go
// Purpose: Filters successful run replays into training rows only when
//          consented, witnessed, and value-stripped (ENW-28).
// Security:
//   - CWE-200 / CWE-359: rejects unconsented, unwitnessed, failed, or
//     raw-value-retaining traces before they can enter training corpora.
//   - NIST AU-10: records deterministic quarantine reason per rejected run.
// =============================================================================

package replayfilter

import "strings"

// ReplayRecord represents one candidate run trace for executor distillation.
type ReplayRecord struct {
	RunID         string
	Succeeded     bool
	Consented     bool
	Witnessed     bool
	ValueStripped bool
	Steps         []string
}

// Decision describes whether a replay record is accepted or quarantined.
type Decision struct {
	Accepted bool
	Reason   string
}

var secretHints = []string{"bearer ", "api_key=", "sk-", "password=", "token="}

// Evaluate applies strict ENW-28 admission checks.
func Evaluate(r ReplayRecord) Decision {
	if strings.TrimSpace(r.RunID) == "" || len(r.Steps) == 0 {
		return Decision{Reason: "empty_record"}
	}
	if !r.Succeeded {
		return Decision{Reason: "run_not_successful"}
	}
	if !r.Consented {
		return Decision{Reason: "missing_consent"}
	}
	if !r.Witnessed {
		return Decision{Reason: "missing_witness"}
	}
	if !r.ValueStripped {
		return Decision{Reason: "values_not_stripped"}
	}
	for _, step := range r.Steps {
		low := strings.ToLower(step)
		for _, hint := range secretHints {
			if strings.Contains(low, hint) {
				return Decision{Reason: "residual_secret_pattern"}
			}
		}
	}
	return Decision{Accepted: true, Reason: "accepted"}
}
