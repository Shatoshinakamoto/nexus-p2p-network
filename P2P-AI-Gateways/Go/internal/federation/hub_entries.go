package federation

// hub_entries.go — pure effective-trust entry planner extracted from
// gateway/federation_hub.go (`PRC-F-28d`, `NIST AC-4`).
//
// Security controls:
//   - Effective trust (NIST AC-4, CWE-200): a model lands on the "trusted" entry
//     only when the member is trusted at the hub AND reports private/trusted
//     nodes for it; members are never granted "private".
//   - Fail closed on exhausted quota, unreadable usage, zero concurrency, or
//     nesting depth exceeding maxDepth (CWE-400, CWE-835).
//
// Dependencies: Go standard library only.

// HubCapModelSummary holds one member-reported model and node counts by trust.
type HubCapModelSummary struct {
	Name        string
	ModelKey    string
	Digests     []string
	HighNodes   int // private + trusted nodes at the member
	PublicNodes int // public nodes at the member
}

// HubEntryPlan is the validated model list and unambiguous digest pins for one
// registry trust level.
type HubEntryPlan struct {
	Models  []string
	Digests map[string]string
}

// PlanHubEntries computes per-level registry entries ("trusted" / "public")
// without ever assigning "private".
func PlanHubEntries(
	memberIsTrusted bool,
	quota int64,
	usageUnavailable bool,
	maxConc int,
	depth int,
	maxDepth int,
	models []HubCapModelSummary,
) map[string]HubEntryPlan {
	out := map[string]HubEntryPlan{}
	// SECURITY: fail closed on exhausted quota, unreadable usage, zero slots, or excess depth.
	if quota <= 0 || usageUnavailable || maxConc <= 0 || depth > maxDepth {
		return out
	}
	add := func(lvl string, m HubCapModelSummary) {
		p := out[lvl]
		if p.Digests == nil {
			p.Digests = map[string]string{}
		}
		p.Models = append(p.Models, m.Name)
		if len(m.Digests) == 1 {
			p.Digests[m.ModelKey] = m.Digests[0]
		}
		out[lvl] = p
	}
	for _, m := range models {
		switch {
		case memberIsTrusted && m.HighNodes > 0:
			add("trusted", m)
		case m.HighNodes > 0 || m.PublicNodes > 0:
			add("public", m)
		}
	}
	return out
}
