package federation

// hub_audit.go — deterministic structured audit attribute builder extracted
// from gateway/federation_hub.go (`PRC-F-28d`).
//
// Security controls:
//   - Deterministic ordering (NIST AU-3): sorts extra keys alphabetically after
//     event and member_id so structured logs are stable and reproducible.
//   - Data minimization (CWE-532): callers pass IDs/counts only, never prompts,
//     answers, tokens, or private keys.
//
// Dependencies: Go standard library only.

import "sort"

// SortedAuditAttrs formats a structured federation hub audit attribute slice.
func SortedAuditAttrs(event, memberID string, fields map[string]any) []any {
	attrs := make([]any, 0, 4+len(fields)*2)
	attrs = append(attrs, "event", event, "member_id", memberID)
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		attrs = append(attrs, k, fields[k])
	}
	return attrs
}
