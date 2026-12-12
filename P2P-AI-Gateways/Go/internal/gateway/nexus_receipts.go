// File: P2P-AI-Gateways/Go/internal/gateway/nexus_receipts.go (ADR-061 NI1: NEXUS answer receipts and savings)
// Purpose: keeps what a NEXUS node reported about one answer (the token ledger `nexus_tokens` and the receipt
//
//	`nexus_receipt`: execution and runtime mode, quality tier, prefix hash, elapsed time, images de-duplicated) on
//	the job record, shows it to the job's own key on GET /v1/jobs/{id} and in the stream's `: p2p` comment, adds
//	the key's tokens saved this month to GET /v1/usage, and (operator option C1 B,
//	GATEWAY_NEXUS_RECEIPTS_ADMIN=on) lists recent receipts to admins at GET /v1/admin/nexus/receipts.
//
// Inputs: the completed event of an attached node (untrusted node input), the job record, the key.
// Outputs: the job's `nexus` field {original, packed, saved, receipt}; usage fields nexus_tokens_saved and
//
//	nexus_tokens_original; the admin list.
//
// Security controls:
//   - Every field is validated again here (closed patterns, whole numbers in range); anything else is dropped
//     (CWE-20). Receipts are recorded only for NEXUS nodes (model_engine nexus-proxy) or native `nexus/` models, so an
//     ordinary node cannot pose as NEXUS in the inspector (CWE-345). Values are still what the node reported, shown
//     as reported, not as proof (design s6).
//   - No node id, address, cluster member or session id: the receipt names the answer only (CWE-200). Job records stay
//     owner-only (existing GET /v1/jobs check, CWE-639); the admin list holds job id, model, tier, engine, time and
//     the receipt, never prompt or answer text or the owner key (CWE-359), and is off by default (NIST AC-3, AC-6).
//   - The monthly savings tally is per key, in memory, bounded by the key count (CWE-400).
//
// Dependencies: Go standard library only.
package gateway

import (
	"math"
	"net/http"
	"regexp"
	"sort"
	"time"
)

// nexusReceiptField is the completed-event record with a NEXUS answer receipt (node nexus_receipt.go).
const nexusReceiptField = "nexus_receipt"

var (
	nexusReceiptWord = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,23}$`)
	nexusReceiptHex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// nexusReceiptOf validates a node-reported receipt (JSON numbers are float64). nil when no valid field is left.
// SECURITY: untrusted node input; closed patterns and ranges only (CWE-20).
func nexusReceiptOf(v any) Map {
	m, _ := v.(Map)
	if m == nil {
		return nil
	}
	out := Map{}
	for _, k := range []string{"execution_mode", "runtime_mode", "quality_tier"} {
		if s, ok := m[k].(string); ok && nexusReceiptWord.MatchString(s) {
			out[k] = s
		}
	}
	if s, ok := m["prefix_hash"].(string); ok && nexusReceiptHex.MatchString(s) {
		out["prefix_hash"] = s
	}
	for k, hi := range map[string]float64{"elapsed_ms": 86_400_000, "images_deduped": 100_000} {
		if f, ok := m[k].(float64); ok && f >= 0 && f <= hi && f == math.Trunc(f) {
			out[k] = f
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// nexusMonth is one key's tokens-saved ledger in the current month: NEXUS packing (Saved of Original prompt tokens,
// as the node reported them) and, since B4 (2026-12-12), ToolBytes: bytes of tool output the gateway's own
// tool-output reducers kept out of the key's agent runs (tool_output_reducers.go, usage_summary.go).
type nexusMonth struct {
	Period          string
	Saved, Original float64
	ToolBytes       int64
}

// noteNexus records the NEXUS ledger and receipt of a served answer on its job and adds the savings to the key's
// monthly tally. n is the serving node; body is the request sent to it; m is the final chunk (chatChunk copies both
// fields when valid).
func (g *Gateway) noteNexus(j *job, n *Node, body, m Map) {
	if j == nil || n == nil || m == nil {
		return
	}
	model, _ := body["model"].(string)
	// SECURITY: only a NEXUS node (or a native nexus/ model) may fill the inspector (CWE-345).
	if n.ModelEngine != "nexus-proxy" && !isNativeModel(model) {
		return
	}
	t := nexusTokensOf(m[nexusTokensField])
	rec := nexusReceiptOf(m[nexusReceiptField])
	if t == nil && rec == nil {
		return
	}
	x := Map{}
	if t != nil {
		x["original"], x["packed"], x["saved"] = t["original"], t["packed"], t["saved"]
	}
	if rec != nil {
		x["receipt"] = rec
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	j.Nexus = x
	if t == nil || j.Owner == "" {
		return
	}
	if g.nexusSaved == nil {
		g.nexusSaved = map[string]*nexusMonth{}
	}
	period := MonthKey()
	s := g.nexusSaved[j.Owner]
	if s == nil || s.Period != period {
		s = &nexusMonth{Period: period}
		g.nexusSaved[j.Owner] = s
	}
	s.Saved += t["saved"].(float64)
	s.Original += t["original"].(float64)
}

// nexusUsage adds the key's savings of this month to a usage report (only the parts that have any): NEXUS packing,
// and the tool-output reducers' bytes with their token estimate (B4, usage_summary.go).
func (g *Gateway) nexusUsage(keyID string, r Map) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.nexusSaved[keyID]
	if s == nil || s.Period != MonthKey() {
		return
	}
	if s.Saved > 0 || s.Original > 0 {
		r["nexus_tokens_saved"], r["nexus_tokens_original"] = s.Saved, s.Original
	}
	if s.ToolBytes > 0 {
		r["tool_output_bytes_saved"], r["tool_output_tokens_saved_est"] = s.ToolBytes, toolSavedTokens(s.ToolBytes)
	}
}

// nexusReceiptsAdmin serves GET /v1/admin/nexus/receipts (C1 option B). The caller has checked the admin key.
func (g *Gateway) nexusReceiptsAdmin(w http.ResponseWriter) *apiErr {
	if !g.Cfg.NexusReceiptsAdmin {
		return newErr(404, "the admin receipts view is off on this gateway (GATEWAY_NEXUS_RECEIPTS_ADMIN)", "receipts_admin_off")
	}
	type row struct {
		at time.Time
		m  Map
	}
	var rows []row
	g.mu.Lock()
	for _, id := range g.jobOrder {
		j := g.jobs[id]
		if j == nil || j.Nexus == nil {
			continue
		}
		// SECURITY: allow-listed fields only; never the owner key, prompt or answer text (CWE-359, CWE-200).
		rows = append(rows, row{j.Started, Map{"job": j.ID, "model": j.Model, "tier": j.Tier, "engine": j.ModelEngine,
			"started_at": j.Started.Unix(), "nexus": copyNexusMap(j.Nexus)}})
	}
	g.mu.Unlock()
	sort.Slice(rows, func(a, b int) bool { return rows[a].at.After(rows[b].at) })
	out := make([]Map, 0, len(rows))
	var saved, original float64
	for _, r := range rows {
		out = append(out, r.m)
		if x, _ := r.m["nexus"].(Map); x != nil {
			s, _ := x["saved"].(float64)
			o, _ := x["original"].(float64)
			saved, original = saved+s, original+o
		}
	}
	return ok(w, Map{"object": "list", "data": out, "tokens_saved": saved, "tokens_original": original})
}

// copyMap is a shallow copy with nested Maps copied too (receipts are two levels deep).
func copyNexusMap(m Map) Map {
	c := Map{}
	for k, v := range m {
		if n, isMap := v.(Map); isMap {
			v = copyNexusMap(n)
		}
		c[k] = v
	}
	return c
}
