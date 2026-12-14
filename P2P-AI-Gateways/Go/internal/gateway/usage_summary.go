// File: P2P-AI-Gateways/Go/internal/gateway/usage_summary.go (B4 of the tool-triage plan, 2026-12-12)
//
// Purpose: the data behind the desktop app's Usage page. One admin read gives the month's input and output tokens
// over every key, a year of daily totals for an activity heatmap, and the tokens-saved ledger: tokens NEXUS nodes
// reported saving by packing prompts (nexus_receipts.go) and tool output the gateway's own reducers kept out of agent
// runs (tool_output_reducers.go). Ideas from ccusage / OmniRoute (KPI tiles, heatmap) and Caveman ("counted in
// tokens, not dollars"); see docs/features/usage-page.md.
//
// Route (admin keys and RS-2a observe keys; read-only):
//
//	GET /v1/admin/usage/summary[?days=N]   N = 1..366 daily totals, default 365
//
// Inputs / trust boundaries: the admin key (checked by adminGuard and auth before this runs) and the `days` query
// number (allow-listed range). The counters themselves are the gateway's own; NEXUS savings are what the nodes
// reported (validated in nexus_receipts.go) and are labelled as reported, not proven.
//
// Security controls:
//   - Counts only: no prompt, answer, tool argument or model text reaches this view (CWE-200, CWE-532). The daily
//     totals carry no key or model names at all, so keeping a year of them does not keep a year of who-did-what
//     (CWE-359); the per-key ledger is this month's only.
//   - Bounded: at most usageDays daily entries (pruned on write and on load), at most ten keys in the ledger's top
//     list, and a summed month over the keys the store already holds (CWE-400, CWE-770).
//   - The history file's day rows are range-checked on load (whole UTC days inside the window, no negatives), so an
//     edited or damaged file cannot put odd values in the view (CWE-20).
//   - No money: the page shows tokens, never a price; there is no billing data here (credits.go "no money" rule).
//   - Read-only route on the observe allow-list (admin_scopes.go); a key sees its own ledger on GET /v1/usage only
//     (CWE-639).
//
// Dependencies: Go standard library only.
package gateway

import (
	"sort"
	"time"
)

const (
	// usageDays is how many UTC days of gateway-wide totals the history keeps (a year plus today for the heatmap).
	usageDays = 366
	// usageSummaryDays is the default number of days the summary returns.
	usageSummaryDays = 365
	// savedTopKeys is how many keys the tokens-saved ledger lists.
	savedTopKeys = 10
)

// dayTotals is one UTC day's gateway-wide tokens and finished requests.
type dayTotals struct{ tokens, requests int64 }

// dayRow is a day's totals in GATEWAY_ADMIN_HISTORY_FILE.
type dayRow struct {
	Tokens   int64 `json:"tokens"`
	Requests int64 `json:"requests"`
}

// dayStart is the start of the UTC day that contains unix time t.
func dayStart(t int64) int64 { return t / 86400 * 86400 }

// addDay counts tokens of one finished request in the UTC day of unix time t and drops days past the window.
// The caller holds h.mu.
func (h *usageHistory) addDay(t int64, tokens int) {
	if h.days == nil {
		h.days = map[int64]*dayTotals{}
	}
	d := dayStart(t)
	b := h.days[d]
	if b == nil {
		b = &dayTotals{}
		h.days[d] = b
		// SECURITY: a new day is the only time the map grows, so pruning here keeps it at usageDays (CWE-770).
		for k := range h.days {
			if k <= d-int64(usageDays)*86400 {
				delete(h.days, k)
			}
		}
	}
	b.tokens += int64(tokens)
	b.requests++
}

// loadDays restores the daily totals from the history file, keeping only whole UTC days inside the window and
// non-negative counts. The caller holds h.mu.
func (h *usageHistory) loadDays(rows map[int64]dayRow, now int64) {
	if h.days == nil {
		h.days = map[int64]*dayTotals{}
	}
	today := dayStart(now)
	for d, r := range rows {
		// SECURITY: the file is ours, but a damaged or edited one must not put odd entries in the view (CWE-20).
		if d%86400 != 0 || d > today || d <= today-int64(usageDays)*86400 || r.Tokens < 0 || r.Requests < 0 {
			continue
		}
		h.days[d] = &dayTotals{tokens: r.Tokens, requests: r.Requests}
	}
}

// saveDays copies the daily totals for the history file. The caller holds h.mu.
func (h *usageHistory) saveDays() map[int64]dayRow {
	if len(h.days) == 0 {
		return nil
	}
	out := make(map[int64]dayRow, len(h.days))
	for d, b := range h.days {
		out[d] = dayRow{Tokens: b.tokens, Requests: b.requests}
	}
	return out
}

// dayView lists the last n UTC days, oldest first, empty days included, as {start, tokens, requests}.
func (h *usageHistory) dayView(n int) []Map {
	if n < 1 || n > usageDays {
		n = usageSummaryDays
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	today := dayStart(time.Now().Unix())
	rows := make([]Map, 0, n)
	for i := n - 1; i >= 0; i-- {
		d := today - int64(i)*86400
		tok, req := int64(0), int64(0)
		if b := h.days[d]; b != nil {
			tok, req = b.tokens, b.requests
		}
		rows = append(rows, Map{"start": d, "tokens": tok, "requests": req})
	}
	return rows
}

// toolSavedTokens estimates tokens from bytes the reducers removed, with the same 4-bytes-per-token rule as
// EstimateTokens, so the number is an estimate and is labelled one wherever it is shown.
func toolSavedTokens(bytes int64) int64 {
	if bytes <= 0 {
		return 0
	}
	return (bytes + 3) / 4
}

// noteToolSaved adds bytes the tool-output reducers kept out of an agent run of keyID to the key's ledger for this
// month. Ignored for an empty key or a non-positive count.
func (g *Gateway) noteToolSaved(keyID string, bytes int) {
	if keyID == "" || bytes <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.nexusSaved == nil {
		g.nexusSaved = map[string]*nexusMonth{}
	}
	period := MonthKey()
	s := g.nexusSaved[keyID]
	if s == nil || s.Period != period {
		s = &nexusMonth{Period: period}
		g.nexusSaved[keyID] = s
	}
	s.ToolBytes += int64(bytes)
}

// savingsView is the gateway's tokens-saved ledger for this month: totals and the keys that saved the most.
// It is this replica's memory (reset by a restart), so it says replica_only.
func (g *Gateway) savingsView() Map {
	period := MonthKey()
	type row struct {
		id                  string
		nexus, orig, toolTk int64
	}
	var rows []row
	var nexus, orig, toolBytes int64
	g.mu.Lock()
	for id, s := range g.nexusSaved {
		if s == nil || s.Period != period {
			continue
		}
		r := row{id: id, nexus: int64(s.Saved), orig: int64(s.Original), toolTk: toolSavedTokens(s.ToolBytes)}
		nexus += r.nexus
		orig += r.orig
		toolBytes += s.ToolBytes
		if r.nexus+r.toolTk > 0 {
			rows = append(rows, r)
		}
	}
	g.mu.Unlock()
	// Most tokens saved first, then by key id, so the list is stable between reads.
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].nexus+rows[i].toolTk, rows[j].nexus+rows[j].toolTk
		if a != b {
			return a > b
		}
		return rows[i].id < rows[j].id
	})
	if len(rows) > savedTopKeys {
		rows = rows[:savedTopKeys]
	}
	top := make([]Map, 0, len(rows))
	for _, r := range rows {
		top = append(top, Map{"key_id": r.id, "nexus_tokens_saved": r.nexus, "tool_output_tokens_saved_est": r.toolTk,
			"tokens_saved": r.nexus + r.toolTk})
	}
	toolTk := toolSavedTokens(toolBytes)
	return Map{"period": period, "nexus_tokens_saved": nexus, "nexus_tokens_original": orig,
		"tool_output_bytes_saved": toolBytes, "tool_output_tokens_saved_est": toolTk, "tokens_saved": nexus + toolTk,
		"top_keys": top, "replica_only": true}
}

// monthTotals sums this month's usage over every key the store holds: input (prompt) and output (completion)
// tokens, requests, and how many keys used any.
func (g *Gateway) monthTotals() Map {
	var p, c, req, used int64
	for _, id := range g.Keys.IDs() {
		kp, kc, kr := g.Keys.Used(id)
		p, c, req = p+kp, c+kc, req+kr
		if kp+kc+kr > 0 {
			used++
		}
	}
	return Map{"period": MonthKey(), "prompt_tokens": p, "completion_tokens": c, "total_tokens": p + c,
		"requests": req, "keys_used": used}
}

// usageSummary answers GET /v1/admin/usage/summary. days is already range-checked by the route.
//
// cached_prompt_tokens is null on purpose: no node reports how many prompt tokens came from a cache yet, and the page
// says "not measured" rather than show a made-up zero.
func (g *Gateway) usageSummary(days int) Map {
	return Map{
		"month":                g.monthTotals(),
		"cached_prompt_tokens": nil,
		"bucket_s":             86400,
		"days":                 g.usageHist.dayView(days),
		// The daily totals are counted where requests finish and are not shared through Redis, so with shared
		// state they are this replica's own (the month totals above are shared).
		"days_replica_only": g.shared != nil,
		"saved":             g.savingsView(),
	}
}
