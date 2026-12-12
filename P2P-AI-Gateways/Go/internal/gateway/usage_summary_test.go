// File: usage_summary_test.go -- tests for GET /v1/admin/usage/summary and the tokens-saved ledger (B4,
// usage_summary.go): the route's access rules and range check, month totals over keys, the year of daily totals
// (window, pruning, persistence, a damaged file), and that reducer savings reach the key's own /v1/usage and the
// admin ledger without any key secret or text.
package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestUsageSummaryRoute: admin and observe-only reads work, a user key is refused, days is range-checked, a chat
// shows up in the month totals and in today's daily total, and no key secret is in the answer.
func TestUsageSummaryRoute(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	eq(t, e.call("POST", "/v1/chat/completions", user, chat("hi", nil)).status, 200, "chat")

	r := e.call("GET", "/v1/admin/usage/summary", adminKey, nil)
	eq(t, r.status, 200, r.text)
	days := r.json["days"].([]any)
	eq(t, len(days), usageSummaryDays, "default days")
	today := days[len(days)-1].(map[string]any)
	if today["requests"].(float64) < 1 || today["tokens"].(float64) < 1 {
		t.Fatalf("today's total missing: %v", today)
	}
	eq(t, int64(today["start"].(float64)), dayStart(time.Now().Unix()), "newest day is today (UTC)")
	first := days[0].(map[string]any)
	eq(t, int64(first["start"].(float64)), dayStart(time.Now().Unix())-int64(usageSummaryDays-1)*86400, "oldest first")
	month := r.json["month"].(map[string]any)
	if month["requests"].(float64) < 1 || month["prompt_tokens"].(float64) < 1 || month["keys_used"].(float64) < 1 {
		t.Fatalf("month totals: %v", month)
	}
	eq(t, month["total_tokens"], month["prompt_tokens"].(float64)+month["completion_tokens"].(float64), "total")
	eq(t, r.json["cached_prompt_tokens"], nil, "cached tokens are not measured, so null, never a made-up zero")
	eq(t, r.json["days_replica_only"], false, "no shared state")
	saved := r.json["saved"].(map[string]any)
	eq(t, saved["tokens_saved"], 0.0, "nothing saved yet")
	eq(t, saved["replica_only"], true, "ledger is this replica's memory")
	if strings.Contains(r.text, adminKey) || strings.Contains(r.text, user) {
		t.Fatal("summary contains a key secret")
	}

	eq(t, len(e.call("GET", "/v1/admin/usage/summary?days=7", adminKey, nil).json["days"].([]any)), 7, "days=7")
	eq(t, len(e.call("GET", "/v1/admin/usage/summary?days=366", adminKey, nil).json["days"].([]any)), 366, "days=366")
	for _, bad := range []string{"0", "367", "-1", "x", "1e3"} {
		eq(t, e.call("GET", "/v1/admin/usage/summary?days="+bad, adminKey, nil).status, 400, "days="+bad)
	}
	eq(t, e.call("GET", "/v1/admin/usage/summary", user, nil).status, 403, "user key")
	eq(t, e.call("GET", "/v1/admin/usage/summary", "", nil).status, 401, "no key")
	if !observeGETPaths["/v1/admin/usage/summary"] {
		t.Fatal("the read-only summary is not on the observe allow-list")
	}
}

// TestUsageDaysWindow: the daily totals keep at most usageDays days, drop older ones when a new day starts, and
// the view lists empty days too.
func TestUsageDaysWindow(t *testing.T) {
	h := newUsageHistory()
	today := dayStart(time.Now().Unix())
	h.mu.Lock()
	h.addDay(today-int64(usageDays)*86400, 5) // one day past the window: pruned when a newer day is added
	h.addDay(today-3*86400+10, 7)
	h.addDay(today-3*86400+20, 8)
	h.addDay(today+5, 1)
	h.mu.Unlock()
	if _, ok := h.days[today-int64(usageDays)*86400]; ok {
		t.Fatal("day past the window kept")
	}
	if len(h.days) != 2 {
		t.Fatalf("days %v", h.days)
	}
	v := h.dayView(4)
	eq(t, len(v), 4, "view length")
	eq(t, v[0]["tokens"], int64(15), "three days ago")
	eq(t, v[0]["requests"], int64(2), "two requests")
	eq(t, v[1]["tokens"], int64(0), "empty day listed")
	eq(t, v[3]["start"], today, "today last")
	eq(t, len(h.dayView(0)), usageSummaryDays, "out-of-range n falls back to the default")
}

// TestUsageDaysLoadRejectsOdd: a damaged or edited history file cannot add days outside the window, part-days,
// future days or negative counts.
func TestUsageDaysLoadRejectsOdd(t *testing.T) {
	now := time.Now().Unix()
	today := dayStart(now)
	h := newUsageHistory()
	h.loadDays(map[int64]dayRow{
		today:                            {Tokens: 10, Requests: 1},
		today - 86400:                    {Tokens: 20, Requests: 2},
		today + 86400:                    {Tokens: 1, Requests: 1}, // future
		today - 86400 + 5:                {Tokens: 1, Requests: 1}, // not a day start
		today - int64(usageDays)*86400:   {Tokens: 1, Requests: 1}, // past the window
		today - 2*86400:                  {Tokens: -1, Requests: 1},
		today - 3*86400:                  {Tokens: 1, Requests: -4},
		today - int64(usageDays-1)*86400: {Tokens: 3, Requests: 1}, // oldest day inside the window
	}, now)
	if len(h.days) != 3 || h.days[today].tokens != 10 || h.days[today-86400].tokens != 20 ||
		h.days[today-int64(usageDays-1)*86400] == nil {
		t.Fatalf("loaded %v", h.days)
	}
}

// TestUsageDaysPersist: with GATEWAY_ADMIN_HISTORY_FILE the daily totals survive a restart and the file's day rows
// hold counts only (no key id).
func TestUsageDaysPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	mod := func(c *Config) { c.AdminHistoryFile, c.AdminHistoryDays = path, 7 }
	e := setup(t, mod)
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	eq(t, e.call("POST", "/v1/chat/completions", user, chat("hi", nil)).status, 200, "chat")
	e.gw.saveAdminHistory()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Days map[string]map[string]any `json:"days"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Days) != 1 {
		t.Fatalf("days in file: %v %v", f.Days, err)
	}
	for _, row := range f.Days {
		if len(row) != 2 || row["tokens"] == nil || row["requests"] == nil {
			t.Fatalf("day row holds more than counts: %v", row)
		}
	}
	e2 := setup(t, mod)
	r := e2.call("GET", "/v1/admin/usage/summary?days=1", adminKey, nil)
	eq(t, r.status, 200, r.text)
	if r.json["days"].([]any)[0].(map[string]any)["requests"].(float64) < 1 {
		t.Fatalf("daily totals not restored: %s", r.text)
	}
}

// TestToolSavedLedger: reducer savings count per key for this month, show on the key's own /v1/usage with a token
// estimate, rank keys in the admin ledger, and ignore a stale month, an empty key and non-positive counts.
func TestToolSavedLedger(t *testing.T) {
	e := setup(t, nil)
	user := e.userKey(-1)
	uid := e.call("GET", "/v1/usage", user, nil).json["key_id"].(string)
	e.gw.noteToolSaved(uid, 4000)
	e.gw.noteToolSaved(uid, 1)
	e.gw.noteToolSaved("", 99)
	e.gw.noteToolSaved(uid, 0)
	e.gw.noteToolSaved(uid, -5)
	e.gw.noteToolSaved("other-key", 400)
	e.gw.mu.Lock()
	e.gw.nexusSaved["old-key"] = &nexusMonth{Period: "1999-01", Saved: 1e6, ToolBytes: 1e6}
	e.gw.nexusSaved["nexus-key"] = &nexusMonth{Period: MonthKey(), Saved: 50, Original: 200}
	e.gw.mu.Unlock()

	u := e.call("GET", "/v1/usage", user, nil)
	eq(t, u.status, 200, u.text)
	eq(t, u.json["tool_output_bytes_saved"], 4001.0, "bytes")
	eq(t, u.json["tool_output_tokens_saved_est"], 1001.0, "estimate is bytes/4 rounded up")
	if _, ok := u.json["nexus_tokens_saved"]; ok {
		t.Fatal("NEXUS fields shown for a key that has no NEXUS savings")
	}

	s := e.call("GET", "/v1/admin/usage/summary?days=1", adminKey, nil).json["saved"].(map[string]any)
	eq(t, s["tool_output_bytes_saved"], 4401.0, "all keys this month")
	eq(t, s["tool_output_tokens_saved_est"], 1101.0, "estimate of the total")
	eq(t, s["nexus_tokens_saved"], 50.0, "NEXUS")
	eq(t, s["nexus_tokens_original"], 200.0, "NEXUS original")
	eq(t, s["tokens_saved"], 1151.0, "sum")
	top := s["top_keys"].([]any)
	eq(t, len(top), 3, "stale month and empty key left out")
	eq(t, top[0].(map[string]any)["key_id"], uid, "most saved first")
	eq(t, top[1].(map[string]any)["key_id"], "other-key", "then 100 tokens")
	eq(t, top[2].(map[string]any)["key_id"], "nexus-key", "then 50")
}

// TestSavedTopKeysBounded: the ledger lists at most savedTopKeys keys.
func TestSavedTopKeysBounded(t *testing.T) {
	e := setup(t, nil)
	for i := 0; i < savedTopKeys*3; i++ {
		e.gw.noteToolSaved("k"+strings.Repeat("x", i), 4*(i+1))
	}
	top := e.gw.savingsView()["top_keys"].([]Map)
	eq(t, len(top), savedTopKeys, "bounded")
	eq(t, top[0]["tool_output_tokens_saved_est"], int64(savedTopKeys*3), "largest first")
}
