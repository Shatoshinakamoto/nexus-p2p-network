// embodied_gaps_test.go — tests of ENW-7 accessibility gap reports and ENW-8 exploration bounty board
// (embodied_gaps.go).
//
// Covers: nothing is listed below k distinct reporters (k-anonymity, CWE-359); a key re-reporting replaces its own
// entry and cannot inflate a row (CWE-294); a11y rows show medians so one outlier cannot move them; text, unknown
// intents, extra fields and impossible counts are refused (CWE-20); the per-key daily cap (CWE-770); reporter key
// ids never appear in answers.
package gateway

import (
	"strings"
	"testing"
)

func TestEmbodiedGaps(t *testing.T) {
	e := commonsEnv(t, "")
	keys := make([]string, 6)
	for i := range keys {
		keys[i] = e.userKey(-1)
	}
	gap := Map{"kind": "cannot_do", "app": "excel", "app_version": "16.89", "intent": "edit_document"}
	// Four reports from one key, then three more keys: k = 5 is reached only with the fifth distinct key.
	for i := 0; i < 4; i++ {
		if r := e.call("POST", "/v1/embodied/gaps", keys[0], gap); r.status != 200 {
			t.Fatalf("report: %d %s", r.status, r.text)
		}
	}
	for _, k := range keys[1:4] {
		e.call("POST", "/v1/embodied/gaps", k, gap)
	}
	if d := e.call("GET", "/v1/embodied/gaps", keys[0], nil); len(d.json["data"].([]any)) != 0 {
		t.Fatalf("below k must list nothing: %s", d.text)
	}
	e.call("POST", "/v1/embodied/gaps", keys[4], gap)
	d := e.call("GET", "/v1/embodied/gaps?kind=cannot_do", keys[0], nil)
	rows := d.json["data"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["reporters"].(float64) != 5 {
		t.Fatalf("k reached: %s", d.text)
	}
	for _, k := range keys {
		if strings.Contains(d.text, idOfKey(e, k)) {
			t.Fatal("reporter key ids must never appear")
		}
	}

	// a11y: medians; one outlier (all unlabeled) does not move the row.
	for i, k := range keys[:5] {
		u := 10
		if i == 4 {
			u = 1000
		}
		r := e.call("POST", "/v1/embodied/gaps", k, Map{"kind": "a11y", "app": "notepad", "app_version": "11.2", "controls": 1000, "unlabeled": u, "unreachable": 0})
		if r.status != 200 {
			t.Fatalf("a11y: %d %s", r.status, r.text)
		}
	}
	a := e.call("GET", "/v1/embodied/gaps?kind=a11y&app=notepad", keys[0], nil).json["data"].([]any)[0].(map[string]any)
	if a["median_unlabeled_share"].(float64) != 0.01 || a["median_controls"].(float64) != 1000 {
		t.Fatalf("a11y medians: %v", a)
	}

	// Refusals (CWE-20).
	for i, b := range []Map{
		{"kind": "cannot_do", "app": "excel", "app_version": "16.89", "intent": "pay"},
		{"kind": "cannot_do", "app": "excel", "app_version": "16.89", "intent": "click", "note": "my bank"},
		{"kind": "a11y", "app": "notepad", "app_version": "11.2", "controls": 10, "unlabeled": 11, "unreachable": 0},
		{"kind": "a11y", "app": "notepad", "app_version": "11.2", "controls": 0.5, "unlabeled": 0, "unreachable": 0},
		{"kind": "a11y", "app": "notepad", "app_version": "11.2", "controls": 200000, "unlabeled": 0, "unreachable": 0},
		{"kind": "story", "app": "notepad", "app_version": "11.2"},
		{"kind": "cannot_do", "app": "my app with spaces", "app_version": "1", "intent": "click"},
	} {
		if r := e.call("POST", "/v1/embodied/gaps", keys[5], b); r.status != 400 {
			t.Fatalf("refusal %d: want 400, got %d", i, r.status)
		}
	}

	// Per-key daily cap (CWE-770): the earlier calls of keys[0] count too.
	e.gw.gaps.mu.Lock()
	e.gw.gaps.perDay[idOfKey(e, keys[5])] = nil
	e.gw.gaps.mu.Unlock()
	okN, last := 0, resp{}
	for i := 0; i < gapsPerKeyDay+1; i++ {
		if last = e.call("POST", "/v1/embodied/gaps", keys[5], gap); last.status == 200 {
			okN++
		}
	}
	if okN != gapsPerKeyDay || last.status != 429 || !strings.Contains(last.text, "200 gap reports") {
		t.Fatalf("daily cap: %d accepted, last %d %s", okN, last.status, last.text)
	}
}
