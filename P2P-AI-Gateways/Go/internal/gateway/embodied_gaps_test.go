// embodied_gaps_test.go — tests of ENW-7 accessibility gap reports and ENW-8 exploration bounty board
// (embodied_gaps.go).
//
// Covers: nothing is listed below k distinct reporters (k-anonymity, CWE-359); a key re-reporting replaces its own
// entry and cannot inflate a row (CWE-294); a11y rows show medians so one outlier cannot move them; text, unknown
// intents, extra fields and impossible counts are refused (CWE-20); the per-key daily cap (CWE-770); reporter key
// ids never appear in answers; reports without a reachability count (ENW-30) never count as "0 unreachable", and the
// reachability median needs k reporters of its own (CWE-359).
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

// TestA11yReportsWithoutReachability covers ENW-30: a node whose screen reader does not tell which controls the
// keyboard cannot reach leaves `unreachable` out.
func TestA11yReportsWithoutReachability(t *testing.T) {
	e := commonsEnv(t, "")
	keys := make([]string, 9)
	for i := range keys {
		keys[i] = e.userKey(-1)
	}
	// send reports 100 controls, 20 of them unlabeled; unreachable < 0 means "not measured".
	send := func(k string, unreachable int) {
		t.Helper()
		b := Map{"kind": "a11y", "app": "browser", "app_version": "158", "controls": 100, "unlabeled": 20}
		if unreachable >= 0 {
			b["unreachable"] = unreachable
		}
		if r := e.call("POST", "/v1/embodied/gaps", k, b); r.status != 200 {
			t.Fatalf("report: %d %s", r.status, r.text)
		}
	}
	row := func() map[string]any {
		t.Helper()
		d := e.call("GET", "/v1/embodied/gaps?kind=a11y&app=browser", keys[0], nil)
		rows := d.json["data"].([]any)
		if len(rows) != 1 {
			t.Fatalf("rows: %s", d.text)
		}
		return rows[0].(map[string]any)
	}
	hidden := func(when string, reporters float64) {
		t.Helper()
		v := row()
		_, share := v["median_unreachable_share"]
		_, n := v["reach_reporters"]
		if share || n || v["reporters"].(float64) != reporters || v["median_unlabeled_share"].(float64) != 0.2 {
			t.Fatalf("%s: %v", when, v)
		}
	}
	for _, k := range keys[:5] {
		send(k, -1)
	}
	hidden("nobody measured reachability", 5)

	// Four of eight reporters measured it: their number stays hidden, one of them could be told apart otherwise.
	for _, k := range keys[5:8] {
		send(k, 40)
	}
	send(keys[0], 40)
	hidden("four of eight measured it", 8)

	// The fifth makes it public: the median of the five that measured, not pulled down by the four that did not.
	send(keys[8], 40)
	if v := row(); v["reach_reporters"].(float64) != 5 || v["median_unreachable_share"].(float64) != 0.4 || v["reporters"].(float64) != 9 {
		t.Fatalf("five of nine measured it: %v", v)
	}
	// A newer report replaces the older one as a whole, its reachability count too.
	send(keys[8], -1)
	hidden("one stopped measuring", 9)

	// Leaving the field out is the only way to say "not measured" (CWE-20).
	base := func(extra Map) Map {
		b := Map{"kind": "a11y", "app": "browser", "app_version": "158", "controls": 100, "unlabeled": 20}
		for k, v := range extra {
			if v == "drop" {
				delete(b, k)
				continue
			}
			b[k] = v
		}
		return b
	}
	for name, b := range map[string]Map{
		"null":                       base(Map{"unreachable": nil}),
		"text":                       base(Map{"unreachable": "3"}),
		"fraction":                   base(Map{"unreachable": 0.5}),
		"negative":                   base(Map{"unreachable": -1}),
		"more than controls":         base(Map{"unreachable": 101}),
		"another field in its place": base(Map{"note": "my bank"}),
		"a seventh field":            base(Map{"unreachable": 1, "note": "my bank"}),
		"unlabeled missing":          base(Map{"unreachable": 1, "unlabeled": "drop"}),
		"only controls":              base(Map{"unlabeled": "drop"}),
	} {
		if r := e.call("POST", "/v1/embodied/gaps", keys[1], b); r.status != 400 {
			t.Errorf("%s: want 400, got %d %s", name, r.status, r.text)
		}
	}
	hidden("after the refused reports", 9)
}

// Two rows whose app and version join to the same text have one order, whatever order the store gives them in.
func TestGapRowsHaveOneOrder(t *testing.T) {
	short := Map{"kind": "a11y", "app": "a", "app_version": "b1", "reporters": 5}
	long := Map{"kind": "a11y", "app": "ab", "app_version": "1", "reporters": 5}
	for _, rows := range [][]Map{{short, long}, {long, short}} {
		sortGapRows(rows)
		if rows[0]["app"] != "a" || rows[1]["app"] != "ab" {
			t.Fatalf("the order follows the input: %v", rows)
		}
	}
}
