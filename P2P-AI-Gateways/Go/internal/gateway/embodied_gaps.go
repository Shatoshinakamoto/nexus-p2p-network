package gateway

// embodied_gaps.go -- ENW-7 accessibility gap reports and ENW-8 exploration bounty board of the embodied commons
// (docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-commons.md section 10). Part of the
// commons, so it is on only with GATEWAY_EMBODIED_COMMONS=on.
//
//	POST /v1/embodied/gaps {kind: "cannot_do", app, app_version, intent}
//	POST /v1/embodied/gaps {kind: "a11y", app, app_version, controls, unlabeled[, unreachable]}
//	GET  /v1/embodied/gaps?kind=&app=            rows with at least k distinct reporters (GATEWAY_EMBODIED_WARN_K)
//
// Which cannot_do rows a pack has answered is shown by GET /v1/embodied/gaps/board (ENW-29, embodied_gap_board.go).
//
// cannot_do (ENW-8): "my agent cannot do <intent> in <app> <version> yet". Nodes with sandboxes pick the most reported
// gaps, explore the app (nexus EMB-31) and publish packs. a11y (ENW-7): counts a node computed from its own atlas
// structure for one app version: controls seen, controls without an accessible name, controls not reachable by
// keyboard. Rows show medians across reporters, so one wrong or hostile reporter cannot move them far.
//
// unreachable may be left out (ENW-30): many screen readers do not say which controls the keyboard cannot reach.
// Chrome's accessibility tree, for one, writes "focusable" only where it is true, so its silence about a control is
// "not told", not "0 unreachable". Such a report counts for the unlabeled share only.
//
// Inputs / trust boundaries: reports are untrusted claims from any key. Outputs: counts only.
//
// Security controls:
//   - counts and menu words only: app ids and version labels use the commons patterns, intents come from the
//     embodiedscope menu, numbers are bounded integers; no text field exists (CWE-20, CWE-359, OWASP LLM01);
//   - k-anonymity: a row is listed only with at least k distinct reporter keys (k = GATEWAY_EMBODIED_WARN_K, >= 3),
//     so no single node's report is ever visible (CWE-359); reporter key ids are never shown; the reachability
//     median has fewer reporters than its row, so it needs k reporters of its own before it is shown;
//   - replay cannot inflate: one entry per key per row; a newer report replaces the older (CWE-294);
//   - medians, not means, for a11y counts (a lone outlier cannot drag a row);
//   - bounded: 200 reports per key per day, 20,000 entries per gateway, entries older than 90 days dropped, memory only
//     (CWE-400, CWE-770); write calls go through the key rate limit (enforce).
//
// Dependencies: Go standard library; the node module's embodiedscope package (intent menu).

import (
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

const (
	gapsPerKeyDay   = 200
	gapsMaxEntries  = 20000
	gapsMaxAge      = 90 * 24 * time.Hour
	gapsMaxControls = 100000
)

type gapRow struct{ kind, app, version, intent string }

// gapEntry is a key's latest report for a row; first is when it reported the row for the first time. reach says
// whether the reporter measured keyboard reachability at all: without it unreachable means nothing and is not used.
type gapEntry struct {
	controls, unlabeled, unreachable int
	reach                            bool
	at, first                        time.Time
}

// embodiedGaps is the store. All fields are guarded by mu.
type embodiedGaps struct {
	mu     sync.Mutex
	rows   map[gapRow]map[string]gapEntry // row -> reporter key id -> latest entry
	n      int
	perDay map[string][]time.Time
	now    func() time.Time
	k      int
}

func newEmbodiedGaps(k int) *embodiedGaps {
	return &embodiedGaps{rows: map[gapRow]map[string]gapEntry{}, perDay: map[string][]time.Time{}, now: time.Now, k: k}
}

// pruneLocked drops entries older than gapsMaxAge and, over the cap, the oldest entries.
func (s *embodiedGaps) pruneLocked() {
	now := s.now()
	type ref struct {
		r  gapRow
		k  string
		at time.Time
	}
	var all []ref
	for r, m := range s.rows {
		for k, e := range m {
			if now.Sub(e.at) > gapsMaxAge {
				delete(m, k)
				s.n--
				continue
			}
			all = append(all, ref{r, k, e.at})
		}
		if len(m) == 0 {
			delete(s.rows, r)
		}
	}
	if s.n <= gapsMaxEntries {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for _, x := range all {
		if s.n <= gapsMaxEntries {
			break
		}
		if m := s.rows[x.r]; m != nil {
			if _, ok := m[x.k]; ok {
				delete(m, x.k)
				s.n--
				if len(m) == 0 {
					delete(s.rows, x.r)
				}
			}
		}
	}
}

// gapsReport handles POST /v1/embodied/gaps.
func (g *Gateway) gapsReport(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	b, e := g.readBodyLimit(w, r, 2<<10)
	if e != nil {
		return e
	}
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	kind, _ := b["kind"].(string)
	app, _ := b["app"].(string)
	ver, _ := b["app_version"].(string)
	if !commonsAppRe.MatchString(app) || !commonsVersionRe.MatchString(ver) {
		return bad("app and app_version use the commons patterns")
	}
	row := gapRow{kind: kind, app: app, version: ver}
	var ent gapEntry
	switch kind {
	case "cannot_do":
		intent, _ := b["intent"].(string)
		if len(b) != 4 || !containsString(embodiedscope.Intents, intent) {
			return bad("cannot_do needs exactly kind, app, app_version and an intent from the embodiedscope menu")
		}
		row.intent = intent
	case "a11y":
		c, ok1 := gapsCount(b["controls"])
		u, ok2 := gapsCount(b["unlabeled"])
		// "Not measured" is said by leaving the field out. A field that is there must be a count: null, text or a
		// fraction is a mistake of the sender and is refused, never read as "not measured" or as 0 (CWE-20).
		raw, measured := b["unreachable"]
		x, ok3, keys := 0, true, 5
		if measured {
			x, ok3 = gapsCount(raw)
			keys = 6
		}
		if len(b) != keys || !ok1 || !ok2 || !ok3 || c < 1 || c > gapsMaxControls || u > c || x > c {
			return bad("a11y needs exactly kind, app, app_version, controls (1-100000), unlabeled and, only when it was measured, unreachable (each <= controls)")
		}
		ent.controls, ent.unlabeled, ent.unreachable, ent.reach = c, u, x, measured
	default:
		return bad("kind must be cannot_do or a11y")
	}
	s := g.gaps
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	win := s.perDay[k.ID][:0]
	for _, t := range s.perDay[k.ID] {
		if now.Sub(t) < 24*time.Hour {
			win = append(win, t)
		}
	}
	if len(win) >= gapsPerKeyDay {
		s.perDay[k.ID] = win
		return newErr(429, "at most 200 gap reports per key per day", "rate_limit_exceeded")
	}
	s.perDay[k.ID] = append(win, now)
	m := s.rows[row]
	if m == nil {
		m = map[string]gapEntry{}
		s.rows[row] = m
	}
	ent.at, ent.first = now, now
	if old, had := m[k.ID]; had {
		ent.first = old.first // repeating a report renews it and does not make the request younger
	} else {
		s.n++
	}
	m[k.ID] = ent // SECURITY: one entry per key per row; a newer report replaces (CWE-294)
	s.pruneLocked()
	return ok(w, Map{"recorded": true, "reporters_needed": s.k})
}

// gapRequest is a cannot_do row that enough keys reported. asked is when the k-th of them first did: from then on the
// row was public.
type gapRequest struct {
	gapRow
	reporters int
	asked     time.Time
}

// requests returns the public cannot_do rows, most reported first (then by app, version and intent). app and intent
// "" mean any. It takes and releases the store's lock.
//
// Security: rows below k distinct reporters are never returned (k-anonymity, CWE-359); no key id leaves the store.
func (s *embodiedGaps) requests(app, intent string) []gapRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	var out []gapRequest
	for row, m := range s.rows {
		if row.kind != gapKindCannotDo || len(m) < s.k || (app != "" && row.app != app) || (intent != "" && row.intent != intent) {
			continue
		}
		first := make([]time.Time, 0, len(m))
		for _, e := range m {
			first = append(first, e.first)
		}
		sort.Slice(first, func(i, j int) bool { return first[i].Before(first[j]) })
		out = append(out, gapRequest{row, len(m), first[s.k-1]})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.reporters != b.reporters {
			return a.reporters > b.reporters
		}
		if a.app != b.app {
			return a.app < b.app
		}
		if a.version != b.version {
			return a.version < b.version
		}
		return a.intent < b.intent
	})
	return out
}

// gapsCount reads a whole number 0..gapsMaxControls; anything else (missing, fraction, negative, text) is refused.
func gapsCount(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f < 0 || f > gapsMaxControls || f != float64(int(f)) {
		return 0, false
	}
	return int(f), true
}

func medianInt(v []float64) float64 {
	sort.Float64s(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

// gapsList handles GET /v1/embodied/gaps?kind=&app=.
func (g *Gateway) gapsList(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	kind, app := q.Get("kind"), q.Get("app")
	if (kind != "" && kind != "cannot_do" && kind != "a11y") || (app != "" && !commonsAppRe.MatchString(app)) {
		return newErr(400, "bad filter", "invalid_request")
	}
	s := g.gaps
	s.mu.Lock()
	s.pruneLocked()
	out := []Map{}
	for row, m := range s.rows {
		// SECURITY: k distinct reporters before a row is shown (k-anonymity, CWE-359).
		if len(m) < s.k || (kind != "" && row.kind != kind) || (app != "" && row.app != app) {
			continue
		}
		v := Map{"kind": row.kind, "app": row.app, "app_version": row.version, "reporters": len(m)}
		if row.kind == "cannot_do" {
			v["intent"] = row.intent
		} else {
			var c, ul, ur []float64
			for _, e := range m {
				c = append(c, float64(e.controls))
				ul = append(ul, float64(e.unlabeled)/float64(e.controls))
				if e.reach { // a reporter that did not measure it is left out, not counted as 0
					ur = append(ur, float64(e.unreachable)/float64(e.controls))
				}
			}
			v["median_controls"] = medianInt(c)
			v["median_unlabeled_share"] = float64(int(medianInt(ul)*1000+0.5)) / 1000
			// SECURITY: this median covers only the reporters that measured reachability, possibly one of many. It
			// needs k of them, or it would be one node's own number (k-anonymity, CWE-359). Below k the row does not
			// say how many there are either.
			if len(ur) >= s.k {
				v["reach_reporters"] = len(ur)
				v["median_unreachable_share"] = float64(int(medianInt(ur)*1000+0.5)) / 1000
			}
		}
		out = append(out, v)
	}
	s.mu.Unlock()
	sortGapRows(out)
	if len(out) > commonsListMax {
		out = out[:commonsListMax]
	}
	return ok(w, Map{"object": "list", "data": out, "min_reporters": s.k})
}

// sortGapRows puts the most reported rows first, then by kind, app and version as one text, then by intent. App "a" with
// version "b1" and app "ab" with version "1" are the same text, so the app decides last: every gateway (and nxdb serve)
// then lists the same rows in the same order, also when the list is cut at commonsListMax.
func sortGapRows(out []Map) {
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i]["reporters"].(int), out[j]["reporters"].(int); a != b {
			return a > b
		}
		ai := out[i]["kind"].(string) + out[i]["app"].(string) + out[i]["app_version"].(string)
		bi := out[j]["kind"].(string) + out[j]["app"].(string) + out[j]["app_version"].(string)
		if ai != bi {
			return ai < bi
		}
		x, _ := out[i]["intent"].(string)
		y, _ := out[j]["intent"].(string)
		if x != y {
			return x < y
		}
		return out[i]["app"].(string) < out[j]["app"].(string)
	})
}
