package gateway

// embodied_gap_board.go -- ENW-29 gap board of the embodied commons: which "cannot do yet" gaps are still open, and
// which pack closed the others (docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-commons.md
// section 14; measurement docs/research/enw29-gap-board-simulation.md). Part of GATEWAY_EMBODIED_COMMONS=on; no
// switch of its own.
//
//	GET  /v1/embodied/gaps/board?app=&intent=&status=open|closed              asked-for skills and their answers
//	POST /v1/embodied/packs/{id}/replays {app_version, ok, fail, app, intent} a replay report about one intent
//	GET  /v1/embodied/packs?app=&intent=                                      packs that have a skill for the intent
//
// A gap (embodied_gaps.go) names an app, an app version and an intent. A pack answers it when it carries a skill
// for that app whose signed tag names that intent (embodiedpack.TaggedSkills). The answer counts as working, and the
// gap is closed, once at least k distinct keys reported that intent of that pack as working on that app version and
// they outnumber the keys that reported it as failing. k is GATEWAY_EMBODIED_WARN_K, as everywhere in the commons.
//
// Why a report has to name the intent: a pack holds many skills and its overall vote says nothing about one of them.
// In the simulation, closing gaps on overall votes closed 13 to 23 of 100 gaps with a skill that does not work;
// closing them on reports that name the intent closed none.
//
// Inputs / trust boundaries: packs, gap reports and replay reports come from any key holder (untrusted). Output:
// counts, menu words, app ids, version labels, pack ids and publisher keys, which the pack list already shows.
// "Closed" is what k testers say, not a trust decision: a node still imports only from publishers its owner listed
// and checks every step against the live screen (plan rule ENW-R4).
//
// Security controls:
//   - authenticity: only tags inside a skill's own digest inside the publisher's signature count, and a report can
//     only name a pair the pack really carries, so neither a listing nor a report can invent an answer (CWE-345);
//   - input: app ids, versions, menu words and whole numbers only, no text field (CWE-20, CWE-359, OWASP LLM01);
//   - k-anonymity: only gaps with at least k distinct reporters are on the board; answers hold counts and never a
//     reporter or tester key id (CWE-359);
//   - vote integrity: one report per key, pack, app version and pair, the newest replaces the older (CWE-294); one
//     key is one voice in a pack's intent counts however many version labels it used; keys that uploaded for the
//     publisher do not count, also when they became uploaders after they voted (self-promotion);
//   - bounded: the pack reports' budget of 120 per key per hour is shared, 1,000 live reports per key (its own
//     oldest makes room, so one key cannot push out the others), 20,000 per gateway, 90 days, memory only like the
//     gap reports, 200 rows and 5 candidates per answer (CWE-400, CWE-770);
//   - locking: the gap store's lock is released before the commons lock is taken, never both (CWE-833).
//
// Known limits: k keys held by one person can close a gap with a bad skill (Sybil); the people who asked then report
// it as failing and it opens again once they are not outnumbered. Nothing is paid: crediting a publisher for a closed
// gap needs the project owner's decision and must record the moment of closing, because this board is recomputed
// from the reports that are alive now.
//
// Dependencies: Go standard library; the node module's embodiedpack (tag check) and embodiedscope (intent menu).

import (
	"net/http"
	"sort"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

const (
	intentVotesMax     = 20000 // live intent reports per gateway (as gapsMaxEntries)
	intentVotesPerKey  = 1000  // live intent reports per key
	boardCandidates    = 5     // packs shown per open gap
	summaryMaxIntents  = 64    // intent rows in one pack summary
	gapStatusOpen      = "open"
	gapStatusClosed    = "closed"
	gapKindCannotDo    = "cannot_do"
	errBadIntentFilter = "intent must be a word of the remote-hands menu"
)

// skillPair says what a skill does: an intent of the remote-hands menu in one app.
type skillPair struct{ app, intent string }

// intentVoteKey names one replay report about a pack's skills for one pair.
type intentVoteKey struct {
	key, version string
	pair         skillPair
}

// intentVote is a key's latest such report. since is when its present answer was first given: repeating a report
// does not move it, changing the answer does.
type intentVote struct {
	ok        bool
	at, since time.Time
}

// packSkillPairs counts a verified pack's skills per app and intent. refused is the number of tagged skills that
// failed a check.
//
// Security: a skill that an importer would skip is never counted, so a pack cannot claim an intent with a tag that
// is not in the skill's digest (CWE-345); an unreadable segment counts nothing (fail closed, CWE-636).
func packSkillPairs(v *embodiedpack.Verified) (pairs map[skillPair]int, refused int) {
	seg, has := v.Pack.Segments["skills"]
	if !has {
		return nil, 0
	}
	tags, refused, err := embodiedpack.TaggedSkills(seg, v.Head.Apps)
	if err != nil {
		return nil, 0
	}
	pairs = make(map[skillPair]int, len(tags))
	for _, t := range tags {
		pairs[skillPair{t.App, t.Intent}]++
	}
	return pairs, refused
}

// hasIntent reports whether the pack has a verified skill for intent, in app or (app "") in any of its apps.
func (p *commonsPack) hasIntent(app, intent string) bool {
	if app != "" {
		return p.pairs[skillPair{app, intent}] > 0
	}
	for q := range p.pairs {
		if q.intent == intent {
			return true
		}
	}
	return false
}

// commonsIntentReplay records a replay report that names an app and an intent (the second form of
// POST /v1/embodied/packs/{id}/replays). ver already passed the version pattern; good is the vote: more successes
// than failures. The pack's own vote and score are not touched: a key that also wants to rate the whole pack sends
// the report without app and intent.
func (g *Gateway) commonsIntentReplay(w http.ResponseWriter, k *APIKey, id, ver string, pair skillPair, good bool) *apiErr {
	// SECURITY: allow-list before anything is looked up (CWE-20).
	if !commonsAppRe.MatchString(pair.app) || !containsString(embodiedscope.Intents, pair.intent) {
		return newErr(400, "a report about one intent needs both app and an intent of the remote-hands menu", "invalid_request")
	}
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	p, e := c.votableLocked(id, k)
	if e != nil {
		return e
	}
	// SECURITY: only a pair the pack's signed skills carry can be reported on, so reports cannot create claims.
	if p.pairs[pair] == 0 {
		return newErr(400, "this pack has no verified skill for that app and intent", "no_such_skill")
	}
	now := c.now()
	win, e := c.voteBudgetLocked(k.ID, now)
	if e != nil {
		return e
	}
	c.voteWindow[k.ID] = append(win, now)
	c.addIntentVoteLocked(id, intentVoteKey{k.ID, ver, pair}, good, now)
	return ok200(w, c.summaryLocked(p, k))
}

// addIntentVoteLocked stores one report and keeps the store inside its limits.
func (c *embodiedCommons) addIntentVoteLocked(id string, vk intentVoteKey, good bool, now time.Time) {
	votes := c.intentVotes[id]
	if votes == nil {
		votes = map[intentVoteKey]intentVote{}
		c.intentVotes[id] = votes
	}
	v := intentVote{ok: good, at: now, since: now}
	if old, had := votes[vk]; had && old.ok == good && now.Sub(old.at) <= gapsMaxAge {
		v.since = old.since
	}
	votes[vk] = v // SECURITY: replaces this key's earlier report, so resending cannot inflate (CWE-294)

	// SECURITY: expired reports go, then at most one more, because one was added: the key's own oldest over its own
	// limit, else the oldest of all over the gateway's (CWE-770).
	type ref struct {
		votes map[intentVoteKey]intentVote
		vk    intentVoteKey
		at    time.Time
	}
	var oldest, oldestMine ref
	n, mine := 0, 0
	for pack, votes := range c.intentVotes {
		for k, v := range votes {
			if now.Sub(v.at) > gapsMaxAge {
				delete(votes, k)
				continue
			}
			n++
			if oldest.votes == nil || v.at.Before(oldest.at) {
				oldest = ref{votes, k, v.at}
			}
			if k.key != vk.key {
				continue
			}
			mine++
			if oldestMine.votes == nil || v.at.Before(oldestMine.at) {
				oldestMine = ref{votes, k, v.at}
			}
		}
		if len(votes) == 0 {
			delete(c.intentVotes, pack)
		}
	}
	switch {
	case mine > intentVotesPerKey:
		delete(oldestMine.votes, oldestMine.vk)
	case n > intentVotesMax:
		delete(oldest.votes, oldest.vk)
	}
}

// intentVoteCounts reports whether a stored report still counts for pack p.
//
// Security: a key that uploads for the publisher has no say about its packs, also when it became an uploader after
// it reported (self-promotion).
func (c *embodiedCommons) intentVoteCounts(p *commonsPack, key string, v intentVote, now time.Time) bool {
	return now.Sub(v.at) <= gapsMaxAge && !c.uploadersOf[p.Publisher][key]
}

// intentCountsLocked returns {ok, fail} per pair of pack p over all app versions, one voice per key: its newest
// report. A key cannot add weight by using more version labels (Sybil at no cost, CWE-294).
func (c *embodiedCommons) intentCountsLocked(p *commonsPack, now time.Time) map[skillPair][2]int {
	type voice struct {
		pair skillPair
		key  string
	}
	newest := map[voice]intentVote{}
	for vk, v := range c.intentVotes[p.ID] {
		if !c.intentVoteCounts(p, vk.key, v, now) {
			continue
		}
		w := voice{vk.pair, vk.key}
		// Two reports of the same instant: the failure counts, so the answer does not depend on map order.
		if old, had := newest[w]; !had || v.at.After(old.at) || (v.at.Equal(old.at) && !v.ok) {
			newest[w] = v
		}
	}
	out := map[skillPair][2]int{}
	for w, v := range newest {
		n := out[w.pair]
		if v.ok {
			n[0]++
		} else {
			n[1]++
		}
		out[w.pair] = n
	}
	return out
}

// intentRowsLocked is the `intents` list of a pack summary: what the pack's signed skills do and what testers say
// about each, sorted by app and intent. Counts only. At most summaryMaxIntents rows (CWE-400).
func (c *embodiedCommons) intentRowsLocked(p *commonsPack) []Map {
	if len(p.pairs) == 0 {
		return nil
	}
	pairs := make([]skillPair, 0, len(p.pairs))
	for q := range p.pairs {
		pairs = append(pairs, q)
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].app != pairs[j].app {
			return pairs[i].app < pairs[j].app
		}
		return pairs[i].intent < pairs[j].intent
	})
	said := c.intentCountsLocked(p, c.now())
	rows := make([]Map, 0, min(len(pairs), summaryMaxIntents))
	for _, q := range pairs[:min(len(pairs), summaryMaxIntents)] {
		n := said[q]
		rows = append(rows, Map{"app": q.app, "intent": q.intent, "skills": p.pairs[q],
			"ok_votes": n[0], "fail_votes": n[1], "score": wilson(n[0], n[0]+n[1])})
	}
	return rows
}

// intentScoreLocked is the best score among pack p's rows for intent (in app, or in any app when app is ""): the
// order of GET /v1/embodied/packs?intent=.
func (c *embodiedCommons) intentScoreLocked(p *commonsPack, app, intent string) float64 {
	best := 0.0
	for q, n := range c.intentCountsLocked(p, c.now()) {
		if q.intent == intent && (app == "" || q.app == app) {
			best = max(best, wilson(n[0], n[0]+n[1]))
		}
	}
	return best
}

// intentTally is what testers say about one pack for one gap (app, app version and intent): at most one report per
// key exists for it.
type intentTally struct {
	ok, fail int
	okSince  []time.Time
}

// closedSince reports whether the testers' word closes a gap and since when: at least k keys say the skill works
// and more say so than say it fails. The moment is when the k-th of them first said so.
func (t *intentTally) closedSince(k int) (time.Time, bool) {
	if t.ok < k || t.ok <= t.fail {
		return time.Time{}, false
	}
	sort.Slice(t.okSince, func(i, j int) bool { return t.okSince[i].Before(t.okSince[j]) })
	return t.okSince[k-1], true
}

// votedDown reports whether testers rejected the pack for a gap: at least k failures, and no fewer than successes.
func (t *intentTally) votedDown(k int) bool { return t.fail >= k && t.fail >= t.ok }

// boardRow is one gap of the board while it is being put together.
type boardRow struct {
	gapRequest
	by    *commonsPack // the pack that closed it, nil while open
	since time.Time    // when by had enough testers
}

// commonsGapBoard handles GET /v1/embodied/gaps/board?app=&intent=&status=. Open gaps come first, most asked first.
//
// An open gap lists up to five packs that have a skill for it and are not voted down, with how many more good
// reports each needs; an empty list means that nobody has published an answer yet. A closed gap names the pack that
// got its k-th good report first, and says whether it was published after the gap was public.
func (g *Gateway) commonsGapBoard(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	app, intent, status := q.Get("app"), q.Get("intent"), q.Get("status")
	if app != "" && !commonsAppRe.MatchString(app) {
		return newErr(400, "bad app", "invalid_request")
	}
	if intent != "" && !containsString(embodiedscope.Intents, intent) {
		return newErr(400, errBadIntentFilter, "invalid_request")
	}
	if status != "" && status != gapStatusOpen && status != gapStatusClosed {
		return newErr(400, "status must be open or closed", "invalid_request")
	}
	// SECURITY: k distinct reporters before a gap is on the board (CWE-359). This call takes and releases the gap
	// store's lock before the commons lock is taken.
	asked := g.gaps.requests(app, intent)
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	said := c.boardTalliesLocked(asked)
	rows := make([]boardRow, 0, len(asked))
	open := 0
	for _, a := range asked {
		row := boardRow{gapRequest: a}
		for id, t := range said[a.gapRow] {
			since, enough := t.closedSince(c.warnK)
			if p := c.packs[id]; enough && (row.by == nil || closedBefore(p, since, row.by, row.since)) {
				row.by, row.since = p, since
			}
		}
		if row.by == nil {
			open++
		}
		if status == "" || (status == gapStatusOpen) == (row.by == nil) {
			rows = append(rows, row)
		}
	}
	// requests() sorted by reporters; a stable sort by status keeps that order inside both groups.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].by == nil && rows[j].by != nil })
	rows = rows[:min(len(rows), commonsListMax)]
	claims := c.boardClaimsLocked(rows)
	out := make([]Map, 0, len(rows))
	for _, row := range rows {
		m := Map{"app": row.app, "app_version": row.version, "intent": row.intent, "reporters": row.reporters,
			"asked_at": row.asked.UnixMilli()}
		if row.by == nil {
			m["status"] = gapStatusOpen
			m["candidates"] = c.boardCandidatesLocked(row, claims[skillPair{row.app, row.intent}], said[row.gapRow])
		} else {
			t := said[row.gapRow][row.by.ID]
			at := row.since
			if at.Before(row.asked) {
				at = row.asked // the answer was there before enough keys asked
			}
			m["status"] = gapStatusClosed
			m["closed_at"] = at.UnixMilli()
			m["closed_by"] = Map{"pack": row.by.ID, "publisher": row.by.Publisher, "app_version": row.by.AppVersion,
				"ok_votes": t.ok, "fail_votes": t.fail, "after_request": row.by.AddedAt >= row.asked.UnixMilli()}
		}
		out = append(out, m)
	}
	return ok200(w, Map{"object": "list", "data": out, "open": open, "closed": len(asked) - open, "min_reporters": c.warnK})
}

// closedBefore reports whether pack a, with enough testers since sa, closed a gap before pack b. Ties go to the pack
// that was published first, then to the lower id, so the answer does not depend on map order.
func closedBefore(a *commonsPack, sa time.Time, b *commonsPack, sb time.Time) bool {
	if !sa.Equal(sb) {
		return sa.Before(sb)
	}
	if a.AddedAt != b.AddedAt {
		return a.AddedAt < b.AddedAt
	}
	return a.ID < b.ID
}

// boardTalliesLocked reads every live intent report once and adds it to the asked gap it speaks about: gap -> pack
// id -> tally. Reports about anything nobody asked for are left out.
func (c *embodiedCommons) boardTalliesLocked(asked []gapRequest) map[gapRow]map[string]*intentTally {
	said := make(map[gapRow]map[string]*intentTally, len(asked))
	for _, a := range asked {
		said[a.gapRow] = map[string]*intentTally{}
	}
	now := c.now()
	for id, votes := range c.intentVotes {
		p := c.packs[id]
		for vk, v := range votes {
			packs, wanted := said[gapRow{kind: gapKindCannotDo, app: vk.pair.app, version: vk.version, intent: vk.pair.intent}]
			if !wanted || !c.intentVoteCounts(p, vk.key, v, now) {
				continue
			}
			t := packs[id]
			if t == nil {
				t = &intentTally{}
				packs[id] = t
			}
			if v.ok {
				t.ok++
				t.okSince = append(t.okSince, v.since)
			} else {
				t.fail++
			}
		}
	}
	return said
}

// boardClaimsLocked lists, for the pairs of the open rows, the packs that carry a skill for them, newest first.
func (c *embodiedCommons) boardClaimsLocked(rows []boardRow) map[skillPair][]*commonsPack {
	claims := map[skillPair][]*commonsPack{}
	for _, row := range rows {
		if row.by == nil {
			claims[skillPair{row.app, row.intent}] = nil
		}
	}
	for _, p := range c.packs {
		for q := range p.pairs {
			if _, wanted := claims[q]; wanted {
				claims[q] = append(claims[q], p)
			}
		}
	}
	for _, l := range claims {
		sort.Slice(l, func(i, j int) bool {
			if l[i].AddedAt != l[j].AddedAt {
				return l[i].AddedAt > l[j].AddedAt
			}
			return l[i].ID < l[j].ID
		})
	}
	return claims
}

// boardCandidatesLocked picks the packs an open row shows: most good reports first, then fewest bad ones, then packs
// published for the asked app version, then the newest. Packs that were voted down are left out.
func (c *embodiedCommons) boardCandidatesLocked(row boardRow, claims []*commonsPack, said map[string]*intentTally) []Map {
	type cand struct {
		p *commonsPack
		t *intentTally
	}
	var l []cand
	// Packs nobody reported on rank by version and age only, so the five newest for the asked version and the five
	// newest for other versions are enough; this keeps the sort short however many packs claim the pair (CWE-400).
	untested := map[bool]int{}
	for _, p := range claims {
		t := said[p.ID]
		if t == nil {
			same := p.AppVersion == row.version
			if untested[same]++; untested[same] > boardCandidates {
				continue
			}
			t = &intentTally{}
		}
		if !t.votedDown(c.warnK) {
			l = append(l, cand{p, t})
		}
	}
	// Stable: claims are newest first.
	sort.SliceStable(l, func(i, j int) bool {
		a, b := l[i], l[j]
		if a.t.ok != b.t.ok {
			return a.t.ok > b.t.ok
		}
		if a.t.fail != b.t.fail {
			return a.t.fail < b.t.fail
		}
		return a.p.AppVersion == row.version && b.p.AppVersion != row.version
	})
	out := []Map{}
	for _, x := range l[:min(len(l), boardCandidates)] {
		out = append(out, Map{"pack": x.p.ID, "publisher": x.p.Publisher, "app_version": x.p.AppVersion,
			"ok_votes": x.t.ok, "fail_votes": x.t.fail, "needs": max(c.warnK-x.t.ok, x.t.fail-x.t.ok+1)})
	}
	return out
}
