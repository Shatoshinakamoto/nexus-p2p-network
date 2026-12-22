// embodied_gap_board_test.go -- tests of the ENW-29 gap board, intent reports and intent listings
// (embodied_gap_board.go).
//
// Covers: a gap closes only on reports that name the intent, for that app version, from k distinct keys that
// outnumber the failures; pack votes never close a gap and intent reports never change the pack's own vote or an
// app-update warning; the first pack to get its k-th good report is the closer, with fixed tie-breaks; a gap opens
// again when the reports turn or the pack goes; reports of a publisher's own uploaders do not count, also when they
// became uploaders later (self-promotion); one key is one voice however many versions it reports (CWE-294); tags that
// fail a check are not counted and only the uploader is told (CWE-345); input refusals (CWE-20); report limits and
// ageing (CWE-770); nothing below k reporters and no key id in any answer (CWE-359); the index on disk keeps its
// shape and intents are derived again after a restart.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

// boardRig is a commons with a clock the test moves.
type boardRig struct {
	*env
	t     *testing.T
	clock time.Time
}

func newBoardRig(t *testing.T, dir string) *boardRig {
	b := &boardRig{env: commonsEnv(t, dir), t: t, clock: time.Now()}
	now := func() time.Time { return b.clock }
	b.gw.commons.now, b.gw.gaps.now = now, now
	return b
}

func (b *boardRig) keys(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = b.userKey(-1)
	}
	return out
}

// taggedSkill is a well-formed export with a right digest. intent "" leaves the tag out.
func taggedSkill(t *testing.T, app, name, intent string) Map {
	t.Helper()
	skill := Map{"kind": embodiedpack.SkillExportKind, "name": name, "app": app, "start_state": "s0", "goal_state": "s1",
		"params": []any{}, "steps": []any{Map{"expect_from": "s0", "action": Map{"kind": "click", "target": "button:Go"},
			"expect_to": "s1", "param": nil}}}
	if intent != "" {
		skill["intent"] = intent
	}
	// encoding/json writes map keys sorted, and everything here is plain ASCII: this is the digest input.
	canon, err := json.Marshal(skill)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	return Map{"sha256": hex.EncodeToString(sum[:]), "skill": skill}
}

// signedPack signs a pack with the given skills; a nil key makes a new publisher.
func (b *boardRig) signedPack(priv ed25519.PrivateKey, apps []string, skills ...Map) json.RawMessage {
	b.t.Helper()
	if priv == nil {
		_, priv, _ = ed25519.GenerateKey(rand.Reader)
	}
	seg, _ := json.Marshal(Map{"skills": skills})
	raw, err := embodiedpack.Sign(priv, b.clock.Add(-time.Minute).UnixMilli(), apps, map[string]string{"skills": string(seg)})
	if err != nil {
		b.t.Fatal(err)
	}
	return raw
}

// publish publishes with key and returns the pack id.
func (b *boardRig) publish(key string, pack json.RawMessage, ver string) string {
	b.t.Helper()
	r := b.call("POST", "/v1/embodied/packs", key, Map{"pack": pack, "app_version": ver})
	if r.status != 201 {
		b.t.Fatalf("publish: %d %s", r.status, r.text)
	}
	return r.json["id"].(string)
}

// answer publishes a pack of a new publisher and key with one skill per intent for app.
func (b *boardRig) answer(app, ver string, intents ...string) string {
	b.t.Helper()
	var skills []Map
	for _, i := range intents {
		skills = append(skills, taggedSkill(b.t, app, "do-"+i, i))
	}
	return b.publish(b.userKey(-1), b.signedPack(nil, []string{app}, skills...), ver)
}

func (b *boardRig) ask(keys []string, app, ver, intent string) {
	b.t.Helper()
	for _, k := range keys {
		if r := b.call("POST", "/v1/embodied/gaps", k, Map{"kind": "cannot_do", "app": app, "app_version": ver, "intent": intent}); r.status != 200 {
			b.t.Fatalf("gap report: %d %s", r.status, r.text)
		}
	}
}

// tell reports a replay of one intent of a pack from each key.
func (b *boardRig) tell(keys []string, pack, app, ver, intent string, works bool) resp {
	b.t.Helper()
	var last resp
	for _, k := range keys {
		body := Map{"app_version": ver, "ok": 1, "fail": 0, "app": app, "intent": intent}
		if !works {
			body["ok"], body["fail"] = 0, 1
		}
		if last = b.call("POST", "/v1/embodied/packs/"+pack+"/replays", k, body); last.status != 200 {
			b.t.Fatalf("intent report: %d %s", last.status, last.text)
		}
	}
	return last
}

// board reads the board and returns its rows by "app version intent".
func (b *boardRig) board(query string) (map[string]Map, resp) {
	b.t.Helper()
	r := b.call("GET", "/v1/embodied/gaps/board"+query, b.reader(), nil)
	if r.status != 200 {
		b.t.Fatalf("board: %d %s", r.status, r.text)
	}
	out := map[string]Map{}
	for _, x := range r.json["data"].([]any) {
		m := x.(map[string]any)
		out[m["app"].(string)+" "+m["app_version"].(string)+" "+m["intent"].(string)] = m
	}
	return out, r
}

func (b *boardRig) reader() string { return b.userKey(-1) }

func intField(m Map, k string) int { return int(m[k].(float64)) }

// intents returns the ok/fail counts of a pack summary per "app intent".
func intents(m Map) map[string][2]int {
	out := map[string][2]int{}
	l, _ := m["intents"].([]any)
	for _, x := range l {
		r := x.(map[string]any)
		out[r["app"].(string)+" "+r["intent"].(string)] = [2]int{intField(r, "ok_votes"), intField(r, "fail_votes")}
	}
	return out
}

func TestGapBoardClosesOnIntentReports(t *testing.T) {
	b := newBoardRig(t, "")
	askers := b.keys(5)
	b.ask(askers[:4], "excel", "16.89", "print")
	if rows, r := b.board(""); len(rows) != 0 || intField(r.json, "open") != 0 {
		t.Fatalf("below k reporters nothing may be shown: %s", r.text)
	}
	b.clock = b.clock.Add(time.Hour)
	asked := b.clock
	b.ask(askers[4:], "excel", "16.89", "print")
	b.ask(askers, "excel", "16.89", "create_file")
	rows, r := b.board("?app=excel")
	row := rows["excel 16.89 print"]
	if len(rows) != 2 || row["status"] != "open" || len(row["candidates"].([]any)) != 0 || intField(row, "reporters") != 5 ||
		int64(row["asked_at"].(float64)) != asked.UnixMilli() {
		t.Fatalf("an unanswered gap: %s", r.text)
	}

	// A pack with a skill for both intents turns up as a candidate that needs k good reports.
	b.clock = b.clock.Add(time.Hour)
	id := b.answer("excel", "16.89", "print", "create_file")
	rows, r = b.board("")
	c := rows["excel 16.89 print"]["candidates"].([]any)
	if len(c) != 1 || c[0].(map[string]any)["pack"] != id || intField(c[0].(map[string]any), "needs") != 5 {
		t.Fatalf("candidate: %s", r.text)
	}

	// Good votes on the whole pack say nothing about one skill: the gap stays open.
	testers := b.keys(5)
	for _, k := range testers {
		if r := vote(b.env, k, id, "16.89", 3, 0); r.status != 200 {
			t.Fatalf("pack vote: %d", r.status)
		}
	}
	// Neither do reports for another app version, nor a key that repeats itself.
	b.tell(testers, id, "excel", "16.88", "print", true)
	for i := 0; i < 3; i++ {
		b.tell(testers[:4], id, "excel", "16.89", "print", true)
	}
	rows, r = b.board("")
	c = rows["excel 16.89 print"]["candidates"].([]any)
	if rows["excel 16.89 print"]["status"] != "open" || intField(c[0].(map[string]any), "ok_votes") != 4 || intField(c[0].(map[string]any), "needs") != 1 {
		t.Fatalf("four keys are not five: %s", r.text)
	}

	// The fifth key closes it. The other intent of the same pack stays open.
	b.clock = b.clock.Add(time.Hour)
	b.tell(testers[4:], id, "excel", "16.89", "print", true)
	rows, r = b.board("")
	row = rows["excel 16.89 print"]
	if row["status"] != "closed" || int64(row["closed_at"].(float64)) != b.clock.UnixMilli() {
		t.Fatalf("five keys close the gap: %s", r.text)
	}
	by := row["closed_by"].(map[string]any)
	if by["pack"] != id || intField(by, "ok_votes") != 5 || intField(by, "fail_votes") != 0 || by["after_request"] != true {
		t.Fatalf("closer: %s", r.text)
	}
	if rows["excel 16.89 create_file"]["status"] != "open" || intField(r.json, "open") != 1 || intField(r.json, "closed") != 1 {
		t.Fatalf("nobody reported on create_file: %s", r.text)
	}
	// Open gaps come first; the filters agree with the statuses.
	if r.json["data"].([]any)[0].(map[string]any)["status"] != "open" {
		t.Fatalf("open first: %s", r.text)
	}
	for q, want := range map[string]string{"?status=open": "excel 16.89 create_file", "?status=closed": "excel 16.89 print",
		"?intent=print": "excel 16.89 print", "?app=excel&intent=create_file": "excel 16.89 create_file", "?app=word": ""} {
		rows, r := b.board(q)
		if _, has := rows[want]; (want == "" && len(rows) != 0) || (want != "" && (len(rows) != 1 || !has)) {
			t.Fatalf("%s: %s", q, r.text)
		}
	}
	// SECURITY: no reporter or tester key id anywhere (CWE-359).
	for _, k := range append(append([]string{}, askers...), testers...) {
		if strings.Contains(r.text, idOfKey(b.env, k)) {
			t.Fatal("key ids must never be shown")
		}
	}
}

// TestIntentReportsLeaveThePackVoteAlone: the two kinds of report do not mix, in either direction.
func TestIntentReportsLeaveThePackVoteAlone(t *testing.T) {
	b := newBoardRig(t, "")
	id := b.answer("excel", "16.88", "print", "create_file")
	testers := b.keys(5)
	s := b.tell(testers, id, "excel", "16.89", "print", false)
	if intField(s.json, "ok_votes") != 0 || intField(s.json, "fail_votes") != 0 || s.json["score"].(float64) != 0 || s.json["warning"] != false {
		t.Fatalf("intent reports must not change the pack's vote: %s", s.text)
	}
	if got := intents(s.json); !reflect.DeepEqual(got, map[string][2]int{"excel print": {0, 5}, "excel create_file": {0, 0}}) {
		t.Fatalf("intent counts: %v", got)
	}
	// Five failing pack votes are an app-update warning; the intent counts stay.
	for _, k := range testers {
		s = vote(b.env, k, id, "16.89", 0, 1)
	}
	if intField(s.json, "fail_votes") != 5 || s.json["warning"] != true || intents(s.json)["excel print"] != [2]int{0, 5} {
		t.Fatalf("pack votes: %s", s.text)
	}
}

// TestGapBoardFirstCloser: the pack that got its k-th good report first is the closer; then the older pack, then the
// lower id. A pack that worked before anyone asked closes the gap at the moment it became public.
func TestGapBoardFirstCloser(t *testing.T) {
	b := newBoardRig(t, "")
	b.ask(b.keys(5), "excel", "2", "print")
	old := b.answer("excel", "2", "print")
	b.clock = b.clock.Add(time.Minute)
	young := b.answer("excel", "2", "print")
	testers := b.keys(5)
	closer := func(intent string) Map {
		rows, r := b.board("?intent=" + intent)
		row := rows["excel 2 "+intent]
		if row["status"] != "closed" {
			t.Fatalf("not closed: %s", r.text)
		}
		return row
	}
	// The younger pack gets its reports first.
	b.tell(testers, young, "excel", "2", "print", true)
	won := b.clock
	b.clock = b.clock.Add(time.Minute)
	b.tell(testers, old, "excel", "2", "print", true)
	if row := closer("print"); row["closed_by"].(map[string]any)["pack"] != young || int64(row["closed_at"].(float64)) != won.UnixMilli() {
		t.Fatalf("first to be proven: %v", row)
	}
	// Repeating a good report does not make it younger; more reports for the other pack do not take the place over.
	b.clock = b.clock.Add(time.Hour)
	b.tell(testers, young, "excel", "2", "print", true)
	b.tell(b.keys(4), old, "excel", "2", "print", true)
	if row := closer("print"); row["closed_by"].(map[string]any)["pack"] != young || int64(row["closed_at"].(float64)) != won.UnixMilli() {
		t.Fatalf("a repeated report keeps its time: %v", row)
	}
	// Reports of the same moment: the older pack.
	a1 := b.answer("excel", "2", "scroll")
	b.clock = b.clock.Add(time.Minute)
	a2 := b.answer("excel", "2", "scroll")
	b.tell(testers, a2, "excel", "2", "scroll", true)
	b.tell(testers, a1, "excel", "2", "scroll", true)
	b.clock = b.clock.Add(time.Hour)
	b.ask(b.keys(5), "excel", "2", "scroll")
	row := closer("scroll")
	if by := row["closed_by"].(map[string]any); by["pack"] != a1 || by["after_request"] != false || int64(row["closed_at"].(float64)) != b.clock.UnixMilli() {
		t.Fatalf("tie and an answer older than the request: %v", row)
	}
	// Same moment and same age: the lower id.
	x, y := &commonsPack{ID: "pk_a", AddedAt: 5}, &commonsPack{ID: "pk_b", AddedAt: 5}
	if !closedBefore(x, won, y, won) || closedBefore(y, won, x, won) {
		t.Fatal("the lower id must win a full tie")
	}
}

// TestGapBoardOpensAgain: a closed gap opens when the reports turn, when the pack is deleted, and when the reports
// come from the publisher's own uploaders.
func TestGapBoardOpensAgain(t *testing.T) {
	b := newBoardRig(t, "")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	up := b.userKey(-1)
	b.ask(b.keys(5), "word", "3", "print")
	id := b.publish(up, b.signedPack(priv, []string{"word"}, taggedSkill(t, "word", "p", "print")), "3")
	good := b.keys(5)
	b.tell(good, id, "word", "3", "print", true)
	state := func() Map {
		rows, _ := b.board("")
		return rows["word 3 print"]
	}
	if state()["status"] != "closed" {
		t.Fatal("setup: the gap must be closed")
	}
	// Five failures against five successes are no majority: open again, and the pack is voted down.
	bad := b.keys(5)
	b.tell(bad, id, "word", "3", "print", false)
	if s := state(); s["status"] != "open" || len(s["candidates"].([]any)) != 0 {
		t.Fatalf("no majority: %v", s)
	}
	// One of them changes its mind: 6 to 4.
	b.tell(bad[:1], id, "word", "3", "print", true)
	if s := state(); s["status"] != "closed" || intField(s["closed_by"].(map[string]any), "fail_votes") != 4 {
		t.Fatalf("a changed report counts: %v", s)
	}
	// Two of the good reporters turn out to upload for the same publisher: their reports stop counting (4 to 4).
	for i, k := range good[:2] {
		b.clock = b.clock.Add(time.Second)
		b.publish(k, b.signedPack(priv, []string{"word"}, taggedSkill(t, "word", fmt.Sprint("q", i), "scroll")), "3")
	}
	if s := state(); s["status"] != "open" || intField(s["candidates"].([]any)[0].(map[string]any), "ok_votes") != 4 {
		t.Fatalf("uploaders have no say: %v", s)
	}
	if r := b.call("POST", "/v1/embodied/packs/"+id+"/replays", good[0], Map{"app_version": "3", "ok": 1, "app": "word", "intent": "print"}); r.status != 403 {
		t.Fatalf("an uploader's new report: want 403, got %d", r.status)
	}
	// Deleting the pack drops its reports with it.
	if r := b.call("DELETE", "/v1/embodied/packs/"+id, up, nil); r.status != 200 {
		t.Fatalf("delete: %d", r.status)
	}
	if s := state(); s["status"] != "open" || len(s["candidates"].([]any)) != 0 {
		t.Fatalf("deleted: %v", s)
	}
	if n := len(b.gw.commons.intentVotes[id]); n != 0 {
		t.Fatalf("%d reports outlived the pack", n)
	}
}

// TestGapBoardCandidates: five at most, most good reports first, then fewest bad ones, then packs for the asked
// version, then the newest; voted-down packs are left out.
func TestGapBoardCandidates(t *testing.T) {
	b := newBoardRig(t, "")
	b.ask(b.keys(5), "ed", "9", "scroll")
	var ids []string
	for i := 0; i < 8; i++ {
		ver := "8"
		if i == 0 {
			ver = "9" // the oldest pack is the only one made for the asked version
		}
		b.clock = b.clock.Add(time.Minute)
		ids = append(ids, b.answer("ed", ver, "scroll"))
	}
	k := b.keys(5)
	b.tell(k[:2], ids[3], "ed", "9", "scroll", true)
	b.tell(k[:1], ids[2], "ed", "9", "scroll", false)
	b.tell(k, ids[7], "ed", "9", "scroll", false)
	rows, r := b.board("")
	var got []string
	for _, c := range rows["ed 9 scroll"]["candidates"].([]any) {
		got = append(got, c.(map[string]any)["pack"].(string))
	}
	if want := []string{ids[3], ids[0], ids[6], ids[5], ids[4]}; !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates:\n got %v\nwant %v\n%s", got, want, r.text)
	}
}

func TestIntentReportRefusals(t *testing.T) {
	b := newBoardRig(t, "")
	good := taggedSkill(t, "ed", "a", "print")
	forged := taggedSkill(t, "ed", "b", "scroll")
	forged["skill"].(Map)["intent"] = "capture" // the digest still belongs to "scroll"
	other := taggedSkill(t, "mail", "c", "read")
	up := b.userKey(-1)
	id := b.publish(up, b.signedPack(nil, []string{"ed"}, good, forged, other, taggedSkill(t, "ed", "d", "")), "1")
	k := b.userKey(-1)
	for i, c := range []struct {
		body Map
		code string
	}{
		{Map{"app_version": "1", "ok": 1, "app": "ed"}, "invalid_request"},
		{Map{"app_version": "1", "ok": 1, "intent": "print"}, "invalid_request"},
		{Map{"app_version": "1", "ok": 1, "app": "ed", "intent": "pay"}, "invalid_request"},
		{Map{"app_version": "1", "ok": 1, "app": "ed", "intent": 7}, "invalid_request"},
		{Map{"app_version": "1", "ok": 1, "app": "my app", "intent": "print"}, "invalid_request"},
		{Map{"app_version": "1", "ok": 0, "app": "ed", "intent": "print"}, "invalid_request"},
		{Map{"app_version": "1", "ok": 1, "app": "ed", "intent": "print", "note": "x"}, "invalid_request"},
		{Map{"app_version": "1", "ok": 1, "app": "ed", "intent": "scroll"}, "no_such_skill"},  // the forged tag's old word
		{Map{"app_version": "1", "ok": 1, "app": "ed", "intent": "capture"}, "no_such_skill"}, // and its new one
		{Map{"app_version": "1", "ok": 1, "app": "mail", "intent": "read"}, "no_such_skill"},  // app not in the head
	} {
		if r := b.call("POST", "/v1/embodied/packs/"+id+"/replays", k, c.body); r.status != 400 || !strings.Contains(r.text, c.code) {
			t.Errorf("case %d: want 400 %s, got %d %s", i, c.code, r.status, r.text)
		}
	}
	if n := len(b.gw.commons.voteWindow[idOfKey(b.env, k)]); n != 0 {
		t.Errorf("refused reports must not use up the budget: %d", n)
	}
	if r := b.call("POST", "/v1/embodied/packs/pk_"+strings.Repeat("0", 32)+"/replays", k, Map{"app_version": "1", "ok": 1, "app": "ed", "intent": "print"}); r.status != 404 {
		t.Errorf("unknown pack: want 404, got %d", r.status)
	}
	// Only the uploader is told that two tagged skills do not count.
	mine, theirs := b.call("GET", "/v1/embodied/packs/"+id, up, nil), b.call("GET", "/v1/embodied/packs/"+id, k, nil)
	if intField(mine.json, "intents_refused") != 2 || strings.Contains(theirs.text, "intents_refused") {
		t.Errorf("refused tags: uploader %s, other %s", mine.text, theirs.text)
	}
	for _, q := range []string{"?app=my%20app", "?intent=pay", "?status=done"} {
		if r := b.call("GET", "/v1/embodied/gaps/board"+q, k, nil); r.status != 400 {
			t.Errorf("board%s: want 400, got %d", q, r.status)
		}
	}
	if r := b.call("GET", "/v1/embodied/packs?intent=pay", k, nil); r.status != 400 {
		t.Errorf("list with an unknown intent: want 400, got %d", r.status)
	}
	if r := b.call("GET", "/v1/embodied/gaps/board", "", nil); r.status != 401 {
		t.Errorf("no key: want 401, got %d", r.status)
	}
	if r := b.call("POST", "/v1/embodied/gaps/board", k, Map{}); r.status != 404 {
		t.Errorf("the board is read-only: got %d", r.status)
	}
	off := setup(t, nil)
	if r := off.call("GET", "/v1/embodied/gaps/board", off.userKey(-1), nil); r.status != 404 {
		t.Errorf("commons off: want 404, got %d", r.status)
	}
}

// TestIntentListing: ?intent= finds the packs whose signed skills do it, best reported on first, and one key is one
// voice in the counts however many versions it names.
func TestIntentListing(t *testing.T) {
	b := newBoardRig(t, "")
	first, second := b.answer("ed", "1", "print"), b.answer("ed", "1", "print", "scroll")
	b.answer("mail", "1", "read")
	list := func(q string) []string {
		var ids []string
		for _, x := range b.call("GET", "/v1/embodied/packs"+q, b.reader(), nil).json["data"].([]any) {
			ids = append(ids, x.(map[string]any)["id"].(string))
		}
		return ids
	}
	k := b.keys(3)
	// The first pack has the better vote as a whole, the second the better reports about printing.
	for _, x := range k {
		vote(b.env, x, first, "1", 1, 0)
	}
	b.tell(k, second, "ed", "1", "print", true)
	if got := list("?app=ed"); !reflect.DeepEqual(got, []string{first, second}) {
		t.Fatalf("by pack score: %v", got)
	}
	for _, q := range []string{"?app=ed&intent=print", "?intent=print"} {
		if got := list(q); !reflect.DeepEqual(got, []string{second, first}) {
			t.Fatalf("%s, by reports about it: %v", q, got)
		}
	}
	if got := list("?intent=print&limit=1"); !reflect.DeepEqual(got, []string{second}) {
		t.Fatalf("limit: %v", got)
	}
	if got := list("?app=mail&intent=print"); len(got) != 0 {
		t.Fatalf("mail cannot print: %v", got)
	}
	// SECURITY: thirty versions from one key are one voice, its newest (CWE-294).
	one := b.userKey(-1)
	var s resp
	for i := 0; i < 30; i++ {
		b.clock = b.clock.Add(time.Second)
		s = b.tell([]string{one}, first, "ed", fmt.Sprint("9.", i), "print", true)
	}
	if got := intents(s.json)["ed print"]; got != [2]int{1, 0} {
		t.Fatalf("one key, one voice: %v", got)
	}
	b.clock = b.clock.Add(time.Second)
	s = b.tell([]string{one}, first, "ed", "10", "print", false)
	if got := intents(s.json)["ed print"]; got != [2]int{0, 1} {
		t.Fatalf("the newest report is the voice: %v", got)
	}
	// Two reports of the same instant that disagree: the failure counts, whatever the map order.
	for i := 0; i < 20; i++ {
		s = b.tell([]string{one}, first, "ed", fmt.Sprint("11.", i), "print", true)
	}
	if got := intents(s.json)["ed print"]; got != [2]int{0, 1} {
		t.Fatalf("same instant: %v", got)
	}
}

// TestIntentReportLimits: the hourly budget is shared with pack votes, a key's own oldest report makes room over its
// limit, the oldest of all over the gateway's, and old reports stop counting.
func TestIntentReportLimits(t *testing.T) {
	b := newBoardRig(t, "")
	id := b.answer("ed", "1", "print")
	k := b.userKey(-1)
	for i := 0; i < commonsVotesPerHour-1; i++ {
		b.clock = b.clock.Add(time.Second)
		b.tell([]string{k}, id, "ed", fmt.Sprint("1.", i), "print", true)
	}
	if r := vote(b.env, k, id, "1", 1, 0); r.status != 200 {
		t.Fatalf("the last of the hour: %d %s", r.status, r.text)
	}
	if r := b.call("POST", "/v1/embodied/packs/"+id+"/replays", k, Map{"app_version": "2", "ok": 1, "app": "ed", "intent": "print"}); r.status != 429 {
		t.Fatalf("shared budget: want 429, got %d", r.status)
	}

	c := b.gw.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	pair := skillPair{"ed", "print"}
	add := func(key string, i int) intentVoteKey {
		b.clock = b.clock.Add(time.Millisecond)
		vk := intentVoteKey{key, fmt.Sprint(i), pair}
		c.addIntentVoteLocked(id, vk, true, b.clock)
		return vk
	}
	count := func(key string) int {
		n := 0
		for vk := range c.intentVotes[id] {
			if key == "" || vk.key == key {
				n++
			}
		}
		return n
	}
	c.intentVotes = map[string]map[intentVoteKey]intentVote{}
	stranger := add("stranger", 0)
	first := add("greedy", 0)
	for i := 1; i <= intentVotesPerKey+5; i++ {
		add("greedy", i)
	}
	if _, has := c.intentVotes[id][stranger]; !has || count("greedy") != intentVotesPerKey {
		t.Fatalf("a greedy key may only push out its own reports: stranger %v, greedy %d", has, count("greedy"))
	}
	if _, has := c.intentVotes[id][first]; has {
		t.Fatal("the greedy key's oldest report must be the one to go")
	}
	// Fill the gateway without going through 20,000 scans, then add one more.
	for i := count(""); i < intentVotesMax; i++ {
		b.clock = b.clock.Add(time.Millisecond)
		c.intentVotes[id][intentVoteKey{fmt.Sprint("k", i), "1", pair}] = intentVote{true, b.clock, b.clock}
	}
	add("late", 0)
	if _, has := c.intentVotes[id][stranger]; has || count("") != intentVotesMax {
		t.Fatalf("over the gateway's limit the oldest goes: oldest still there %v, %d reports", has, count(""))
	}
	// After 90 days nothing counts any more, and the next report clears it out.
	b.clock = b.clock.Add(gapsMaxAge + time.Second)
	if n := c.intentCountsLocked(c.packs[id], b.clock); len(n) != 0 {
		t.Fatalf("expired reports still count: %v", n)
	}
	add("new", 0)
	if count("") != 1 {
		t.Fatalf("expired reports still stored: %d", count(""))
	}
}

// TestGapRequestTimes: the board's asked_at is when the k-th of today's reporters first asked; a repeated report
// renews the entry and does not make the request younger.
func TestGapRequestTimes(t *testing.T) {
	b := newBoardRig(t, "")
	keys := b.keys(6)
	var at []time.Time
	for _, k := range keys {
		b.clock = b.clock.Add(time.Minute)
		at = append(at, b.clock)
		b.ask([]string{k}, "ed", "1", "print")
	}
	b.clock = b.clock.Add(80 * 24 * time.Hour)
	b.ask(keys[1:], "ed", "1", "print")
	if l := b.gw.gaps.requests("", ""); len(l) != 1 || l[0].reporters != 6 || !l[0].asked.Equal(at[4]) {
		t.Fatalf("k-th first report: %+v, want %v", l, at[4])
	}
	// The key that did not repeat itself drops out after 90 days; five are left.
	b.clock = b.clock.Add(11 * 24 * time.Hour)
	if l := b.gw.gaps.requests("ed", "print"); len(l) != 1 || l[0].reporters != 5 || !l[0].asked.Equal(at[5]) {
		t.Fatalf("after one report expired: %+v, want %v", l, at[5])
	}
	if l := b.gw.gaps.requests("word", ""); len(l) != 0 {
		t.Fatalf("app filter: %+v", l)
	}
}

// TestIntentsOfTheSharedVector: the pack written by nexus-database (tag inside the skill's digest) lists its one
// tagged skill, before and after a restart, and the index on disk holds nothing new.
func TestIntentsOfTheSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-intent-pack-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Pack json.RawMessage `json:"pack"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	b := newBoardRig(t, dir)
	id := b.publish(b.userKey(-1), v.Pack, "1.0")
	r := b.call("GET", "/v1/embodied/packs?app=ed&intent=create_file", b.reader(), nil)
	rows := r.json["data"].([]any)
	if len(rows) != 1 {
		t.Fatalf("list by intent: %s", r.text)
	}
	want := []any{map[string]any{"app": "ed", "intent": "create_file", "skills": 1.0, "ok_votes": 0.0, "fail_votes": 0.0, "score": 0.0}}
	if got := rows[0].(map[string]any)["intents"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("intents: %v", got)
	}
	b.tell(b.keys(2), id, "ed", "1.0", "create_file", true)
	// Something that saves the index: a pack vote.
	vote(b.env, b.userKey(-1), id, "1.0", 1, 0)
	ix, err := os.ReadFile(filepath.Join(dir, commonsIndexFile))
	if err != nil || strings.Contains(string(ix), "intent") || strings.Contains(string(ix), "pairs") {
		t.Fatalf("the index must keep its shape: %v %s", err, ix)
	}
	c, err := newEmbodiedCommons(dir, 5)
	if err != nil {
		t.Fatal(err)
	}
	if n := c.packs[id].pairs[skillPair{"ed", "create_file"}]; n != 1 || len(c.intentVotes) != 0 {
		t.Fatalf("after a restart: %d skills, %d reports", n, len(c.intentVotes))
	}
	// A pack without tags looks exactly as before.
	plain := b.publish(b.userKey(-1), rustVector(t), "1.0")
	if s := b.call("GET", "/v1/embodied/packs/"+plain, b.reader(), nil); strings.Contains(s.text, "intents") {
		t.Fatalf("no tags, no intents: %s", s.text)
	}
}
