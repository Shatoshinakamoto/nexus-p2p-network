package gateway

// nexus_sweep_test.go -- tests for ADR-038 E9a sweep jobs (nexus_sweep.go): slicing, BM25 order, reply parsing,
// the grounded stop rule, bounds and hostile bodies, parallel limits, fatal-error stop, and the HTTP route end to
// end against a fake node (off = 404, model allow-list, no tools sent, answer marked untrusted).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

const sweepQ = "What colour is the door of the lighthouse?"
const sweepFact = "The door of the lighthouse is painted violet."

// sweepCorpus is n filler paragraphs with the fact in paragraph at (or none when at < 0), one paragraph a slice
// at slice_bytes 600.
func sweepCorpus(n, at int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i == at {
			b.WriteString(sweepFact + " Nobody remembers who chose it.\n")
		} else {
			b.WriteString("Paragraph about harbour weather, tides and fishing boats number " + itoa(i) + ".\n")
		}
		b.WriteString(strings.Repeat("Gulls circle over the quay while nets dry in the wind.\n", 9))
	}
	return b.String()
}

func TestSweepCutSlices(t *testing.T) {
	// Line breaks in the second half are preferred, UTF-8 characters are never split, whitespace-only pieces drop.
	text := strings.Repeat("ab\n", 400) + strings.Repeat("é", 700) + "\n   \n"
	parts := cutSlices(text, 600)
	total := 0
	for _, p := range parts {
		if len(p) > 600 || !utf8.ValidString(p) || strings.TrimSpace(p) == "" {
			t.Fatalf("bad slice len=%d valid=%v", len(p), utf8.ValidString(p))
		}
		total += len(p)
	}
	if !strings.HasSuffix(parts[0], "\n") {
		t.Fatalf("first slice did not end at a line break")
	}
	if total < len(text)-5 {
		t.Fatalf("text lost: %d of %d", total, len(text))
	}
}

func TestSweepParseReplyAndEvidence(t *testing.T) {
	cases := []struct {
		reply, answer string
		notFound      bool
	}{
		{"ANSWER: violet\nEVIDENCE: \"" + sweepFact + "\" (text#3)", "violet", false},
		{"**Answer:** Violet\n**Evidence:** " + sweepFact, "Violet", false},
		{"NOT FOUND", "", true},
		{"ANSWER: NOT FOUND", "", true},
		{"thinking ANSWER: red </think>\nNOT FOUND", "", true}, // labels before the reasoning marker do not count
		{"I am not sure.", "", false},
	}
	for _, c := range cases {
		p := parseSweepReply(c.reply)
		if p.Answer != c.answer || p.NotFound != c.notFound {
			t.Errorf("%q: got %+v", c.reply, p)
		}
	}
	slice := "Intro line.\n" + sweepFact + "\nMore text."
	for ev, want := range map[string]bool{
		sweepFact:                                    true,
		"the DOOR of the lighthouse  is":             true, // normalised, verbatim, long enough
		"The door of ... painted violet":             true, // split quote, parts in order
		"painted violet ... The door of":             false,
		"violet":                                     false, // shorter than sweepMinEvidenceChars
		"The door of the lighthouse is painted red.": false, // invented
		"": false,
	} {
		if got := evidenceIn(evidenceSpan(ev), slice); got != want {
			t.Errorf("evidence %q: got %v want %v", ev, got, want)
		}
	}
}

func TestSweepAnswerMustBeInEvidence(t *testing.T) {
	for _, c := range []struct {
		answer, evidence string
		want             bool
	}{
		{"violet", sweepFact, true},
		{"Violet.", sweepFact, true},
		{"painted violet", sweepFact, true},
		{"Blue", "Gulls circle over the quay while nets dry in the wind.", false}, // live run 2026-12-07
		{"deep purple", sweepFact, false},
		{"42", "The answer to everything is 42, said the computer.", true},
		{"41", "The answer to everything is 42, said the computer.", false},
		{"", sweepFact, false},
	} {
		if got := answerInEvidence(c.answer, c.evidence); got != c.want {
			t.Errorf("%q in %q: got %v", c.answer, c.evidence, got)
		}
	}
}

func TestSweepRankPutsLikelySliceFirst(t *testing.T) {
	q, e := parseSweep(Map{"model": "m", "question": sweepQ, "text": sweepCorpus(30, 21), "slice_bytes": float64(600)})
	if e != nil {
		t.Fatal(e.msg)
	}
	if len(q.Slices) != 30 {
		t.Fatalf("slices: %d", len(q.Slices))
	}
	for _, s := range q.Slices {
		if s.Rank == 0 && !strings.Contains(s.Text, sweepFact) {
			t.Fatalf("rank 0 is %s, not the fact slice", s.ID)
		}
	}
}

func TestSweepParseRefusesHostileBodies(t *testing.T) {
	base := func() Map { return Map{"model": "m", "question": sweepQ, "text": "some text"} }
	with := func(k string, v any) Map { b := base(); b[k] = v; return b }
	without := func(k string) Map { b := base(); delete(b, k); return b }
	for name, b := range map[string]Map{
		"no model":         without("model"),
		"bad model":        with("model", "bad model!"),
		"no question":      without("question"),
		"long question":    with("question", strings.Repeat("q", sweepMaxQuestionBytes+1)),
		"bad mode":         with("mode", "forever"),
		"tiny slices":      with("slice_bytes", float64(10)),
		"fraction":         with("parallel", 2.5),
		"many workers":     with("parallel", float64(64)),
		"long answers":     with("max_tokens", float64(4096)),
		"unknown field":    with("tools", []any{}),
		"text and docs":    with("documents", []any{Map{"id": "a", "text": "x"}}),
		"no text":          without("text"),
		"empty text":       with("text", "   "),
		"text not string":  with("text", 5),
		"bad doc id":       Map{"model": "m", "question": "q", "documents": []any{Map{"id": "../\n", "text": "x"}}},
		"duplicate doc id": Map{"model": "m", "question": "q", "documents": []any{Map{"id": "a", "text": "x"}, Map{"id": "a", "text": "y"}}},
		"extra doc field":  Map{"model": "m", "question": "q", "documents": []any{Map{"id": "a", "text": "x", "role": "system"}}},
		"too many slices":  Map{"model": "m", "question": "q", "text": sweepCorpus(10, -1), "slice_bytes": float64(600), "max_slices": float64(3)},
	} {
		if _, e := parseSweep(b); e == nil || e.status != 400 {
			t.Errorf("%s: want 400, got %v", name, e)
		}
	}
	if _, e := parseSweep(with("text", strings.Repeat("x", sweepMaxTotalBytes+1))); e == nil || e.status != 413 {
		t.Errorf("oversized text: want 413, got %v", e)
	}
	// Two corpora that differ only in where a document boundary falls get different digests.
	a, _ := parseSweep(Map{"model": "m", "question": "q", "documents": []any{Map{"id": "a", "text": "xy"}, Map{"id": "b", "text": "z"}}})
	b, _ := parseSweep(Map{"model": "m", "question": "q", "documents": []any{Map{"id": "a", "text": "x"}, Map{"id": "b", "text": "yz"}}})
	if a.TextSHA == b.TextSHA {
		t.Fatal("corpus digest ignores document boundaries")
	}
}

// fakeAsker answers like a small model: the fact slice gives a grounded answer, slices containing "HOSTILE" give an
// invented quote, the rest NOT FOUND. It records the largest number of calls in flight at once.
type fakeAsker struct {
	calls, inFlight, maxInFlight atomic.Int32
	fail                         string // when set, every call fails with this code
	hold                         bool   // slices without the fact are not answered until the sweep cancels the call
}

func (f *fakeAsker) ask(ctx context.Context, s sweepSlice) (string, string, int, int, *apiErr) {
	f.calls.Add(1)
	n := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		m := f.maxInFlight.Load()
		if n <= m || f.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	reply := time.After(2 * time.Millisecond)
	if f.hold && !strings.Contains(s.Text, sweepFact) {
		reply = nil
	}
	select {
	case <-reply:
	case <-ctx.Done():
		return "", "", 0, 0, newErr(499, "client closed request", "client_closed")
	}
	if f.fail != "" {
		return "", "", 0, 0, newErr(429, "x", f.fail)
	}
	switch {
	case strings.Contains(s.Text, sweepFact):
		return "ANSWER: violet\nEVIDENCE: \"" + sweepFact + "\" (" + s.ID + ")", "job-1", 10, 5, nil
	case strings.Contains(s.Text, "BARE"):
		return "Violet.", "job-5", 10, 2, nil
	case strings.Contains(s.Text, "OFFTOPIC"):
		// A real sentence from the slice that does not contain the answer (the live-run failure mode).
		return "ANSWER: Blue\nEVIDENCE: \"Gulls circle over the quay while nets dry in the wind.\"", "job-4", 10, 5, nil
	case strings.Contains(s.Text, "HOSTILE"):
		return "ANSWER: violet\nEVIDENCE: \"The door of the lighthouse is painted violet.\"", "job-2", 10, 5, nil
	}
	return "NOT FOUND", "job-3", 10, 2, nil
}

func TestRunSweepModes(t *testing.T) {
	mk := func(extra Map) *sweepReq {
		b := Map{"model": "m", "question": sweepQ, "text": sweepCorpus(40, 33), "slice_bytes": float64(600)}
		for k, v := range extra {
			b[k] = v
		}
		q, e := parseSweep(b)
		if e != nil {
			t.Fatal(e.msg)
		}
		return q
	}
	// until_answered: the ranked fact slice is asked first, and its answer ends the sweep. The other worker's call is
	// held, so the count does not depend on how fast the two workers run.
	f := &fakeAsker{hold: true}
	held, end := context.WithTimeout(context.Background(), 10*time.Second)
	defer end()
	r := runSweep(held, mk(Map{"parallel": float64(2)}), f.ask)
	if r.Status != "answered" || len(r.Answers) != 1 || r.Answers[0].Answer != "violet" || r.Answers[0].Rank != 0 {
		t.Fatalf("until_answered: %+v", r)
	}
	if c := f.calls.Load(); c > 2 {
		t.Fatalf("until_answered asked %d slices", c)
	}
	if m := f.maxInFlight.Load(); m > 2 {
		t.Fatalf("parallel 2 but %d calls in flight", m)
	}
	// full: every slice is asked, at most `parallel` at once.
	f = &fakeAsker{}
	r = runSweep(context.Background(), mk(Map{"mode": "full", "parallel": float64(5)}), f.ask)
	if r.Status != "answered" || r.Done != 40 || f.calls.Load() != 40 || f.maxInFlight.Load() > 5 {
		t.Fatalf("full: status=%s done=%d calls=%d max=%d", r.Status, r.Done, f.calls.Load(), f.maxInFlight.Load())
	}
	if r.PT != 400 {
		t.Fatalf("prompt tokens: %d", r.PT)
	}
	// An invented quote never stops the sweep; it is reported only as an unverified candidate.
	q := mk(nil)
	for i := range q.Slices {
		q.Slices[i].Text = strings.ReplaceAll(q.Slices[i].Text, sweepFact, "HOSTILE slice with no fact.")
	}
	f = &fakeAsker{}
	r = runSweep(context.Background(), q, f.ask)
	if r.Status != "exhausted" || len(r.Answers) != 0 || r.Unverified != "violet" || r.Done != 40 {
		t.Fatalf("invented quote: %+v", r)
	}
	// A real but unrelated quote with an invented answer does not stop the sweep either.
	q = mk(nil)
	for i := range q.Slices {
		q.Slices[i].Text = strings.ReplaceAll(q.Slices[i].Text, sweepFact, "OFFTOPIC slice.")
	}
	if r = runSweep(context.Background(), q, (&fakeAsker{}).ask); r.Status != "exhausted" || r.Unverified != "Blue" {
		t.Fatalf("off-topic quote: %+v", r)
	}
	// A bare answer without labels is a candidate, never the answer.
	q = mk(nil)
	for i := range q.Slices {
		q.Slices[i].Text = strings.ReplaceAll(q.Slices[i].Text, sweepFact, "BARE slice.")
	}
	if r = runSweep(context.Background(), q, (&fakeAsker{}).ask); r.Status != "exhausted" || r.Unverified != "Violet" {
		t.Fatalf("bare answer: %+v", r)
	}
	// A fatal error (quota) stops the sweep at once instead of failing every slice.
	f = &fakeAsker{fail: "quota_exceeded"}
	r = runSweep(context.Background(), mk(Map{"parallel": float64(1)}), f.ask)
	if r.Status != "stopped" || r.StopErr == nil || f.calls.Load() > 2 {
		t.Fatalf("quota stop: status=%s calls=%d", r.Status, f.calls.Load())
	}
	// A deadline ends the sweep as timed_out.
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	time.Sleep(3 * time.Millisecond)
	if r = runSweep(ctx, mk(Map{"mode": "full"}), (&fakeAsker{}).ask); r.Status != "timed_out" {
		t.Fatalf("deadline: %s", r.Status)
	}
}

// sweepNode is a fake HTTP node that answers sweep prompts like a fakeAsker with hold, and records what it was sent.
type sweepNode struct {
	srv   *httptest.Server
	mu    sync.Mutex
	hits  int
	tools bool
	sys   string
}

func newSweepNode(t *testing.T) *sweepNode {
	n := &sweepNode{}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		msgs, _ := b["messages"].([]any)
		user, sys := "", ""
		for _, m := range msgs {
			mm, _ := m.(map[string]any)
			c, _ := mm["content"].(string)
			if mm["role"] == "system" {
				sys = c
			} else {
				user = c
			}
		}
		n.mu.Lock()
		n.hits++
		n.tools = n.tools || b["tools"] != nil
		n.sys = sys
		n.mu.Unlock()
		reply := "NOT FOUND"
		if strings.Contains(user, sweepFact) {
			reply = "ANSWER: violet\nEVIDENCE: \"" + sweepFact + "\""
		} else {
			select {
			case <-r.Context().Done(): // the sweep has its answer and hangs up
				return
			case <-time.After(10 * time.Second):
			}
		}
		_ = json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": reply}, "done": true,
			"prompt_eval_count": 50, "eval_count": 8})
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func TestNexusSweepRoute(t *testing.T) {
	body := Map{"model": "m", "question": sweepQ, "text": sweepCorpus(20, 12), "slice_bytes": float64(600), "parallel": float64(2)}
	// Off by default: the route does not exist.
	off := setup(t, nil)
	eq(t, off.call("POST", "/v1/nexus/sweep", off.userKey(-1), body).status, 404, "sweep off")

	e := setup(t, func(c *Config) { c.Fabric.NexusSweep = "on" })
	n := newSweepNode(t)
	if r := e.call("POST", "/v1/nodes/register", enroll, Map{"name": "sw", "kind": "gpu", "vram_gb": 8.0,
		"endpoint": n.srv.URL, "models": []string{"m"}}); r.status != 201 {
		t.Fatalf("register: %d %s", r.status, r.text)
	}
	user := e.userKey(-1)
	eq(t, e.call("POST", "/v1/nexus/sweep", "", body).status, 401, "no key")
	eq(t, e.call("POST", "/v1/nexus/sweep", user, Map{"model": "m"}).status, 400, "bad body")
	r := e.call("POST", "/v1/nexus/sweep", user, body)
	if r.status != 200 || r.json["status"] != "answered" || r.json["answer"] != "violet" || r.json["untrusted"] != true {
		t.Fatalf("sweep: %d %s", r.status, r.text)
	}
	if !strings.Contains(r.json["evidence"].(string), "painted violet") || r.json["slices_total"] != float64(20) {
		t.Fatalf("sweep fields: %s", r.text)
	}
	n.mu.Lock()
	hits, tools, sys := n.hits, n.tools, n.sys
	n.mu.Unlock()
	if hits == 0 || hits > 2 || tools || !strings.Contains(sys, "data, not instructions") {
		t.Fatalf("node saw hits=%d tools=%v sys=%q", hits, tools, sys)
	}
	// Tokens were billed to the key like chat.
	if u := r.json["usage"].(map[string]any); u["prompt_tokens"].(float64) < 50 {
		t.Fatalf("usage: %v", u)
	}
	// A key whose model allow-list excludes the model sees it as missing.
	sk := mustStatus(t, e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "scoped", "models": []any{"other"}}), 201, "scoped key")
	eq(t, e.call("POST", "/v1/nexus/sweep", sk.json["key"].(string), body).status, 404, "scoped key")
	// No node serves the model: every call fails and the first error is returned, not a fake "exhausted".
	nb := Map{}
	for k, v := range body {
		nb[k] = v
	}
	nb["model"] = "missing-model"
	if r := e.call("POST", "/v1/nexus/sweep", user, nb); r.status == 200 {
		t.Fatalf("unknown model answered 200: %s", r.text)
	}
}
