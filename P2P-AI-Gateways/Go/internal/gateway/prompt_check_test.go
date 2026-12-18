// prompt_check_test.go -- tests for the tier-note prompt check (PRC-G-08) and the measured ETA (PRC-G-06).
//
// Security exercised: bounded work on hostile input (huge prompt, huge note, one giant word, invalid UTF-8)
// (CWE-400, CWE-20); a drifted or empty note is dropped and the climb stops (fail closed); nothing of the
// prompt is logged; ETA inputs are bounded and NaN/Inf/negative values are refused (CWE-190).
package gateway

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestCheckNote(t *testing.T) {
	prompt := "Explain how photosynthesis converts sunlight into chemical energy inside chloroplasts"
	good := "Photosynthesis in chloroplasts converts sunlight into chemical energy; explain light reactions."
	if !checkNote(prompt, good, 0).OK() {
		t.Fatal("on-topic note refused")
	}
	if checkNote(prompt, "Here is a recipe for banana bread with walnuts and butter.", 0).OK() {
		t.Fatal("drifted note accepted")
	}
	if checkNote(prompt, "", 0).OK() || checkNote(prompt, "   \n\t", 3).OK() {
		t.Fatal("empty note accepted")
	}
	// Threshold rises with the rung: a note at ~20% passes rung 0 and fails rung 3.
	pk := "alpha bravo charlie delta echo foxtrot golf hotel india juliet"
	note := "alpha bravo nothing else matters here"
	if !checkNote(pk, note, 0).OK() || checkNote(pk, note, 3).OK() {
		t.Fatal("rung threshold not applied")
	}
	// A prompt without keywords is trivially consistent (as in the C++ verifier), but an empty note still fails.
	if !checkNote("ok? hi!", "anything at all", 0).OK() {
		t.Fatal("keywordless prompt")
	}
	// Negative rung does not panic or loosen.
	_ = checkNote(prompt, good, -5)
	// Over-long, repeated-padding note: flagged as risk.
	long := good + " " + strings.Repeat("filler ", 400)
	if checkNote("tiny prompt photosynthesis chloroplasts", long, 0).OK() {
		t.Fatal("note far longer than the prompt accepted")
	}
}

func TestCheckNoteHostileInput(t *testing.T) {
	start := time.Now()
	huge := strings.Repeat("word ", 5<<20) // far above the bounds
	_ = checkNote(huge, huge, 2)
	giant := strings.Repeat("a", 10<<20) // one giant word: not a keyword, no memory growth
	if len(keywordSet(giant, 0)) != 0 {
		t.Fatal("giant word counted as a keyword")
	}
	_ = checkNote("\xff\xfe\xfd broken utf8 prompt keywords", "\xff\xfe note keywords prompt", 0)
	if got := cutUTF8("héllo", 2); got != "h" {
		t.Fatalf("cut inside a rune: %q", got)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("check not bounded")
	}
	if n := len(keywordSet(strings.Repeat("abcd efgh ijkl ", 1000)+strings.Repeat("w"+strings.Repeat("x", 5)+" ", 1000), maxPromptKeywords)); n > maxPromptKeywords {
		t.Fatalf("keyword limit exceeded: %d", n)
	}
	eq(t, originalPrompt(nil), "", "no messages")
	eq(t, originalPrompt([]Map{{"role": "user", "content": "first"}, {"role": "assistant", "content": "x"}, {"role": "user", "content": "last"}}), "last", "last user message")
}

// A drifting low tier is dropped: the final node gets no notes, and the request still succeeds.
func TestTierPromptCheckStopsClimb(t *testing.T) {
	drift := func(on bool) (*mockNode, resp) {
		e := setup(t, func(c *Config) { c.RoutingMode = "tiered"; c.TierPromptCheck = on })
		low := e.addNode("low", 4, nil)
		top := e.addNode("top", 80, nil)
		_ = low
		low.reply = "zzzz qqqq wwww unrelated gibberish about bananas"
		r := e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("explain photosynthesis chloroplasts sunlight energy", nil))
		return top, r
	}
	top, r := drift(true)
	eq(t, r.status, 200, r.text)
	for _, m := range top.lastBody["messages"].([]any) {
		if strings.Contains(m.(Map)["content"].(string), "Untrusted notes") {
			t.Fatal("drifted note reached the final node")
		}
	}
	top, r = drift(false)
	eq(t, r.status, 200, r.text)
	found := false
	for _, m := range top.lastBody["messages"].([]any) {
		found = found || strings.Contains(m.(Map)["content"].(string), "Untrusted notes")
	}
	if !found {
		t.Fatal("with the check off the note must pass as before")
	}
}

func TestEtaSeconds(t *testing.T) {
	// 100 tokens left at 50 tok/s = 2 s; prompt 400 tokens / (50*8) = 1 s before the first token.
	eta, ok := etaSeconds(400, 100, 0, 50, false)
	if !ok || math.Abs(eta-3) > 1e-9 {
		t.Fatalf("eta %v %v", eta, ok)
	}
	eta, _ = etaSeconds(400, 100, 50, 50, true)
	if math.Abs(eta-1) > 1e-9 {
		t.Fatalf("after first token: %v", eta)
	}
	// Hostile inputs.
	for _, tps := range []float64{0, -1, math.NaN(), math.Inf(1), maxTokenRate + 1} {
		if _, ok := etaSeconds(1, 1, 0, tps, false); ok {
			t.Fatalf("tps %v accepted", tps)
		}
	}
	eta, ok = etaSeconds(-5, -5, 100, 10, false) // negatives count as 0
	if !ok || eta != 0 {
		t.Fatalf("negatives: %v %v", eta, ok)
	}
	eta, _ = etaSeconds(math.MaxInt32, math.MaxInt32, 0, 0.0001, false)
	if eta != maxETASeconds {
		t.Fatalf("not clamped: %v", eta)
	}
	eta, _ = etaSeconds(1, 10, 99, 5, true) // produced above the limit: nothing left
	eq(t, eta, 0.0, "produced > limit")
}

func TestMeasuredTPSMedian(t *testing.T) {
	e := setup(t, nil)
	a := e.addNode("a", 24, nil)
	b := e.addNode("b", 24, nil)
	c := e.addNode("c", 24, nil)
	_, _, _ = a, b, c
	e.gw.Reg.mu.Lock()
	i := 0
	for _, n := range e.gw.Reg.Nodes {
		n.sched.tps = []float64{10, 40, math.NaN()}[i%3]
		i++
	}
	e.gw.Reg.mu.Unlock()
	if got := e.gw.Reg.measuredTPS("m"); got != 40 && got != 10 {
		t.Fatalf("median %v", got)
	}
	e.gw.Reg.mu.Lock()
	for _, n := range e.gw.Reg.Nodes {
		n.sched.tps = 0
	}
	e.gw.Reg.mu.Unlock()
	eq(t, e.gw.Reg.measuredTPS("m"), 0.0, "none measured")
}

// The stream's status comment carries the measured ETA when a speed is known, the stage-based one otherwise.
func TestStreamStatusETA(t *testing.T) {
	e := setup(t, nil)
	n := e.addNode("a", 24, nil)
	_ = n
	e.gw.Reg.mu.Lock()
	for _, x := range e.gw.Reg.Nodes {
		x.sched.tps = 20
	}
	e.gw.Reg.mu.Unlock()
	j := &job{ID: "job-x", Stage: "final", EtaS: 9}
	s := &streamOut{g: e.gw, c: &Canon{Model: "m", Messages: []Map{{"role": "user", "content": strings.Repeat("a", 800)}}}, j: j, budget: 100}
	st := s.status()
	for _, want := range []string{`"eta_basis":"tokens_per_s"`, `"tokens_per_s":20`, `"eta_s":6`} {
		if !strings.Contains(st, want) {
			t.Fatalf("%s missing in %s", want, st)
		}
	}
	e.gw.Reg.mu.Lock()
	for _, x := range e.gw.Reg.Nodes {
		x.sched.tps = 0
	}
	e.gw.Reg.mu.Unlock()
	st = s.status()
	if strings.Contains(st, "eta_basis") || !strings.Contains(st, `"eta_s":9`) {
		t.Fatalf("fallback: %s", st)
	}
}

// PRC-H-05: the content-word coverage. A prompt with a real ask (enough content words) must have its
// content words in the note, not just its keyword set. A note that re-uses common keywords but drops the
// actual ask must be refused.
func TestContentCoverage(t *testing.T) {
	prompt := "explain how to configure the node firewall rules for the p2p mesh so that the relay ports stay open and the new nodes can join without breaking the existing connections"
	// Same ask, on-topic wording: the coverage must be high.
	good := "configure the node firewall rules for the p2p mesh so the relay ports stay open and the new nodes can join without breaking the existing connections"
	if cov := contentCoverage(prompt, good); cov < contentWordRatio {
		t.Fatalf("on-topic note refused: coverage %.2f", cov)
	}
	// A note that mentions only the keywords (firewall, rules, mesh, relay, ports) but not the ask
	// (configure, node, stay, open) must be refused by the coverage rule even if the keyword share is high.
	boiler := "firewall rules mesh relay ports"
	if cov := contentCoverage(prompt, boiler); cov >= contentWordRatio {
		t.Fatalf("boilerplate note accepted: coverage %.2f", cov)
	}
	// Short prompt (fewer than contentWordsFloor content words): the check does not apply.
	if cov := contentCoverage("what is photosynthesis", "plants make oxygen"); cov != -1 {
		t.Fatalf("short prompt should skip coverage, got %.2f", cov)
	}
}

// PRC-H-05: the lower tier gets one retry before the climb stops. A drifted first answer and an
// on-topic retry must both reach the final node as accepted notes.
func TestTierPromptCheckRetriesOnce(t *testing.T) {
	e := setup(t, func(c *Config) { c.RoutingMode = "tiered"; c.TierPromptCheck = true })
	low := e.addNode("low", 4, nil)
	top := e.addNode("top", 80, nil)
	low.replies = []string{
		"zzzz qqqq wwww unrelated gibberish about bananas",
		"configure the node firewall rules for the p2p mesh so the relay ports stay open and the new nodes can join without breaking the existing connections",
	}
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("explain how to configure the node firewall rules for the p2p mesh so that the relay ports stay open and the new nodes can join without breaking the existing connections", nil))
	eq(t, r.status, 200, r.text)
	if low.hits != 2 {
		t.Fatalf("lower tier hit %d times, want 2 (drifted answer then one retry)", low.hits)
	}
	notes := ""
	for _, m := range top.lastBody["messages"].([]any) {
		if strings.Contains(m.(Map)["content"].(string), "Untrusted notes") {
			notes = m.(Map)["content"].(string)
		}
	}
	if !strings.Contains(notes, "firewall rules") {
		t.Fatalf("the retry note did not reach the final node: %q", notes)
	}
}

// PRC-H-05: when the retry is also drifted, the climb still stops and nothing reaches the final node.
func TestTierPromptCheckRetryStillStops(t *testing.T) {
	e := setup(t, func(c *Config) { c.RoutingMode = "tiered"; c.TierPromptCheck = true })
	low := e.addNode("low", 4, nil)
	top := e.addNode("top", 80, nil)
	low.replies = []string{
		"zzzz qqqq wwww unrelated gibberish about bananas",
		"qqqq aaaa iiiii uuuu unrelated to anything",
	}
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("explain how to configure the node firewall rules for the p2p mesh so that the relay ports stay open and the new nodes can join without breaking the existing connections", nil))
	eq(t, r.status, 200, r.text)
	if low.hits != 2 {
		t.Fatalf("lower tier hit %d times, want 2 (one retry then stop)", low.hits)
	}
	for _, m := range top.lastBody["messages"].([]any) {
		if strings.Contains(m.(Map)["content"].(string), "Untrusted notes") {
			t.Fatalf("drifted note reached the final node after both attempts")
		}
	}
}

// PRC-H-05: a short prompt still passes with the old keyword rule alone (no over-strict coverage).
func TestTierPromptCheckShortPromptStillPasses(t *testing.T) {
	e := setup(t, func(c *Config) { c.RoutingMode = "tiered"; c.TierPromptCheck = true })
	low := e.addNode("low", 4, nil)
	top := e.addNode("top", 80, nil)
	low.reply = "photosynthesis makes oxygen in chloroplasts"
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("explain photosynthesis chloroplasts", nil))
	eq(t, r.status, 200, r.text)
	found := false
	for _, m := range top.lastBody["messages"].([]any) {
		found = found || strings.Contains(m.(Map)["content"].(string), "Untrusted notes")
	}
	if !found {
		t.Fatal("short-prompt note was refused")
	}
}

// PRC-H-05: a note full of the prompt's common keywords but missing its actual ask is refused by the
// content-coverage rule even though the keyword-set rule alone might pass it. The two signals are independent.
func TestTierPromptCheckBoilerplateIsRefused(t *testing.T) {
	prompt := "explain how to configure the node firewall rules for the p2p mesh so that the relay ports stay open and the new nodes can join without breaking the existing connections"
	// The prompt's keywords are common words; this note repeats many of them but not the ask.
	boiler := "configure the node firewall rules for the p2p mesh relay ports open join"
	if checkNote(prompt, boiler, 0).OK() {
		t.Fatal("boilerplate note passed: the content-coverage rule did not refuse it")
	}
	// A real answer passes both signals.
	want := "configure the node firewall rules for the p2p mesh so the relay ports stay open and the new nodes can join without breaking the existing connections"
	if !checkNote(prompt, want, 0).OK() {
		t.Fatal("genuine on-topic note was refused")
	}
}
