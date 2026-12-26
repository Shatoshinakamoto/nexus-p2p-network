// Tests for chat over a text longer than one context window (long_text.go). The point of the mode is that nothing is left
// out silently, so the tests check that every byte is read, that one unread part fails the request, and that fields the
// mode can't honour are refused.
package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// readerNode is a peer whose answers the test decides, one call at a time.
type readerNode struct {
	mu       sync.Mutex
	bodies   []Map
	now, top int // calls in flight, and the most at one time
}

func (e *env) addReader(name, model string, answer func(system, user string) (int, string)) *readerNode {
	e.t.Helper()
	n := &readerNode{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b Map
		json.Unmarshal(raw, &b)
		n.mu.Lock()
		n.bodies = append(n.bodies, b)
		n.now++
		n.top = max(n.top, n.now)
		n.mu.Unlock()
		defer func() { n.mu.Lock(); n.now--; n.mu.Unlock() }()
		time.Sleep(5 * time.Millisecond) // long enough for calls to overlap
		msgs := toMaps(b["messages"])
		status, text := answer(contentOf(msgs[0]), contentOf(msgs[len(msgs)-1]))
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": text}, "done": true, "done_reason": "stop",
			"prompt_eval_count": 10, "eval_count": 5})
	}))
	e.t.Cleanup(srv.Close)
	r := e.call("POST", "/v1/nodes/register", enroll, Map{"name": name, "kind": "gpu", "vram_gb": 24, "endpoint": srv.URL, "models": []string{model}})
	if r.status != 201 {
		e.t.Fatalf("register: %d %s", r.status, r.text)
	}
	return n
}

func (n *readerNode) calls() []Map {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]Map{}, n.bodies...)
}

// plain turns the mode on and prompt compression off, so that prompts can be compared.
func plain(c *Config) {
	c.CompressMinBytes, c.KeyRateRPS, c.KeyRateBurst = 1<<30, 1000, 1000
	c.Fabric.LongTextMaxParts = longTextPartsDef
}

func longBody(text string, p2p, extra Map) Map {
	o := Map{"mode": "map_reduce", "text": text, "part_tokens": 1500}
	for k, v := range p2p {
		o[k] = v
	}
	b := chat("What is the code word?", Map{"p2p": o})
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// book is n numbered lines; line number secret holds the code word.
func book(n, secret int) string {
	var b strings.Builder
	for i := range n {
		if i == secret {
			b.WriteString("The code word is HERON-42.\n")
			continue
		}
		fmt.Fprintf(&b, "Line %05d tells of rain over the harbour and of nothing else.\n", i)
	}
	return b.String()
}

func TestSplitLongTextKeepsEveryByte(t *testing.T) {
	texts := map[string]string{
		"lines":      book(500, 7),
		"paragraphs": strings.Repeat("One sentence here. Another one.\n\n", 400),
		"no spaces":  strings.Repeat("x", 9001),
		"wide":       strings.Repeat("雨が港に降る", 700),
		"emoji":      strings.Repeat("🚢⚓", 1500),
		"short":      "a",
	}
	for name, s := range texts {
		for _, size := range []int{64, 1000, 6000} {
			covered := 0
			parts := splitLongText(s, size, size/20)
			for i, p := range parts {
				if len(p) > size || p == "" || !utf8.ValidString(p) {
					t.Fatalf("%s/%d: part %d has %d bytes, valid %v", name, size, i, len(p), utf8.ValidString(p))
				}
				// The part must start at or before the first byte not covered yet, and reach further.
				from := -1
				for at := max(0, covered-size/20); at <= covered; at++ {
					if strings.HasPrefix(s[at:], p) && at+len(p) > covered {
						from = at
						break
					}
				}
				if from < 0 {
					t.Fatalf("%s/%d: text is missing before part %d", name, size, i)
				}
				covered = from + len(p)
			}
			eq(t, covered, len(s), name+": bytes covered")
		}
	}
}

func TestLongTextReadsEveryPartAndAnswers(t *testing.T) {
	e := setup(t, plain)
	n := e.addReader("a", "m", func(system, user string) (int, string) {
		if system == longMapSystem {
			if strings.Contains(user, "HERON-42") {
				return 200, "The code word is HERON-42."
			}
			return 200, "NONE"
		}
		if strings.Contains(user, "HERON-42") {
			return 200, "It is HERON-42."
		}
		return 200, "not found"
	})
	k := e.userKey(-1)
	const lines = 600
	r := e.call("POST", "/v1/chat/completions", k, longBody(book(lines, 311), nil, nil))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["choices"].([]any)[0].(Map)["message"].(Map)["content"], "It is HERON-42.", "answer")
	info := r.json["p2p"].(Map)
	parts := int(info["parts"].(float64))
	if parts < 5 {
		t.Fatalf("parts: %d", parts)
	}
	eq(t, info["parts_without_notes"], float64(parts-1), "parts without notes")
	eq(t, info["model_calls"], float64(parts+1), "model calls")
	eq(t, r.json["usage"].(Map)["prompt_tokens"], float64(10*(parts+1)), "all calls are charged")
	all := ""
	for _, b := range n.calls() {
		msgs := toMaps(b["messages"])
		user := contentOf(msgs[len(msgs)-1])
		all += user
		// The window must hold the prompt even at two bytes per token.
		if ctx := asInt(b["options"].(Map)["num_ctx"]); ctx < len(msgText(msgs))/2 {
			t.Fatalf("num_ctx %d is too small for %d bytes", ctx, len(msgText(msgs)))
		}
	}
	for i := range lines {
		if i != 311 && !strings.Contains(all, fmt.Sprintf("Line %05d tells of rain over the harbour and of nothing else.", i)) {
			t.Fatalf("line %d was never read whole", i)
		}
	}
	if n.top < 2 || n.top > longTextWorkers {
		t.Fatalf("calls at a time: %d", n.top)
	}
}

func TestLongTextShortTextIsOneCall(t *testing.T) {
	e := setup(t, plain)
	n := e.addReader("a", "m", func(_, user string) (int, string) { return 200, "ok" })
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), longBody("The code word is HERON-42.", nil, nil))
	eq(t, r.status, 200, r.text)
	eq(t, len(n.calls()), 1, "calls")
	if m := toMaps(n.calls()[0]["messages"]); !strings.Contains(contentOf(m[len(m)-1]), "HERON-42") {
		t.Fatal("a text that fits must be sent whole, not as notes")
	}
}

func TestLongTextMergesManyNotes(t *testing.T) {
	e := setup(t, plain)
	merges := 0
	var mu sync.Mutex
	e.addReader("a", "m", func(system, user string) (int, string) {
		switch system {
		case longMapSystem:
			return 200, strings.Repeat("fact ", 1000) // longer than a note may be
		case longFoldSystem:
			mu.Lock()
			merges++
			mu.Unlock()
			return 200, strings.Repeat("both ", 1000)
		}
		return 200, "done"
	})
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), longBody(book(900, 1), nil, nil))
	eq(t, r.status, 200, r.text)
	info := r.json["p2p"].(Map)
	if info["merge_rounds"].(float64) < 2 || merges < 3 {
		t.Fatalf("merges %d, report %v", merges, info)
	}
	eq(t, info["notes_cut_short"], info["model_calls"].(float64)-1, "cut notes are reported")
}

// SECURITY: an unread part must never turn into an answer that looks complete.
func TestLongTextOneUnreadPartFailsTheRequest(t *testing.T) {
	e := setup(t, plain)
	finals := 0
	e.addReader("a", "m", func(system, user string) (int, string) {
		if system != longMapSystem {
			finals++
			return 200, "wrong"
		}
		if strings.Contains(user, "HERON-42") {
			return 200, " " // an empty answer is no note
		}
		return 200, "NONE"
	})
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), longBody(book(600, 311), nil, nil))
	eq(t, r.status, 502, r.text)
	eq(t, refusalCode(r.json), "empty_answer", "code")
	eq(t, finals, 0, "no answer is written")
}

func TestLongTextStopsAtTheMonthlyQuota(t *testing.T) {
	e := setup(t, plain)
	n := e.addReader("a", "m", func(string, string) (int, string) { return 200, "note" })
	r := e.call("POST", "/v1/chat/completions", e.userKey(40), longBody(book(900, 1), nil, nil)) // each call costs 15
	eq(t, r.status, 429, r.text)
	eq(t, refusalCode(r.json), "quota_exceeded", "code")
	if got := len(n.calls()); got > 3+longTextWorkers {
		t.Fatalf("%d calls after the quota was used up", got)
	}
}

func TestLongTextFinalModel(t *testing.T) {
	e := setup(t, plain)
	small := e.addReader("a", "m", func(string, string) (int, string) { return 200, "note" })
	big := e.addReader("b", "big", func(string, string) (int, string) { return 200, "from the big one" })
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), longBody(book(300, 1), Map{"final_model": "big"}, nil))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["model"], "big", "model")
	eq(t, len(big.calls()), 1, "the big model only answers")
	if len(small.calls()) < 2 {
		t.Fatal("the small model reads the parts")
	}
}

func TestLongTextStream(t *testing.T) {
	e := setup(t, plain)
	e.addReader("a", "m", func(string, string) (int, string) { return 200, "note" })
	k := e.userKey(-1)
	r := e.call("POST", "/v1/chat/completions", k, longBody(book(300, 1), nil, Map{"stream": true}))
	eq(t, r.status, 200, r.text)
	eq(t, r.h.Get("Content-Type"), "text/event-stream", "type")
	for _, want := range []string{`: p2p {"done":`, `"content":"note"`, `"finish_reason":"stop"`, `"mode":"map_reduce"`, "data: [DONE]"} {
		if !strings.Contains(r.text, want) {
			t.Fatalf("missing %s in %s", want, r.text)
		}
	}
	// A fault after the start of the stream is an error event, and no [DONE].
	r = e.call("POST", "/v1/chat/completions", k, longBody(book(300, 1), nil, Map{"stream": true, "model": "nobody-has-it"}))
	if !strings.Contains(r.text, `"error"`) || strings.Contains(r.text, "[DONE]") {
		t.Fatalf("error event: %s", r.text)
	}
}

func TestLongTextRefusals(t *testing.T) {
	e := setup(t, func(c *Config) { plain(c); c.Fabric.LongTextMaxParts = 4 })
	n := e.addReader("a", "m", func(string, string) (int, string) { return 200, "note" })
	k := e.userKey(-1)
	text := book(100, 1)
	for name, c := range map[string]struct {
		body   Map
		hdr    []string
		status int
	}{
		"too many parts":   {longBody(book(2000, 1), nil, nil), nil, 413},
		"unknown mode":     {longBody(text, Map{"mode": "pipeline"}, nil), nil, 400},
		"mode not text":    {longBody(text, Map{"mode": 1}, nil), nil, 400},
		"no text":          {longBody(" \x00 ", nil, nil), nil, 400},
		"unknown field":    {longBody(text, Map{"project_id": "p"}, nil), nil, 400},
		"small parts":      {longBody(text, Map{"part_tokens": 10}, nil), nil, 400},
		"bad final model":  {longBody(text, Map{"final_model": "../x y"}, nil), nil, 400},
		"tools":            {longBody(text, nil, Map{"tools": []any{}}), nil, 400},
		"attachments":      {longBody(text, nil, Map{"attachments": []any{"x"}}), nil, 400},
		"requirements":     {longBody(text, nil, Map{"requirements": Map{}}), nil, 400},
		"tier choice":      {longBody(text, nil, nil), []string{clusterHeader, "mid"}, 400},
		"peer choice":      {longBody(text, nil, nil), []string{peerHeader, "x"}, 400},
		"payment":          {longBody(text, nil, nil), []string{payHeaderOptIn, "paid"}, 400},
		"huge question":    {longBody(text, nil, Map{"messages": []Map{{"role": "user", "content": strings.Repeat("why ", 4000)}}}), nil, 400},
		"no user question": {longBody(text, nil, Map{"messages": []Map{{"role": "assistant", "content": "hi"}}}), nil, 400},
	} {
		if r := e.call("POST", "/v1/chat/completions", k, c.body, c.hdr...); r.status != c.status {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	eq(t, e.call("POST", "/api/chat", k, longBody(text, nil, nil)).status, 400, "Ollama route")
	eq(t, len(n.calls()), 0, "nothing was sent to a peer")
	off := setup(t, func(c *Config) { c.Fabric.LongTextMaxParts = 0 })
	r := off.call("POST", "/v1/chat/completions", off.userKey(-1), longBody(text, nil, nil))
	eq(t, r.status, 403, "turned off: "+r.text)
	cfg := DefaultConfig()
	cfg.Fabric.LongTextMaxParts = longTextPartsMax + 1
	if err := cfg.Fabric.validate(); err == nil {
		t.Fatal("too large a limit must stop the start")
	}
}

// SECURITY: the parts and the answer keep the key's model list and trust level (CWE-639, CWE-863).
func TestLongTextKeepsTheKeysRules(t *testing.T) {
	e := setup(t, plain)
	n := e.addReader("a", "m", func(string, string) (int, string) { return 200, "note" })
	e.setTrust("a", TrustPublic)
	text := longBody(book(300, 1), nil, nil)
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), text, "X-P2P-Trust", "private")
	if r.status == 200 || len(n.calls()) != 0 {
		t.Fatalf("a public peer read a private request: %d", r.status)
	}
	lim := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "l", "models": []string{"other"}})
	k, _ := lim.json["key"].(string)
	eq(t, e.call("POST", "/v1/chat/completions", k, text).status, 404, "model the key may not use")
	eq(t, len(n.calls()), 0, "no call")
}
