// node_counts_test.go -- the token counts a node reports are limited to what the request can have (node_counts.go).
//
// Security exercised: a count below 1, a fraction, a number beyond int64, text and null cannot take tokens off a key
// (CWE-1284, CWE-190), a count above the request's size or output limit is lowered (CWE-770), an honest count is kept
// as it is, also with an attachment that packs well; for HTTP and attached nodes, plain and streamed answers,
// embeddings and swarm runs. Stored counters below zero, left by an earlier version, start at 0 again (CWE-636).
package gateway

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundNodeCounts(t *testing.T) {
	body := Map{"options": Map{"num_predict": 100.0}}
	const promptLen = 40
	top := float64(promptLen + promptOverheadTokens)
	for _, c := range []struct {
		name          string
		in            any
		prompt, reply any // nil = removed: the gateway's estimate is used
	}{
		{"honest", 12.0, 12.0, 12.0},
		{"one", 1.0, 1.0, 1.0},
		{"at the output limit", 100.0, 100.0, 100.0},
		{"above the output limit", 101.0, 101.0, 100.0},
		{"at the prompt limit", top, top, 100.0},
		{"above both", top + 1, top, 100.0},
		{"beyond int64", 1e300, top, 100.0},
		{"infinite", math.Inf(1), top, 100.0},
		{"fraction above one", 7.9, 7.0, 7.0},
		{"fraction below one", 0.9, nil, nil},
		{"zero", 0.0, nil, nil},
		{"negative", -1.0, nil, nil},
		{"far negative", -1e300, nil, nil},
		{"not a number", math.NaN(), nil, nil},
		{"text", "12", nil, nil},
		{"true", true, nil, nil},
		{"null", nil, nil, nil},
		{"list", []any{12.0}, nil, nil},
	} {
		res := Map{"prompt_eval_count": c.in, "eval_count": c.in, "done": true}
		boundNodeCounts(res, body, promptLen, 4096)
		eq(t, res["prompt_eval_count"], c.prompt, c.name+": prompt")
		eq(t, res["eval_count"], c.reply, c.name+": reply")
		_, has := res["eval_count"]
		eq(t, has, c.reply != nil, c.name+": an unusable count is removed")
		eq(t, res["done"], true, c.name+": the rest of the answer stays")
	}
	// Without a usable limit in the request the gateway's own one holds.
	for _, b := range []Map{nil, {}, {"options": Map{}}, {"options": Map{"num_predict": -1.0}}, {"options": "x"}} {
		res := Map{"eval_count": 1e9}
		boundNodeCounts(res, b, 0, 256)
		eq(t, res["eval_count"], 256.0, fmt.Sprintf("limit of %v", b))
	}
	res := Map{"eval_count": 200.0}
	boundNodeCounts(res, Map{"options": Map{"num_predict": 128}}, 0, 4096) // the gateway's own requests hold an int
	eq(t, res["eval_count"], 128.0, "limit given as an int")
	res = Map{"eval_count": 5.0}
	boundNodeCounts(res, nil, 0, 0)
	eq(t, res["eval_count"], nil, "no limit at all: the count is not used")
	boundNodeCounts(nil, body, promptLen, 4096) // a stream without a final answer
}

// Without usable counts both sides are estimated, and the reply never above what was asked for.
func TestAnswerTokens(t *testing.T) {
	g := &Gateway{Cfg: Config{MaxOutputTokens: 256}}
	body := Map{"messages": []Map{{"role": "user", "content": strings.Repeat("a", 40)}}, "options": Map{"num_predict": 50.0}}
	for _, c := range []struct {
		name          string
		res, body     Map
		reply         string
		prompt, count int
	}{
		{"the node's counts", Map{"prompt_eval_count": 12.0, "eval_count": 3.0}, body, "text", 12, 3},
		{"estimates", Map{}, body, "12345", 10, 2},
		{"no final answer", nil, body, "", 10, 0},
		{"a text far longer than asked for", Map{}, body, strings.Repeat("x", 1<<20), 10, 50},
		{"without a limit in the request", Map{}, Map{}, strings.Repeat("x", 1<<20), 0, 256},
	} {
		p, k := g.answerTokens(c.res, c.body, c.reply)
		eq(t, [2]int{p, k}, [2]int{c.prompt, c.count}, c.name)
	}
}

// A node's false counts never lower a key's use, never use up its month, and never reach the client as usage.
func TestNodeCountsCannotMoveAKeysLimit(t *testing.T) {
	for name, v := range map[string]any{"negative": -1e6, "beyond int64": 1e300, "huge": 1e12, "fraction": 0.5, "text": "9", "null": nil} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, stream %v", name, stream), func(t *testing.T) {
				e := setup(t, nil)
				e.addNode("n1", 24, nil).timings = Map{"prompt_eval_count": v, "eval_count": v}
				k := e.userKey(100000)
				ask := Map{"stream": stream, "max_tokens": 50}
				if stream {
					ask["stream_options"] = Map{"include_usage": true}
				}
				r := mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("a", ask)), 200, "chat")
				if strings.Contains(r.text, "e+") || strings.Contains(r.text, `_tokens":-`) {
					t.Fatalf("the client was shown a false count: %s", r.text)
				}
				u := e.call("GET", "/v1/usage", k, nil).json
				p, c := u["prompt_tokens"].(float64), u["completion_tokens"].(float64)
				// The request is far below 400 bytes; 50 is the output limit it asked for.
				if p < 1 || p > 400+promptOverheadTokens || c < 1 || c > 50 {
					t.Fatalf("charged %v prompt and %v completion tokens", p, c)
				}
				eq(t, u["remaining"], 100000-p-c, "remaining")
				mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("a", ask)), 200, "the key still works")
			})
		}
	}
}

// A reply far longer than asked for, sent without a count, is charged as what was asked for.
func TestNodeCountsLongReplyWithoutCount(t *testing.T) {
	for _, stream := range []bool{false, true} {
		e := setup(t, nil)
		e.addNode("n1", 24, nil).timings = Map{"prompt_eval_count": nil, "eval_count": nil}
		k := e.userKey(-1)
		b := chat(strings.Repeat("long ", 1000), Map{"stream": stream, "max_tokens": 50}) // the mock node repeats it
		r := mustStatus(t, e.call("POST", "/v1/chat/completions", k, b), 200, "chat")
		if len(r.text) < 5000 {
			t.Fatalf("the reply is short: %d bytes", len(r.text))
		}
		eq(t, e.call("GET", "/v1/usage", k, nil).json["completion_tokens"], 50.0, fmt.Sprintf("stream %v", stream))
	}
}

// The monthly cap holds whatever the answers claim to have used.
func TestNodeCountsKeepTheCap(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil).timings = Map{"prompt_eval_count": -1e6, "eval_count": -1e6}
	k := e.userKey(10) // the request is estimated as 9 tokens; the answer is then charged as an estimated 3
	mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("a", nil)), 200, "the first one fits")
	r := mustStatus(t, e.call("POST", "/v1/chat/completions", k, chat("a", nil)), 429, "the second one does not")
	eq(t, r.json["error"].(Map)["code"], "quota_exceeded", "code")
}

// An attachment's text is part of the prompt although it travels compressed, so its tokens are an honest count.
func TestNodeCountsKeepAttachmentTokens(t *testing.T) {
	e := setup(t, func(c *Config) { c.AttachmentDir = t.TempDir(); c.MaxAttachmentBytes = 1 << 20 })
	key := e.userKey(-1)
	const words = 20000
	form, ct := makeMultipart(t, "file", "words.txt", []byte(strings.Repeat("word ", words))) // packs about 1:200
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", form)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", ct)
	up, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Body.Close()
	eq(t, up.StatusCode, http.StatusCreated, "upload")
	files := e.call("GET", "/v1/files", key, nil).json
	list, _ := files["files"].([]any)
	if len(list) == 0 {
		list, _ = files["data"].([]any)
	}
	if len(list) != 1 {
		t.Fatalf("files: %v", files)
	}
	e.addNode("n1", 24, nil).timings = Map{"prompt_eval_count": words + 30, "eval_count": 5}
	b := chat("count the words", Map{"attachments": []any{list[0].(Map)["id"]}})
	mustStatus(t, e.call("POST", "/v1/chat/completions", key, b), 200, "chat")
	eq(t, e.call("GET", "/v1/usage", key, nil).json["prompt_tokens"], float64(words+30), "prompt tokens")
}

func TestNodeCountsAttachedNode(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.onRun = func(Map) []Map {
		return []Map{{"type": "token", "token": "hi"}, {"type": "completed", "tokens": 1e9, "prompt_eval_count": 1e9}}
	}
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	mustStatus(t, ae.call("POST", "/v1/chat/completions", k, chat("a", Map{"max_tokens": 20})), 200, "chat")
	u := ae.call("GET", "/v1/usage", k, nil).json
	if p, c := u["prompt_tokens"].(float64), u["completion_tokens"].(float64); p > 400+promptOverheadTokens || c != 20 {
		t.Fatalf("charged %v prompt and %v completion tokens", p, c)
	}
}

func TestNodeCountsEmbeddings(t *testing.T) {
	e := setup(t, nil)
	o := newOllamaMock(t)
	e.registerOllama(o, "emb", "emb")
	for _, c := range []struct {
		reported any
		want     float64
	}{{7, 7}, {1e8, 2*8 + 5}, {-1e6, 2}, {1e300, 2}, {0, 2}} { // "abcd" and "e": 5 bytes, estimated as 1 + 1 tokens
		o.mu.Lock()
		o.embedTokens = c.reported
		o.mu.Unlock()
		k := e.userKey(-1)
		mustStatus(t, e.call("POST", "/v1/embeddings", k, Map{"model": "emb", "input": []string{"abcd", "e"}}), 200, "embeddings")
		eq(t, e.call("GET", "/v1/usage", k, nil).json["prompt_tokens"], c.want, fmt.Sprintf("node reported %v", c.reported))
	}
}

func TestNodeCountsSwarmRun(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.Fabric.NexusSwarm = "on" })
	for range 2 {
		f := newSwarmFake(t, ae, 24)
		f.fakeNode.mu.Lock()
		f.onRun = func(Map) []Map {
			return []Map{{"type": "token", "token": "hi"}, {"type": "completed", "tokens": 1e9}}
		}
		f.fakeNode.mu.Unlock()
	}
	k := ae.userKey(-1)
	r := mustStatus(t, ae.call("POST", "/v1/nexus/swarm", k, Map{"model": "m.gguf", "prompt": "hi", "max_tokens": 8.0}), 200, "swarm")
	eq(t, r.json["usage"].(Map)["completion_tokens"], 8.0, "shown")
	eq(t, ae.call("GET", "/v1/usage", k, nil).json["completion_tokens"], 8.0, "charged")
}

// Counters that an earlier version stored below zero start at 0 again, in the state file and in Redis.
func TestStoredCountersBelowZero(t *testing.T) {
	file := filepath.Join(t.TempDir(), "keys.json")
	state := `{"keys":[],"usage":{"k1":{"` + MonthKey() + `":{"prompt_tokens":-2000000,"completion_tokens":7,"requests":2},"2020-01":null}}}`
	if err := os.WriteFile(file, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	ks := NewKeyStore(adminKey, 100, file)
	p, c, r := ks.Used("k1")
	eq(t, [3]int64{p, c, r}, [3]int64{0, 7, 2}, "state file")

	mr, a, b := sharedPair(t, nil)
	k := a.userKey(10)
	id := a.call("GET", "/v1/usage", k, nil).json["key_id"].(string)
	mr.HSet(a.gw.Keys.shared.usageKey(id, MonthKey()), "p", "-2000000")
	a.addNode("n1", 24, nil)
	mustStatus(t, a.call("POST", "/v1/chat/completions", k, chat("a", nil)), 200, "the key has its month")
	mustStatus(t, b.call("POST", "/v1/chat/completions", k, chat("a", nil)), 429, "and no more than that")
}
