package gateway

// api_routes_test.go -- tests for the routes in api_models.go, api_completions.go,
// api_embeddings.go and api_pull.go.
//
// Security coverage:
//   - per-key model allow-lists: a limited key neither lists nor calls other models, and the
//     answer is the same 404 as for an unknown model (OWASP API5, CWE-639, CWE-204);
//   - invalid allow-lists are refused at creation and when loaded from the state file
//     (CWE-20, CWE-636);
//   - stale and failing nodes leave the catalog at the same time as routing (stale-node expiry);
//   - /api/show never returns the local modelfile or license (CWE-200);
//   - embeddings: node answers are validated, calls are signed, and quota is metered;
//   - /api/pull: admin only (NIST AC-6), one at a time (CWE-770), digest checked and a
//     mismatching local model deleted (CWE-494), node refusals reported.

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ollamaMock is a fake Ollama for the static node and for embeddings nodes.
type ollamaMock struct {
	srv        *httptest.Server
	mu         sync.Mutex
	tags       []Map // /api/tags models
	embedCode  int   // non-zero: /api/embed answers this status
	embedShort bool  // /api/embed returns one vector too few
	embedHits  int
	embedFn    func(text string) []float64 // when set, the vector of each input
	// embedTokens is the prompt_eval_count of an /api/embed answer (node_counts_test.go); nil: 7
	embedTokens any
	badSig      int
	lastEmbed   Map
	pulls       []Map
	deletes     int
	pullDigest  string // digest /api/tags reports for a pulled model
	deleteCode  int    // non-zero: /api/delete answers this status
	tagsCode    int    // non-zero: /api/tags answers this status
}

func newOllamaMock(t *testing.T, models ...string) *ollamaMock {
	o := &ollamaMock{}
	for _, m := range models {
		o.tags = append(o.tags, Map{"name": m, "digest": strings.Repeat("b", 64)})
	}
	o.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b Map
		_ = json.Unmarshal(raw, &b)
		o.mu.Lock()
		defer o.mu.Unlock()
		enc := json.NewEncoder(w)
		switch r.URL.Path {
		case "/api/tags":
			if o.tagsCode != 0 {
				w.WriteHeader(o.tagsCode)
				return
			}
			enc.Encode(Map{"models": o.tags})
		case "/api/show":
			enc.Encode(Map{"modelfile": "FROM /root/.ollama/models/blobs/secret-path", "license": "big license",
				"details": Map{"family": "llama"}, "parameters": "stop x", "template": "{{ .Prompt }}",
				"capabilities": []string{"completion", "tools"}})
		case "/api/embed":
			o.embedHits++
			h := sha256.Sum256(raw)
			mac := hmac.New(sha256.New, []byte(signKey))
			mac.Write([]byte(r.Header.Get("X-P2P-Timestamp") + "." + r.Header.Get("X-P2P-Nonce") + "." + hex.EncodeToString(h[:])))
			if hex.EncodeToString(mac.Sum(nil)) != r.Header.Get("X-P2P-Signature") || r.Header.Get("Authorization") != "" {
				o.badSig++
				w.WriteHeader(401)
				return
			}
			if o.embedCode != 0 {
				w.WriteHeader(o.embedCode)
				return
			}
			o.lastEmbed = b
			in, _ := b["input"].([]any)
			n := len(in)
			if o.embedShort {
				n--
			}
			vecs := [][]float64{}
			for i := 0; i < n; i++ {
				if o.embedFn != nil {
					vecs = append(vecs, o.embedFn(in[i].(string)))
					continue
				}
				vecs = append(vecs, []float64{float64(i), 0.5, -1})
			}
			count := o.embedTokens
			if count == nil {
				count = 7
			}
			enc.Encode(Map{"model": b["model"], "embeddings": vecs, "prompt_eval_count": count})
		case "/api/pull":
			o.pulls = append(o.pulls, b)
			o.tags = append(o.tags, Map{"name": b["model"], "digest": o.pullDigest})
			enc.Encode(Map{"status": "success"})
		case "/api/delete":
			o.deletes++
			if o.deleteCode != 0 {
				w.WriteHeader(o.deleteCode)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(o.srv.Close)
	return o
}

// registerOllama registers an ollamaMock as an HTTP node serving models.
func (e *env) registerOllama(o *ollamaMock, name string, models ...string) {
	e.t.Helper()
	body := Map{"name": name, "kind": "gpu", "vram_gb": 24, "endpoint": o.srv.URL, "models": models}
	if r := e.call("POST", "/v1/nodes/register", enroll, body); r.status != 201 {
		e.t.Fatalf("register: %d %s", r.status, r.text)
	}
}

func scopedKey(e *env, models ...string) string {
	e.t.Helper()
	r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "scoped", "models": models})
	if r.status != 201 {
		e.t.Fatalf("create scoped key: %d %s", r.status, r.text)
	}
	return r.json["key"].(string)
}

func modelIDs(r resp) []string {
	ids := []string{}
	data, _ := r.json["data"].([]any)
	for _, d := range data {
		ids = append(ids, d.(Map)["id"].(string))
	}
	return ids
}

// ---- catalog and allow-lists

func TestModelCatalogFilteredByKey(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, Map{"models": []string{"m", "llama3.2:1b", "qwen2.5:7b"}})
	user := e.userKey(-1)
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "llama3.2:1b,m,qwen2.5:7b", "unscoped key sees all")

	k := scopedKey(e, "m", "llama3*")
	r := e.call("GET", "/v1/models", k, nil)
	eq(t, strings.Join(modelIDs(r), ","), "llama3.2:1b,m", "scoped key sees only its models")
	first := r.json["data"].([]any)[0].(Map)
	eq(t, first["object"], "model", "openai object")
	eq(t, first["p2p"].(Map)["providers"], float64(1), "provider count")

	// Same 404 for a model the key may not use as for an unknown one (no probing, CWE-204).
	r1 := e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"model": "qwen2.5:7b"}))
	r2 := e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"model": "m"}))
	eq(t, r1.status, 404, "chat with a model outside the allow-list")
	eq(t, r2.status, 200, "chat with an allowed model")
	eq(t, e.call("GET", "/v1/models/qwen2.5:7b", k, nil).status, 404, "model detail outside the allow-list")
	eq(t, e.call("GET", "/v1/models/nope", user, nil).status, 404, "unknown model detail")
	eq(t, e.call("GET", "/v1/models/m", k, nil).json["id"], "m", "model detail")
	eq(t, e.call("POST", "/api/generate", k, Map{"model": "qwen2.5:7b", "prompt": "x", "stream": false}).status, 404, "ollama generate outside the allow-list")

	tags := e.call("GET", "/api/tags", k, nil).json["models"].([]any)
	eq(t, len(tags), 2, "ollama tags filtered")
	ps := e.call("GET", "/api/ps", k, nil).json["models"].([]any)
	eq(t, len(ps), 2, "ollama ps filtered")

	// The key listing shows the allow-list.
	keys := e.call("GET", "/v1/admin/keys", adminKey, nil).json["keys"].([]any)
	found := false
	for _, x := range keys {
		if m := x.(Map); m["name"] == "scoped" {
			found = len(m["models"].([]any)) == 2
		}
	}
	eq(t, found, true, "allow-list in key listing")
	// No auth, no catalog.
	eq(t, e.call("GET", "/v1/models", "", nil).status, 401, "catalog needs a key")
}

func TestModelScopeValidation(t *testing.T) {
	e := setup(t, nil)
	for _, bad := range []any{[]string{"bad name"}, []string{"x\n"}, []any{1}, "m", make([]string, 65)} {
		r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "k", "models": bad})
		eq(t, r.status, 400, "invalid allow-list refused")
	}
	k := &APIKey{Role: "user", Models: []string{"llama3.2"}}
	eq(t, k.MayUse("llama3.2:latest"), true, ":latest is the same model")
	eq(t, k.MayUse("llama3.2:1b"), false, "other tag needs its own entry or a prefix")
	eq(t, (&APIKey{Role: "admin", Models: []string{"x"}}).MayUse("y"), true, "admin unrestricted")
	eq(t, (*APIKey)(nil).MayUse("y"), false, "nil key denied")
}

func TestModelScopeStateFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	good := &APIKey{ID: "kgood", Name: "g", Role: "user", Hash: strings.Repeat("1", 64), Models: []string{"m"}}
	bad := &APIKey{ID: "kbad", Name: "b", Role: "user", Hash: strings.Repeat("2", 64), Models: []string{"bad name"}}
	raw, _ := json.Marshal(persisted{Keys: []*APIKey{good, bad}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ks := NewKeyStore(adminKey, 100, path)
	if ks.loadErr != nil {
		t.Fatal(ks.loadErr)
	}
	eq(t, ks.lookup("kgood") != nil && len(ks.lookup("kgood").Models) == 1, true, "valid allow-list kept")
	eq(t, ks.lookup("kbad") == nil, true, "invalid allow-list refuses the key instead of widening it")
}

func TestModelCatalogStaleNodeExpiry(t *testing.T) {
	// Use 1.5s timeout so slow Windows CI runners do not expire n1 before the initial GET /v1/models check.
	e := setup(t, func(c *Config) { c.HeartbeatTimeoutSec = 1.5 })
	e.addNode("n1", 24, Map{"models": []string{"m"}})
	e.addNode("small", 1, Map{"models": []string{"llama3:70b"}}) // too little VRAM: never routable
	user := e.userKey(-1)
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "m", "unroutable model not listed")
	time.Sleep(1800 * time.Millisecond)
	eq(t, len(modelIDs(e.call("GET", "/v1/models", user, nil))), 0, "node past its heartbeat timeout leaves the catalog")

	e2 := setup(t, nil)
	e2.addNode("n1", 24, Map{"models": []string{"m"}})
	// Three failures in a row quarantine the node (scheduler.go); the catalog follows routing.
	e2.gw.Reg.mu.Lock()
	var failing *Node
	for _, n := range e2.gw.Reg.Nodes {
		failing = n
	}
	e2.gw.Reg.mu.Unlock()
	for i := 0; i < failureThreshold; i++ {
		e2.gw.Reg.AddFailure(failing)
	}
	eq(t, len(modelIDs(e2.call("GET", "/v1/models", e2.userKey(-1), nil))), 0, "failing node leaves the catalog")
}

func TestModelCatalogETag(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	r := e.call("GET", "/v1/models", user, nil)
	tag := r.h.Get("ETag")
	if tag == "" || r.h.Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("etag/cache headers: %q %q", tag, r.h.Get("Cache-Control"))
	}
	eq(t, e.call("GET", "/v1/models", user, nil, "If-None-Match", tag).status, 304, "unchanged catalog")
	e.addNode("n2", 24, Map{"models": []string{"other"}})
	eq(t, e.call("GET", "/v1/models", user, nil, "If-None-Match", tag).status, 200, "changed catalog")
}

func TestModelCatalogAttachedDigests(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")
	r := ae.call("GET", "/v1/models/m", ae.userKey(-1), nil)
	digests := r.json["p2p"].(Map)["digests"].([]any)
	eq(t, len(digests), 1, "digest of the attached node")
	eq(t, digests[0], strings.Repeat("a", 64), "digest value")
	eq(t, r.json["p2p"].(Map)["embeddings"], false, "attached-only model has no embeddings route")
	if strings.Contains(r.text, f.peer) {
		t.Fatal("peer id leaked in the user catalog")
	}
}

// ---- /api/show

func TestShowLocalAndRemote(t *testing.T) {
	o := newOllamaMock(t, "local-model")
	e := setup(t, func(c *Config) { c.OllamaURL = o.srv.URL })
	e.gw.RefreshLocal()
	e.addNode("n1", 24, Map{"models": []string{"remote-model"}})
	user := e.userKey(-1)
	r := e.call("POST", "/api/show", user, Map{"model": "local-model"})
	eq(t, r.status, 200, "show local")
	eq(t, r.json["template"], "{{ .Prompt }}", "local template passed through")
	if _, has := r.json["modelfile"]; has || strings.Contains(r.text, "secret-path") || strings.Contains(r.text, "big license") {
		t.Fatalf("modelfile/license must not be returned: %s", r.text)
	}
	r = e.call("POST", "/api/show", user, Map{"name": "remote-model"})
	eq(t, r.status, 200, "show remote")
	eq(t, r.json["p2p"].(Map)["providers"], float64(1), "remote provider count")
	eq(t, e.call("POST", "/api/show", user, Map{"model": "missing"}).status, 404, "unknown model")
	eq(t, e.call("POST", "/api/show", scopedKey(e, "remote-model"), Map{"model": "local-model"}).status, 404, "outside allow-list")
	eq(t, e.call("POST", "/api/show", user, Map{"model": "bad name"}).status, 400, "invalid name")
}

// ---- /v1/completions

func TestCompletions(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	r := e.call("POST", "/v1/completions", user, Map{"model": "m", "prompt": "hello", "stop": "\n"})
	eq(t, r.status, 200, "completion")
	eq(t, r.json["object"], "text_completion", "object")
	ch := r.json["choices"].([]any)[0].(Map)
	eq(t, ch["text"], "mock:hello", "text")
	eq(t, ch["finish_reason"], "stop", "finish reason")
	eq(t, r.json["usage"].(Map)["total_tokens"], float64(15), "usage")
	m.mu.Lock()
	opts := m.lastBody["options"].(Map)
	m.mu.Unlock()
	eq(t, opts["num_predict"], float64(16), "OpenAI default max_tokens")
	eq(t, opts["stop"].([]any)[0], "\n", "stop forwarded")

	// Streaming: SSE text_completion chunks, then a finish reason, usage and [DONE].
	b, _ := json.Marshal(Map{"model": "m", "prompt": []string{"a b"}, "stream": true, "max_tokens": 8, "stream_options": Map{"include_usage": true}})
	req, _ := http.NewRequest("POST", e.srv.URL+"/v1/completions", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+user)
	hr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer hr.Body.Close()
	eq(t, hr.Header.Get("Content-Type"), "text/event-stream", "sse")
	var text strings.Builder
	sawFinish, sawUsage, sawDone := false, false, false
	sc := bufio.NewScanner(hr.Body)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		if line == "data: [DONE]" {
			sawDone = true
			continue
		}
		var ev Map
		if err := json.Unmarshal([]byte(line[6:]), &ev); err != nil {
			t.Fatal(err)
		}
		eq(t, ev["object"], "text_completion", "chunk object")
		if ev["usage"] != nil {
			sawUsage = true
			continue
		}
		c := ev["choices"].([]any)[0].(Map)
		text.WriteString(c["text"].(string))
		if c["finish_reason"] != nil {
			sawFinish = true
		}
	}
	eq(t, strings.TrimSpace(text.String()), "mock:a b", "streamed text")
	eq(t, sawFinish && sawUsage && sawDone, true, "finish, usage and done")

	for _, bad := range []Map{
		{"model": "m"},
		{"model": "m", "prompt": []any{1, 2}},
		{"model": "m", "prompt": []string{"a", "b"}},
		{"model": "m", "prompt": "x", "suffix": "y"},
		{"model": "m", "prompt": "x", "echo": true},
		{"model": "m", "prompt": "x", "n": 2},
		{"model": "m", "prompt": "x", "logprobs": 1},
		{"model": "m", "prompt": "x", "max_tokens": -1},
		{"model": "m", "prompt": "x", "temperature": 9},
		{"model": "m", "prompt": "x", "stop": []string{"a", "b", "c", "d", "e"}},
	} {
		eq(t, e.call("POST", "/v1/completions", adminKey, bad).status, 400, "refused completion body") // admin: no rate limit in the loop
	}
	eq(t, e.call("POST", "/v1/completions", "", Map{"model": "m", "prompt": "x"}).status, 401, "needs a key")
	eq(t, e.call("POST", "/v1/completions", scopedKey(e, "other"), Map{"model": "m", "prompt": "x"}).status, 404, "allow-list applies")
}

// ---- embeddings

func TestEmbeddingsFormatsAndMetering(t *testing.T) {
	e := setup(t, nil)
	o := newOllamaMock(t)
	e.registerOllama(o, "emb", "nomic-embed-text")
	user := e.userKey(-1)

	r := e.call("POST", "/v1/embeddings", user, Map{"model": "nomic-embed-text", "input": []string{"a", "b"}, "dimensions": 3})
	eq(t, r.status, 200, "openai embeddings")
	data := r.json["data"].([]any)
	eq(t, len(data), 2, "two vectors")
	eq(t, data[1].(Map)["index"], float64(1), "index")
	eq(t, data[1].(Map)["embedding"].([]any)[0], float64(1), "vector value")
	eq(t, r.json["usage"].(Map)["prompt_tokens"], float64(7), "usage from node")
	o.mu.Lock()
	eq(t, o.lastEmbed["dimensions"], float64(3), "dimensions forwarded")
	eq(t, o.badSig, 0, "requests are signed")
	o.mu.Unlock()

	r = e.call("POST", "/v1/embeddings", user, Map{"model": "nomic-embed-text", "input": "a", "encoding_format": "base64"})
	raw, err := base64.StdEncoding.DecodeString(r.json["data"].([]any)[0].(Map)["embedding"].(string))
	if err != nil || len(raw) != 12 {
		t.Fatalf("base64 embedding: %v %d", err, len(raw))
	}
	eq(t, math.Float32frombits(binary.LittleEndian.Uint32(raw[4:])), float32(0.5), "float32 little-endian")

	r = e.call("POST", "/api/embed", user, Map{"model": "nomic-embed-text", "input": "x", "truncate": true, "options": Map{"num_ctx": 512, "evil": 1}})
	eq(t, len(r.json["embeddings"].([]any)), 1, "ollama embed")
	o.mu.Lock()
	if _, has := o.lastEmbed["options"].(Map)["evil"]; has {
		t.Fatal("unlisted option forwarded")
	}
	o.mu.Unlock()
	r = e.call("POST", "/api/embeddings", user, Map{"model": "nomic-embed-text", "prompt": "x"})
	eq(t, len(r.json["embedding"].([]any)), 3, "legacy embeddings")

	used := e.call("GET", "/v1/usage", user, nil).json
	eq(t, used["prompt_tokens"], float64(28), "embeddings metered on the key")

	for _, bad := range []Map{
		{"model": "nomic-embed-text"},
		{"model": "nomic-embed-text", "input": []any{}},
		{"model": "nomic-embed-text", "input": []any{1, 2}},
		{"model": "nomic-embed-text", "input": ""},
		{"model": "nomic-embed-text", "input": "x", "encoding_format": "hex"},
		{"model": "nomic-embed-text", "input": "x", "dimensions": 0},
		{"model": "bad name", "input": "x"},
	} {
		eq(t, e.call("POST", "/v1/embeddings", adminKey, bad).status, 400, "refused embeddings body") // admin: no rate limit in the loop
	}
	eq(t, e.call("POST", "/v1/embeddings", scopedKey(e, "m"), Map{"model": "nomic-embed-text", "input": "x"}).status, 404, "allow-list applies")
	eq(t, e.call("POST", "/v1/embeddings", "", Map{"model": "nomic-embed-text", "input": "x"}).status, 401, "needs a key")
}

func TestEmbeddingsFailoverAndValidation(t *testing.T) {
	e := setup(t, nil)
	noEmbed := newOllamaMock(t)
	noEmbed.embedCode = 404
	short := newOllamaMock(t)
	short.embedShort = true
	e.registerOllama(noEmbed, "a-no-embed", "emb")
	e.registerOllama(short, "b-short", "emb")
	user := e.userKey(-1)
	r := e.call("POST", "/v1/embeddings", user, Map{"model": "emb", "input": []string{"a", "b"}})
	eq(t, r.status, 502, "invalid vectors are not returned")
	good := newOllamaMock(t)
	e.registerOllama(good, "c-good", "emb")
	r = e.call("POST", "/v1/embeddings", user, Map{"model": "emb", "input": []string{"a", "b"}})
	eq(t, r.status, 200, "fails over to a node that answers correctly")
	noEmbed.mu.Lock()
	hits := noEmbed.embedHits
	noEmbed.mu.Unlock()
	if hits == 0 {
		t.Fatal("node without embeddings was not tried")
	}
	e.gw.Reg.mu.Lock()
	for _, n := range e.gw.Reg.Nodes {
		if n.Name == "a-no-embed" && n.Failures != 0 {
			t.Fatal("a node without embeddings must not count as failing")
		}
	}
	e.gw.Reg.mu.Unlock()
	eq(t, e.call("POST", "/v1/embeddings", user, Map{"model": "none", "input": "x"}).status, 503, "no node for the model")
}

func TestEmbeddingsAttachedOnly(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")
	r := ae.call("POST", "/v1/embeddings", ae.userKey(-1), Map{"model": "m", "input": "x"})
	eq(t, r.status, 503, "attached nodes have no embedding command")
	if !strings.Contains(r.text, "offers embeddings") {
		t.Fatalf("message: %s", r.text)
	}
}

// ---- /api/pull

func TestPullLocal(t *testing.T) {
	o := newOllamaMock(t)
	e := setup(t, func(c *Config) { c.OllamaURL = o.srv.URL })
	user := e.userKey(-1)
	eq(t, e.call("POST", "/api/pull", user, Map{"model": "x", "local": true}).status, 403, "user keys may not pull")
	eq(t, e.call("POST", "/api/pull", adminKey, Map{"model": "x"}).status, 400, "a target is required")
	eq(t, e.call("POST", "/api/pull", adminKey, Map{"model": "bad name", "local": true}).status, 400, "invalid model")
	eq(t, e.call("POST", "/api/pull", adminKey, Map{"model": "x", "digest": "md5:1", "local": true}).status, 400, "invalid digest")
	eq(t, e.call("POST", "/api/pull", adminKey, Map{"model": "x", "peer_ids": []string{strings.Repeat("c", 40)}}).status, 404, "attachment off")

	d := strings.Repeat("d", 64)
	o.pullDigest = d
	r := e.call("POST", "/api/pull", adminKey, Map{"model": "fresh", "digest": "sha256:" + d, "local": true})
	eq(t, r.status, 200, "local pull")
	eq(t, r.json["status"], "success", "status")
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "fresh", "catalog refreshed")

	o.pullDigest = strings.Repeat("e", 64) // Ollama got different content than requested
	r = e.call("POST", "/api/pull", adminKey, Map{"model": "other", "digest": d, "local": true})
	eq(t, r.status, 502, "digest mismatch fails")
	eq(t, r.json["results"].([]any)[0].(Map)["error"], "digest_mismatch", "error code")
	o.mu.Lock()
	eq(t, o.deletes, 1, "mismatching model deleted")
	o.deleteCode = 500 // the next delete fails: the model must still stay out of routing
	o.mu.Unlock()
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "fresh", "rejected model not routed")
	r = e.call("POST", "/api/pull", adminKey, Map{"model": "third", "digest": d, "local": true})
	eq(t, r.status, 502, "digest mismatch fails")
	eq(t, r.json["results"].([]any)[0].(Map)["error"], "digest_mismatch_not_removed", "failed delete reported")
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "fresh", "undeleted model not routed")
	e.gw.RefreshLocal()
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "fresh", "still not routed after a refresh")
	// SECURITY: a pull whose digest cannot be read back is treated as failed, not trusted (CWE-494).
	o.mu.Lock()
	o.pullDigest = d
	o.tagsCode = 500
	o.mu.Unlock()
	r = e.call("POST", "/api/pull", adminKey, Map{"model": "unv", "digest": d, "local": true})
	eq(t, r.status, 502, "unverifiable pull fails")
	eq(t, r.json["results"].([]any)[0].(Map)["error"], "digest_unverified", "unverified reported")
	o.mu.Lock()
	o.tagsCode = 0
	o.mu.Unlock()
	e.gw.RefreshLocal()
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "fresh", "unverified model not routed")
	// The admin pulls the right content under that name: it is routed again.
	eq(t, e.call("POST", "/api/pull", adminKey, Map{"model": "third", "digest": d, "local": true}).status, 200, "good pull")
	eq(t, strings.Join(modelIDs(e.call("GET", "/v1/models", user, nil)), ","), "fresh,third", "verified model routed")

	// One pull at a time.
	e.gw.pulling.Store(true)
	eq(t, e.call("POST", "/api/pull", adminKey, Map{"model": "x", "local": true}).status, 409, "concurrent pull refused")
	e.gw.pulling.Store(false)
}

func TestPullAttached(t *testing.T) {
	old := pullTimeout
	pullTimeout = 3 * time.Second
	t.Cleanup(func() { pullTimeout = old })
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	waitFor(t, func() bool { return len(attachedNodes(ae.gw)) == 1 }, "node routed")

	// Digest taken from what the node reports for "m".
	r := ae.call("POST", "/api/pull", adminKey, Map{"model": "m", "peer_ids": []string{f.peer}})
	eq(t, r.status, 200, "attached pull")
	f.mu.Lock()
	got := f.loads[0]["model"].(Map)
	f.mu.Unlock()
	eq(t, got["name"], "m", "signed load_model name")
	eq(t, got["digest"], strings.Repeat("a", 64), "signed load_model digest")

	eq(t, ae.call("POST", "/api/pull", adminKey, Map{"model": "unknown", "peer_ids": []string{f.peer}}).status, 400, "digest required for a model no node reports")

	f.mu.Lock()
	f.reject = true
	f.mu.Unlock()
	r = ae.call("POST", "/api/pull", adminKey, Map{"model": "n", "digest": strings.Repeat("f", 64), "peer_ids": []string{f.peer, strings.Repeat("0", 40)}})
	eq(t, r.status, 502, "all targets failed")
	res := r.json["results"].([]any)
	eq(t, res[0].(Map)["error"], "permission_denied", "node refusal code")
	eq(t, res[1].(Map)["error"], "not_attached", "unknown peer")
}
