package gateway

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	adminKey = "admin-key-0123456789abcdef"
	enroll   = "enroll-token-0123456789"
	signKey  = "sign-key-for-tests"
)

// ---- mock node (verifies HMAC, refuses client credentials)

type mockNode struct {
	srv      *httptest.Server
	mu       sync.Mutex
	fail     bool
	hits     int
	badSig   int
	lastBody Map
	lastGzip bool
	// lastRequestID is the X-Request-Id the gateway sent with the last request (logging.go).
	lastRequestID string
	// lastTraceparent is the traceparent header the gateway sent with the last request (tracing.go).
	lastTraceparent string
	// lastPlan is the X-P2P-Plan header of the last request (sharded_pipelines.go).
	lastPlan string
	// block, when set, holds every request until it is closed; arrived (buffered) gets one
	// value per request that reached the node. Used to keep requests in flight on purpose.
	block   chan struct{}
	arrived chan struct{}
	// timings, when set, is merged into every final answer (Ollama's load_duration,
	// prompt_eval_duration, eval_duration in nanoseconds) for the latency metrics tests.
	timings Map
	// reply, when set, replaces the default "mock:<prompt>" text of a non-tool answer (prompt_check_test.go).
	reply string
	// replies, when non-empty, is a per-hit sequence of answers: hit 1 gets replies[0], hit 2 replies[1],
	// and so on, then the last one repeats. Used by PRC-H-05's retry test, where the first tier answer must
	// be drifted and the retry must be on-topic.
	replies []string
}

// withTimings adds m.timings to a final answer.
func (m *mockNode) withTimings(out Map) Map {
	for k, v := range m.timings {
		out[k] = v
	}
	return out
}

// hold makes the mock keep requests in flight until the returned func is called.
func (m *mockNode) hold() (release func()) {
	m.mu.Lock()
	m.block, m.arrived = make(chan struct{}), make(chan struct{}, 16)
	blk := m.block
	m.mu.Unlock()
	return func() { close(blk) }
}

func newMock(t *testing.T) *mockNode {
	m := &mockNode{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		blk, arr := m.block, m.arrived
		m.mu.Unlock()
		if blk != nil {
			arr <- struct{}{}
			<-blk
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.hits++
		m.lastRequestID = r.Header.Get("X-Request-Id")
		m.lastTraceparent = r.Header.Get("traceparent")
		m.lastPlan = r.Header.Get("X-P2P-Plan")
		m.lastGzip = r.Header.Get("Content-Encoding") == "gzip"
		if m.lastGzip {
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Error(err)
			}
			raw, _ = io.ReadAll(zr)
		}
		h := sha256.Sum256(raw)
		mac := hmac.New(sha256.New, []byte(signKey))
		mac.Write([]byte(r.Header.Get("X-P2P-Timestamp") + "." + r.Header.Get("X-P2P-Nonce") + "." + hex.EncodeToString(h[:])))
		if hex.EncodeToString(mac.Sum(nil)) != r.Header.Get("X-P2P-Signature") || r.Header.Get("Authorization") != "" {
			m.badSig++
			w.WriteHeader(401)
			return
		}
		if m.fail {
			w.WriteHeader(500)
			return
		}
		var b Map
		json.Unmarshal(raw, &b)
		m.lastBody = b
		msgs := b["messages"].([]any)
		last := msgs[len(msgs)-1].(Map)
		content := "mock:" + last["content"].(string)
		if m.reply != "" {
			content = m.reply
		} else if len(m.replies) > 0 {
			// PRC-H-05: per-hit sequence; the last entry repeats once exhausted.
			idx := m.hits - 1
			if idx >= len(m.replies) {
				idx = len(m.replies) - 1
			}
			content = m.replies[idx]
		}
		var calls []any
		if last["role"] == "tool" {
			content = "tool said: " + last["content"].(string)
		} else if b["tools"] != nil && strings.Contains(last["content"].(string), "weather") {
			content = ""
			calls = []any{Map{"function": Map{"name": "get_weather", "arguments": Map{"city": "Paris"}}}, Map{"function": Map{"name": "undeclared_evil", "arguments": Map{}}}}
		}
		if s, _ := b["stream"].(bool); s {
			w.Header().Set("Content-Type", "application/x-ndjson")
			for _, wd := range strings.Split(content, " ") {
				json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": wd + " "}, "done": false})
			}
			if calls != nil { // tool calls arrive in their own chunk, as Ollama sends them (api_dialects_test.go)
				json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": "", "tool_calls": calls}, "done": false})
			}
			json.NewEncoder(w).Encode(m.withTimings(Map{"message": Map{"role": "assistant", "content": ""}, "done": true, "prompt_eval_count": 10, "eval_count": 5}))
			return
		}
		msg := Map{"role": "assistant", "content": content}
		if calls != nil {
			msg["tool_calls"] = calls
		}
		json.NewEncoder(w).Encode(m.withTimings(Map{"message": msg, "done": true, "prompt_eval_count": 10, "eval_count": 5}))
	}))
	t.Cleanup(m.srv.Close)
	return m
}

type env struct {
	t   *testing.T
	gw  *Gateway
	srv *httptest.Server
}

func setup(t *testing.T, mod func(*Config)) *env {
	cfg := DefaultConfig()
	cfg.AdminKey, cfg.EnrollToken, cfg.SigningKey = adminKey, enroll, signKey
	cfg.IPRateRPS, cfg.IPRateBurst = 1000, 1000
	// Each test gets its own storage, so tests never share an index file and never write to
	// the production default /data paths (which also fails for a non-root developer).
	tmp := t.TempDir()
	cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(tmp, "attachments"), filepath.Join(tmp, "workspaces")
	if mod != nil {
		mod(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	gw := New(cfg)
	// After Close no file of this test may still be open: Windows could not delete it, and an operator could not move
	// it. Cleanups run last-registered first, so the check of a test's first gateway comes after every Close.
	if _, later := openFilesChecked.LoadOrStore(filepath.Dir(tmp), true); !later {
		t.Cleanup(func() { noOpenFiles(t, filepath.Dir(tmp)) })
	}
	// Close the gateway before the temp dir is removed (cleanups run last-registered first),
	// so background workers (upload sweep, malware scans) stop writing into it first.
	t.Cleanup(gw.Close)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	return &env{t, gw, srv}
}

var openFilesChecked sync.Map // folder of all temporary folders of a test -> its check is registered

// noOpenFiles fails the test when files below dir, the folder of all temporary folders of one test, are still open.
// A handle that is just being closed gets two seconds. Only Linux can tell (openHandles).
func noOpenFiles(t *testing.T, dir string) {
	t.Helper()
	open := openHandles(t, dir)
	for end := time.Now().Add(2 * time.Second); len(open) > 0 && time.Now().Before(end); open = openHandles(t, dir) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(open) > 0 {
		t.Errorf("still open after the gateway closed: %v", open)
	}
}

type resp struct {
	status int
	json   Map
	text   string
	h      http.Header
}

// chatAsync posts a chat completion from another goroutine. A transport error gives status -1
// (t.Fatal must not be called off the test goroutine).
func (e *env) chatAsync(key string, body any) <-chan resp {
	ch := make(chan resp, 1)
	go func() {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", e.srv.URL+"/v1/chat/completions", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+key)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			ch <- resp{status: -1}
			return
		}
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		var j Map
		json.Unmarshal(raw, &j)
		ch <- resp{r.StatusCode, j, string(raw), r.Header}
	}()
	return ch
}

// within waits up to 3 s for an async response. On timeout it calls onTimeout (to unblock a
// held mock node) and fails, so a regression fails the test instead of hanging it.
func within(t *testing.T, ch <-chan resp, onTimeout func(), msg string) resp {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(3 * time.Second):
		onTimeout()
		t.Fatalf("timed out: %s", msg)
		return resp{}
	}
}

func (e *env) call(method, path, key string, body any, hdr ...string) resp {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var j Map
	json.Unmarshal(b, &j)
	return resp{r.StatusCode, j, string(b), r.Header}
}

func (e *env) addNode(name string, vram float64, extra Map) *mockNode {
	m := newMock(e.t)
	body := Map{"name": name, "kind": "gpu", "vram_gb": vram, "endpoint": m.srv.URL, "models": []string{"m"}}
	for k, v := range extra {
		body[k] = v
	}
	if r := e.call("POST", "/v1/nodes/register", enroll, body); r.status != 201 {
		e.t.Fatalf("register: %d %s", r.status, r.text)
	}
	return m
}

func (e *env) userKey(cap int) string {
	body := Map{"name": "u"}
	if cap >= 0 {
		body["monthly_token_cap"] = cap
	}
	return e.call("POST", "/v1/admin/keys", adminKey, body).json["key"].(string)
}

func chat(content string, extra Map) Map {
	b := Map{"model": "m", "messages": []Map{{"role": "user", "content": content}}}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func eq(t *testing.T, got, want any, msg string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v want %v", msg, got, want)
	}
}

// ---- unit tests

func TestTokenBucket(t *testing.T) {
	now := 0.0
	b := NewBucket(1, 2, func() float64 { return now })
	a1, _ := b.Allow()
	a2, _ := b.Allow()
	a3, _ := b.Allow()
	if !a1 || !a2 || a3 {
		t.Fatal("burst handling")
	}
	now = 1.5
	if ok, _ := b.Allow(); !ok {
		t.Fatal("refill")
	}
}

func TestLimiterBounded(t *testing.T) {
	r := NewRateLimiter(1, 1, func() float64 { return 0 }, 3)
	for i := 0; i < 10; i++ {
		r.Allow(string(rune('a'+i)), 0, 0)
	}
	if r.Size() > 3 {
		t.Fatal("unbounded")
	}
}

func TestLockout(t *testing.T) {
	now := 0.0
	a := NewAuthFailTracker(3, 60, 60, func() float64 { return now })
	a.Failure("ip")
	a.Failure("ip")
	if a.LockedFor("ip") != 0 {
		t.Fatal("early lock")
	}
	a.Failure("ip")
	if a.LockedFor("ip") <= 0 {
		t.Fatal("no lock")
	}
	now = 61
	if a.LockedFor("ip") != 0 {
		t.Fatal("not released")
	}
}

func TestConfig(t *testing.T) {
	if _, err := ParseClusters("a:10,b:5", -1); err == nil {
		t.Fatal("ascending")
	}
	if _, err := ParseClusters("a:0,distributed:5", -1); err == nil {
		t.Fatal("reserved")
	}
	cl, err := ParseClusters("a:0,b:8", 96)
	if err != nil || cl[1].MinGB != 96 {
		t.Fatal("apex override")
	}
	c := DefaultConfig()
	c.AdminKey = "short"
	if c.Validate() == nil {
		t.Fatal("weak admin key accepted")
	}
	if _, err := ConfigFromEnv(func(string) string { return "" }); err == nil {
		t.Fatal("missing admin key accepted")
	}
	c.AdminKey = adminKey
	c.Listen = "0.0.0.0:8080"
	if c.Validate() == nil {
		t.Fatal("public plaintext bind accepted")
	}
	c.AllowInsecureHTTP = true
	if err := c.Validate(); err != nil {
		t.Fatalf("explicit dev-only HTTP override rejected: %v", err)
	}
	c.AllowInsecureHTTP = false
	c.TLSCert, c.TLSKey = "certificate.pem", ""
	if c.Validate() == nil {
		t.Fatal("partial TLS configuration accepted")
	}
	c.TLSKey = "private-key.pem"
	if c.Validate() == nil {
		t.Fatal("invalid TLS certificate/key accepted")
	}
}

func TestNativeTLSNegotiation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AdminKey, cfg.EnrollToken, cfg.SigningKey = adminKey, enroll, signKey
	cfg.TLSCert = filepath.Join("..", "..", "..", "..", "decentralized", "gateway-core", "tests", "fixtures", "tls-test-cert.pem")
	cfg.TLSKey = filepath.Join("..", "..", "..", "..", "decentralized", "gateway-core", "tests", "fixtures", "tls-test-key.pem")
	tmp := t.TempDir() // keep the test off the production /data paths
	cfg.AttachmentDir, cfg.WorkspaceDir = filepath.Join(tmp, "attachments"), filepath.Join(tmp, "workspaces")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gw := New(cfg)
	done := make(chan error, 1)
	go func() { done <- gw.Serve(ln) }()
	defer func() {
		gw.Close()
		<-done
	}()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS health returned %s", resp.Status)
	}
}

func TestCompressAndValidate(t *testing.T) {
	out := CompressMessages([]Map{{"role": "system", "content": "s"}, {"role": "user", "content": "a   b\n\n\n\nc"}, {"role": "user", "content": "a b\n\nc"}, {"role": "user", "content": strings.Repeat("x", 4000)}}, 100)
	eq(t, out[0]["role"], "system", "system kept")
	eq(t, out[len(out)-1]["content"], strings.Repeat("x", 4000), "last kept")
	if ValidateTools([]any{Map{"type": "function", "function": Map{"name": "bad name!"}}}) == "" {
		t.Fatal("bad tool accepted")
	}
	if ValidateTools([]any{Map{"type": "function", "function": Map{"name": "ok"}}}) != "" {
		t.Fatal("good tool rejected")
	}
	kept := FilterToolCalls([]any{Map{"function": Map{"name": "ok"}}, Map{"function": Map{"name": "evil"}}}, []Map{{"function": Map{"name": "ok"}}})
	eq(t, len(kept), 1, "undeclared dropped")
}

func TestVRAMAndSSRF(t *testing.T) {
	eq(t, ModelVRAMGB("x:70b", nil), 43.0, "70b")
	eq(t, ModelVRAMGB("x:cloud", nil), 0.0, "cloud")
	eq(t, ModelVRAMGB("x:8b", map[string]float64{"x:8b": 2}), 2.0, "override")
	for _, u := range []string{"http://169.254.169.254/", "ftp://a/", "http://u:p@a/"} {
		if CheckEndpoint(u, true) == "" {
			t.Fatal("allowed " + u)
		}
	}
	if CheckEndpoint("http://127.0.0.1/", false) == "" || CheckEndpoint("http://127.0.0.1:1/", true) != "" {
		t.Fatal("private handling")
	}
}

func TestSignature(t *testing.T) {
	h := SignRequest([]byte("k"), []byte("body"), 1, "n")
	s := sha256.Sum256([]byte("body"))
	mac := hmac.New(sha256.New, []byte("k"))
	mac.Write([]byte("1.n." + hex.EncodeToString(s[:])))
	eq(t, h["X-P2P-Signature"], hex.EncodeToString(mac.Sum(nil)), "sig")
}

// ---- end-to-end

func TestAuthHealthRegistration(t *testing.T) {
	e := setup(t, nil)
	eq(t, e.call("GET", "/health", "", nil).status, 200, "health")
	eq(t, e.call("GET", "/v1/models", "", nil).status, 401, "unauth")
	eq(t, e.call("GET", "/v1/status", e.userKey(-1), nil).status, 403, "user status")
	eq(t, e.call("POST", "/v1/nodes/register", "wrong", Map{"name": "n"}).status, 401, "bad enroll")
	eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{"name": "n", "endpoint": "http://169.254.169.254/"}).status, 400, "ssrf")
	a := e.call("GET", "/admin", "", nil)
	if a.status != 200 || !strings.Contains(a.h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("admin page/CSP")
	}
}

func TestOpenAIMeteringAndCredentials(t *testing.T) {
	e := setup(t, nil)
	n := e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	r := e.call("POST", "/v1/chat/completions", k, chat("hello", nil))
	eq(t, r.status, 200, r.text)
	ch := r.json["choices"].([]any)[0].(Map)
	eq(t, ch["message"].(Map)["content"], "mock:hello", "content")
	eq(t, r.json["usage"].(Map)["total_tokens"], 15.0, "usage")
	eq(t, n.badSig, 0, "node saw bad sig or credentials")
	eq(t, e.call("GET", "/v1/usage", k, nil).json["total_tokens"], 15.0, "metered")
	j := e.call("GET", "/v1/jobs/"+r.h.Get("X-P2P-Job-Id"), k, nil)
	eq(t, j.json["state"], "done", "job")
}

func TestOllamaAndStreaming(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	c := e.call("POST", "/api/chat", k, chat("hi", Map{"stream": false}))
	eq(t, c.json["message"].(Map)["content"], "mock:hi", "chat")
	eq(t, c.json["eval_count"], 5.0, "eval")
	g := e.call("POST", "/api/generate", k, Map{"model": "m", "prompt": "yo", "stream": false})
	eq(t, g.json["response"], "mock:yo", "generate")
	s := e.call("POST", "/api/chat", k, chat("a b", nil))
	lines := strings.Split(strings.TrimSpace(s.text), "\n")
	var sb strings.Builder
	var last Map
	for _, l := range lines {
		var m Map
		json.Unmarshal([]byte(l), &m)
		sb.WriteString(m["message"].(Map)["content"].(string))
		last = m
	}
	eq(t, last["done"], true, "done")
	eq(t, strings.TrimSpace(sb.String()), "mock:a b", "stream text")
	eq(t, e.call("GET", "/v1/models", k, nil).json["data"].([]any)[0].(Map)["id"], "m", "models")
}

func TestSSEStatusAndUsage(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("a b", Map{"stream": true, "stream_options": Map{"include_usage": true}}))
	if !strings.Contains(r.text, ": p2p {") || !strings.Contains(r.text, "data: [DONE]") {
		t.Fatal("status comment or DONE missing: " + r.text)
	}
	found := false
	for _, l := range strings.Split(r.text, "\n") {
		if strings.HasPrefix(l, "data: {") {
			var m Map
			json.Unmarshal([]byte(l[6:]), &m)
			if u, ok := m["usage"].(Map); ok && u["total_tokens"] == 15.0 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("usage chunk missing")
	}
}

func TestToolCallRoundTrip(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	k := e.userKey(-1)
	tools := []Map{{"type": "function", "function": Map{"name": "get_weather", "parameters": Map{"type": "object"}}}}
	r := e.call("POST", "/v1/chat/completions", k, chat("weather?", Map{"tools": tools}))
	ch := r.json["choices"].([]any)[0].(Map)
	eq(t, ch["finish_reason"], "tool_calls", "finish")
	calls := ch["message"].(Map)["tool_calls"].([]any)
	eq(t, len(calls), 1, "undeclared dropped")
	fn := calls[0].(Map)["function"].(Map)
	eq(t, fn["name"], "get_weather", "name")
	var args Map
	json.Unmarshal([]byte(fn["arguments"].(string)), &args)
	eq(t, args["city"], "Paris", "args")
	r2 := e.call("POST", "/v1/chat/completions", k, Map{"model": "m", "tools": tools, "messages": []any{
		Map{"role": "user", "content": "weather?"}, ch["message"], Map{"role": "tool", "tool_call_id": calls[0].(Map)["id"], "content": "sunny"}}})
	eq(t, r2.json["choices"].([]any)[0].(Map)["message"].(Map)["content"], "tool said: sunny", "tool result")
	bad := []Map{{"type": "function", "function": Map{"name": "bad name"}}}
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("x", Map{"tools": bad})).status, 400, "bad tool")
}

func TestQuotaRateAdmin(t *testing.T) {
	e := setup(t, func(c *Config) { c.KeyRateRPS, c.KeyRateBurst = 0.01, 2 })
	e.addNode("n1", 24, nil)
	k := e.userKey(10)
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 200, "first")
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("a", nil)).status, 429, "quota")
	for i := 0; i < 5; i++ {
		eq(t, e.call("POST", "/v1/chat/completions", adminKey, chat("a", nil)).status, 200, "admin unlimited")
	}
	k2 := e.userKey(1000000)
	limited, ra := 0, ""
	for i := 0; i < 6; i++ {
		r := e.call("POST", "/v1/chat/completions", k2, chat("a", nil))
		if r.status == 429 {
			limited++
			ra = r.h.Get("Retry-After")
		}
	}
	if limited == 0 || ra == "" {
		t.Fatal("rate limit/Retry-After missing")
	}
}

func TestFloodAndBodyLimit(t *testing.T) {
	e := setup(t, func(c *Config) { c.AuthFailLimit = 3 })
	for i := 0; i < 3; i++ {
		eq(t, e.call("GET", "/v1/models", "bad", nil).status, 401, "fail")
	}
	eq(t, e.call("GET", "/v1/models", "bad", nil).status, 429, "locked")
	e2 := setup(t, func(c *Config) { c.MaxBodyBytes = 2048 })
	e2.addNode("n1", 24, nil)
	eq(t, e2.call("POST", "/v1/chat/completions", adminKey, chat(strings.Repeat("x", 5000), nil)).status, 413, "413")
}

func TestNodeEndpointRedirectIsNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_ = json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": "redirected"}})
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	e := setup(t, nil)
	register := Map{"name": "redirect-node", "kind": "gpu", "vram_gb": 24, "endpoint": redirect.URL, "models": []string{"m"}}
	eq(t, e.call("POST", "/v1/nodes/register", enroll, register).status, 201, "register redirect node")
	result := e.call("POST", "/v1/chat/completions", e.userKey(-1), chat("private prompt", nil))
	if result.status == 200 {
		t.Fatal("gateway accepted redirected node response")
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("redirect target received %d inference requests", got)
	}
}

func TestClimbFailoverErrors(t *testing.T) {
	e := setup(t, nil)
	small := e.addNode("small", 8, Map{"models": []string{"m", "big:70b"}})
	apex := e.addNode("apex", 80, Map{"models": []string{"m", "big:70b"}})
	k := e.userKey(-1)
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 200, "small")
	eq(t, small.hits, 1, "small hit")
	b := chat("hi", nil)
	b["model"] = "big:70b"
	eq(t, e.call("POST", "/v1/chat/completions", k, b).status, 200, "big")
	eq(t, apex.hits, 1, "apex hit")
	small.fail, apex.fail = true, true
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 502, "502")
	apex.fail = false
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 200, "failover")
	b["model"] = "nope:405b"
	eq(t, e.call("POST", "/v1/chat/completions", k, b).status, 503, "503")
}

func TestTieredSynthesis(t *testing.T) {
	e := setup(t, func(c *Config) { c.RoutingMode = "tiered" })
	low := e.addNode("low", 4, Map{"accepts_gzip": true})
	top := e.addNode("top", 80, Map{"accepts_gzip": true})
	k := e.userKey(-1)
	r := e.call("POST", "/v1/chat/completions", k, chat("question "+strings.Repeat("pad ", 2000), nil))
	eq(t, r.status, 200, r.text)
	eq(t, low.hits, 1, "low")
	eq(t, top.hits, 1, "top")
	first := top.lastBody["messages"].([]any)[0].(Map)
	if first["role"] != "system" || !strings.Contains(first["content"].(string), "Untrusted notes") {
		t.Fatal("notes not injected as untrusted system message")
	}
	if !top.lastGzip || top.badSig != 0 {
		t.Fatal("gzip/signature")
	}
	eq(t, r.json["usage"].(Map)["total_tokens"], 30.0, "lower tier metered")
	j := e.call("GET", "/v1/jobs/"+r.h.Get("X-P2P-Job-Id"), k, nil).json
	if j["bytes_sent"].(float64) >= j["bytes_raw"].(float64) {
		t.Fatal("no compression gain")
	}
}

func TestDistributedStatusRebalance(t *testing.T) {
	e := setup(t, func(c *Config) { c.DistributedModels = []string{"dist:405b"} })
	d := e.addNode("dist", 0, Map{"kind": "distributed", "models": []string{"dist:405b"}})
	b := chat("hi", nil)
	b["model"] = "dist:405b"
	eq(t, e.call("POST", "/v1/chat/completions", e.userKey(-1), b).status, 200, "dist")
	eq(t, d.hits, 1, "dist hit")
	s := e.call("GET", "/v1/status", adminKey, nil).json
	eq(t, s["distributed"].(Map)["nodes_total"], 1.0, "dist nodes")
	eq(t, len(s["clusters"].([]any)), 3, "3 clusters")
	eq(t, e.call("POST", "/v1/admin/rebalance", adminKey, nil).status, 200, "rebalance")
}

// TestConcurrencyLimitPerKey: the per-key limit holds while a request is in
// flight, and the slot comes back when it ends (single replica).
func TestConcurrencyLimitPerKey(t *testing.T) {
	e := setup(t, func(c *Config) { c.MaxConcurrentPerKey = 1 })
	m := e.addNode("n1", 24, nil)
	k := e.userKey(1000000)
	release := m.hold()
	var once sync.Once
	unblock := func() { once.Do(release) }
	t.Cleanup(unblock)
	first := e.chatAsync(k, chat("a", nil))
	<-m.arrived // request 1 is now inside the node
	for i := 0; i < 3; i++ {
		r := within(t, e.chatAsync(k, chat("b", nil)), unblock, "a second request was admitted (it reached the held node)")
		eq(t, r.status, 429, "second concurrent request on the same key")
		eq(t, r.json["error"].(Map)["code"], "concurrency_limit", "error code")
	}
	unblock()
	eq(t, within(t, first, unblock, "first request").status, 200, "in-flight request completes")
	// The handler frees its slot after the response is written, so wait for it briefly.
	keysInFlight := func() int { e.gw.mu.Lock(); defer e.gw.mu.Unlock(); return len(e.gw.keyIn) }
	waitFor(t, func() bool { return keysInFlight() == 0 }, "no per-key counters left behind")
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("c", nil)).status, 200, "slot released")
}

// waitFor polls cond for up to 2 s (work that finishes after a response is sent).
func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out: %s", msg)
}
