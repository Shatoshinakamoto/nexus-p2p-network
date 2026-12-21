// a2a_test.go tests the opt-in A2A 1.0 facade (a2a.go, a2a_rest.go): off by default, the start-up checks, the
// signed Agent Card (RFC 8785 canonical form, EdDSA JWS, tamper and Host-header cases), both bindings end to end
// over a real agent run, streaming, the input-required approval round trip, and the hostile cases: no credential,
// a missing or wrong A2A-Version, another key's task, url/raw parts, tenants, push notification configs, unknown
// fields and methods, malformed JSON-RPC.
package gateway

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// a2aEnv is agentEnv with the A2A facade on.
func a2aEnv(t *testing.T, mod func(*Config)) *attachEnv {
	t.Helper()
	dir := t.TempDir()
	return agentEnv(t, func(c *Config) {
		c.A2A = true
		c.A2APublicURL = "https://gw.example.test/base/"
		c.A2AKeyFile = filepath.Join(dir, "a2a.key")
		c.A2ABlockS = 10
		if mod != nil {
			mod(c)
		}
	})
}

// rpc sends one JSON-RPC call with A2A-Version 1.0 (unless hdr overrides it).
func a2aRPC(ae *attachEnv, key, method string, params any, hdr ...string) resp {
	body := Map{"jsonrpc": "2.0", "id": "req-1", "method": method}
	if params != nil {
		body["params"] = params
	}
	h := append([]string{"A2A-Version", "1.0"}, hdr...)
	return ae.call("POST", a2aJSONRPCPath, key, body, h...)
}

func a2aRPCErrCode(r resp) int {
	e, _ := r.json["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return int(c)
}

func a2aRPCResult(t *testing.T, r resp) map[string]any {
	t.Helper()
	res, ok := r.json["result"].(map[string]any)
	if r.status != 200 || !ok {
		t.Fatalf("rpc: %d %s", r.status, r.text)
	}
	return res
}

// a2aMsg is a SendMessageRequest with one text part for project pid.
func a2aMsg(pid, text string, tools ...string) Map {
	nx := Map{"projectId": pid, "model": "m"}
	if len(tools) > 0 {
		nx["tools"] = tools
	}
	return Map{"message": Map{"messageId": "msg-1", "role": "ROLE_USER", "parts": []any{Map{"text": text}}},
		"metadata": Map{"nexus": nx}}
}

func a2aTaskState(task map[string]any) string {
	st, _ := task["status"].(map[string]any)
	s, _ := st["state"].(string)
	return s
}

func TestA2AOffByDefault(t *testing.T) {
	ae := agentEnv(t, nil)
	for _, p := range []string{a2aCardPath, a2aJWKSPath, a2aJSONRPCPath, a2aRESTPrefix + "/tasks"} {
		if r := ae.call("GET", p, "", nil); r.status != 404 {
			t.Fatalf("%s with A2A off: %d %s", p, r.status, r.text)
		}
	}
}

func TestA2AConfigChecks(t *testing.T) {
	dir := t.TempDir()
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.AgentRuns, c.A2A = true, true
		c.A2APublicURL, c.A2AKeyFile = "https://gw.example.test", filepath.Join(dir, "a2a.key")
		return c
	}
	if c := base(); validA2AConfig(&c) != nil {
		t.Fatalf("good config refused: %v", validA2AConfig(&c))
	}
	cases := map[string]func(*Config){
		"no agent runs":      func(c *Config) { c.AgentRuns = false },
		"http url":           func(c *Config) { c.A2APublicURL = "http://gw.example.test" },
		"user info":          func(c *Config) { c.A2APublicURL = "https://u:p@gw.example.test" },
		"query":              func(c *Config) { c.A2APublicURL = "https://gw.example.test/?x=1" },
		"no url":             func(c *Config) { c.A2APublicURL = "" },
		"no key":             func(c *Config) { c.A2AKeyFile = "" },
		"shared key":         func(c *Config) { c.PayQuoteKeyFile = c.A2AKeyFile },
		"public nodes (D6)":  func(c *Config) { c.NodeTrust = "public" },
		"hidden name text":   func(c *Config) { c.A2AName = "Gateway\u200bX" },
		"empty name":         func(c *Config) { c.A2AName = "" },
		"bad default model":  func(c *Config) { c.A2ADefaultModel = "bad model" },
		"block 0":            func(c *Config) { c.A2ABlockS = 0 },
		"block 601":          func(c *Config) { c.A2ABlockS = 601 },
		"bad default projct": func(c *Config) { c.A2ADefaultProject = "a b" },
	}
	for name, mod := range cases {
		c := base()
		mod(&c)
		if validA2AConfig(&c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestA2ACanonicalJSON checks the RFC 8785 encoder against the spec's own example (section 8.4.1) and the JCS
// string rules.
func TestA2ACanonicalJSON(t *testing.T) {
	got, err := canonicalJSON(Map{"name": "Example Agent", "description": "", "skills": []any{},
		"capabilities": Map{"streaming": false, "pushNotifications": false}})
	want := `{"capabilities":{"pushNotifications":false,"streaming":false},"description":"","name":"Example Agent","skills":[]}`
	if err != nil || string(got) != want {
		t.Fatalf("canonical: %s %v", got, err)
	}
	got, _ = canonicalJSON(Map{"s": "a\"b\\c\n\u0001<>&\u2028é", "n": float64(42), "\u20ac": 1, "\U0001F600": 2, "z": nil})
	// Keys sort by UTF-16 code units: U+20AC (0x20AC) before U+1F600 (surrogates 0xD83D 0xDE00).
	want = "{\"n\":42,\"s\":\"a\\\"b\\\\c\\n\\u0001<>&\u2028é\",\"z\":null,\"\u20ac\":1,\"\U0001F600\":2}"
	if string(got) != want {
		t.Fatalf("canonical strings:\n got %s\nwant %s", got, want)
	}
	if _, err := canonicalJSON(Map{"x": 1.5}); err == nil {
		t.Fatal("a fraction was encoded")
	}
}

func TestA2ACardSignedAndPinned(t *testing.T) {
	ae := a2aEnv(t, nil)
	r := ae.call("GET", a2aCardPath, "", nil, "Host", "evil.example")
	if r.status != 200 || r.h.Get("ETag") == "" || !strings.Contains(r.h.Get("Cache-Control"), "max-age") {
		t.Fatalf("card: %d %v %s", r.status, r.h, r.text)
	}
	// SECURITY: the URLs come from configuration, never from the Host header (CWE-644).
	if strings.Contains(r.text, "evil.example") || !strings.Contains(r.text, "https://gw.example.test/base/a2a/v1") ||
		!strings.Contains(r.text, "https://gw.example.test/base/a2a/rest") {
		t.Fatalf("card URLs: %s", r.text)
	}
	if r.json["capabilities"].(map[string]any)["pushNotifications"] != false {
		t.Fatalf("push notifications offered: %s", r.text)
	}
	// The JWKS gives the key; a client that pins it verifies the card.
	j := ae.call("GET", a2aJWKSPath, "", nil)
	keys, _ := j.json["keys"].([]any)
	if j.status != 200 || len(keys) != 1 {
		t.Fatalf("jwks: %d %s", j.status, j.text)
	}
	x, _ := base64.RawURLEncoding.DecodeString(keys[0].(map[string]any)["x"].(string))
	pub := ed25519.PublicKey(x)
	if err := verifyA2ACard([]byte(r.text), pub); err != nil {
		t.Fatalf("card signature: %v", err)
	}
	if !bytes.Equal(pub, ae.gw.a2a.pub) {
		t.Fatal("jwks key differs from the card key")
	}
	// Tampering with any field breaks the signature.
	tampered := strings.Replace(r.text, "gw.example.test/base/a2a/v1", "attacker.example/a2a/v1", 1)
	if verifyA2ACard([]byte(tampered), pub) == nil {
		t.Fatal("tampered card verified")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if verifyA2ACard([]byte(r.text), other) == nil {
		t.Fatal("card verified with another key")
	}
	// A conditional GET answers 304.
	if c := ae.call("GET", a2aCardPath, "", nil, "If-None-Match", r.h.Get("ETag")); c.status != 304 {
		t.Fatalf("conditional get: %d", c.status)
	}
}

func TestA2AJSONRPCEndToEnd(t *testing.T) {
	ae := a2aEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	outsider, _ := projectKey(t, ae.env)
	newScript(f, callTools(toolCallOf("read_file", Map{"path": "a.txt"})))

	res := a2aRPCResult(t, a2aRPC(ae, owner, "SendMessage", a2aMsg(pid, "Summarize a.txt", "read_file")))
	task := res["task"].(map[string]any)
	id, _ := task["id"].(string)
	if a2aTaskState(task) != "TASK_STATE_COMPLETED" || task["contextId"] != id || !agentRunIDRe.MatchString(id) {
		t.Fatalf("task: %v", task)
	}
	arts, _ := task["artifacts"].([]any)
	if len(arts) != 1 || !strings.Contains(a2aJSON(arts[0]), `"text":"done"`) {
		t.Fatalf("artifacts: %v", arts)
	}
	// The run API sees the same run: A2A only translates.
	if run := waitRun(t, ae, owner, id); run["result"] != "done" || run["tool_calls"] != float64(1) {
		t.Fatalf("run: %v", run)
	}
	got := a2aRPCResult(t, a2aRPC(ae, owner, "GetTask", Map{"id": id}))
	if got["id"] != id || a2aTaskState(got) != "TASK_STATE_COMPLETED" {
		t.Fatalf("get: %v", got)
	}
	// SECURITY: another key's task is not found, like an unknown id (CWE-639).
	if c := a2aRPCErrCode(a2aRPC(ae, outsider, "GetTask", Map{"id": id})); c != a2aErrTaskNotFound {
		t.Fatalf("outsider get: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "GetTask", Map{"id": "run_" + strings.Repeat("0", 32)})); c != a2aErrTaskNotFound {
		t.Fatalf("unknown get: %d", c)
	}
	list := a2aRPCResult(t, a2aRPC(ae, owner, "ListTasks", Map{"pageSize": 10}))
	if list["totalSize"] != float64(1) || len(list["tasks"].([]any)) != 1 {
		t.Fatalf("list: %v", list)
	}
	if ol := a2aRPCResult(t, a2aRPC(ae, outsider, "ListTasks", nil)); ol["totalSize"] != float64(0) {
		t.Fatalf("outsider list: %v", ol)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "CancelTask", Map{"id": id})); c != a2aErrTaskNotCancelable {
		t.Fatalf("cancel finished: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "SubscribeToTask", Map{"id": id})); c != a2aErrUnsupportedOp {
		t.Fatalf("subscribe finished: %d", c)
	}
}

func TestA2AHostileRequests(t *testing.T) {
	ae := a2aEnv(t, nil)
	newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	// SECURITY: no credential, no operation (CWE-306).
	if r := a2aRPC(ae, "", "ListTasks", nil); r.status != 401 {
		t.Fatalf("no key: %d %s", r.status, r.text)
	}
	// Version pinned to 1.0: missing (= 0.3) and other versions are refused.
	if c := a2aRPCErrCode(ae.call("POST", a2aJSONRPCPath, owner, Map{"jsonrpc": "2.0", "id": 1, "method": "ListTasks"})); c != a2aErrVersion {
		t.Fatalf("no version: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "ListTasks", nil, "A2A-Version", "0.3")); c != a2aErrVersion {
		t.Fatalf("0.3: %d", c)
	}
	if r := a2aRPC(ae, owner, "ListTasks", nil, "A2A-Version", "1.0.2"); a2aRPCErrCode(r) != 0 {
		t.Fatalf("1.0.2 refused: %s", r.text)
	}
	cases := []struct {
		name   string
		params Map
		want   int
	}{
		{"url part", Map{"message": Map{"messageId": "m", "role": "ROLE_USER", "parts": []any{Map{"url": "http://169.254.169.254/"}}},
			"metadata": Map{"nexus": Map{"projectId": pid, "model": "m"}}}, a2aErrContentType},
		{"raw part", Map{"message": Map{"messageId": "m", "role": "ROLE_USER", "parts": []any{Map{"raw": "aGk="}}}}, a2aErrContentType},
		{"push config", func() Map {
			m := a2aMsg(pid, "hi")
			m["configuration"] = Map{"taskPushNotificationConfig": Map{"url": "https://hook.example"}}
			return m
		}(), a2aErrPushNotSupported},
		{"tenant", func() Map { m := a2aMsg(pid, "hi"); m["tenant"] = "other"; return m }(), a2aErrInvalidParams},
		{"unknown field", func() Map { m := a2aMsg(pid, "hi"); m["extra"] = 1; return m }(), a2aErrInvalidParams},
		{"agent role", Map{"message": Map{"messageId": "m", "role": "ROLE_AGENT", "parts": []any{Map{"text": "x"}}}}, a2aErrInvalidParams},
		{"no project", Map{"message": Map{"messageId": "m", "role": "ROLE_USER", "parts": []any{Map{"text": "x"}}}}, a2aErrInvalidParams},
		{"two kinds in a part", Map{"message": Map{"messageId": "m", "role": "ROLE_USER", "parts": []any{Map{"text": "x", "data": Map{}}}}}, a2aErrInvalidParams},
		{"bad message id", Map{"message": Map{"messageId": "has space", "role": "ROLE_USER", "parts": []any{Map{"text": "x"}}}}, a2aErrInvalidParams},
		{"image only output", func() Map {
			m := a2aMsg(pid, "hi")
			m["configuration"] = Map{"acceptedOutputModes": []any{"image/png"}}
			return m
		}(), a2aErrContentType},
		{"unknown task", func() Map {
			m := a2aMsg(pid, "hi")
			m["message"].(Map)["taskId"] = "run_" + strings.Repeat("a", 32)
			return m
		}(), a2aErrTaskNotFound},
	}
	for _, c := range cases {
		if got := a2aRPCErrCode(a2aRPC(ae, owner, "SendMessage", c.params)); got != c.want {
			t.Errorf("%s: code %d, want %d", c.name, got, c.want)
		}
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "CreateTaskPushNotificationConfig", Map{})); c != a2aErrPushNotSupported {
		t.Fatalf("push create: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "GetExtendedAgentCard", nil)); c != a2aErrExtendedCard {
		t.Fatalf("extended card: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "message/send", nil)); c != a2aErrMethodNotFound {
		t.Fatalf("0.3 method name: %d", c)
	}
	if c := a2aRPCErrCode(ae.call("POST", a2aJSONRPCPath, owner, Map{"jsonrpc": "1.0", "id": 1, "method": "ListTasks"}, "A2A-Version", "1.0")); c != a2aErrInvalidRequest {
		t.Fatalf("bad jsonrpc: %d", c)
	}
	if c := a2aRPCErrCode(ae.call("POST", a2aJSONRPCPath, owner, []any{Map{"jsonrpc": "2.0", "id": 1}}, "A2A-Version", "1.0")); c != a2aErrParse {
		t.Fatalf("batch: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "GetTask", Map{"id": "x", "evil": true})); c != a2aErrInvalidParams {
		t.Fatalf("unknown get field: %d", c)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "ListTasks", Map{"pageSize": 1000})); c != a2aErrInvalidParams {
		t.Fatalf("page size: %d", c)
	}
}

// TestA2AInputRequiredApproval: a write call makes the task INPUT_REQUIRED; the approval is answered over A2A,
// bound to the argument digest; a wrong digest and another key cannot decide.
func TestA2AInputRequiredApproval(t *testing.T) {
	ae := a2aEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	args := Map{"path": "b.txt", "text": "beta"}
	newScript(f, callTools(toolCallOf("write_file", args)), func(Map) []Map { return answer("written") })

	task := a2aRPCResult(t, a2aRPC(ae, owner, "SendMessage", a2aMsg(pid, "Write b.txt", "read_file", "write_file")))["task"].(map[string]any)
	id := task["id"].(string)
	if a2aTaskState(task) != "TASK_STATE_INPUT_REQUIRED" {
		t.Fatalf("state: %v", task)
	}
	msg := task["status"].(map[string]any)["message"].(map[string]any)
	parts := msg["parts"].([]any)
	data := parts[1].(map[string]any)["data"].(map[string]any)
	if msg["role"] != "ROLE_AGENT" || data["tool"] != "write_file" || data["argumentsSha256"] != argsDigest(args) {
		t.Fatalf("status message: %v", msg)
	}
	answerMsg := func(key string, d Map) resp {
		return a2aRPC(ae, key, "SendMessage", Map{"message": Map{"messageId": "msg-2", "taskId": id, "role": "ROLE_USER",
			"parts": []any{Map{"data": d}}}})
	}
	// SECURITY: an approve of other arguments is refused (CWE-367); another key cannot see the task (CWE-639).
	if c := a2aRPCErrCode(answerMsg(owner, Map{"decision": "approve", "approvalId": data["approvalId"], "argumentsSha256": strings.Repeat("0", 64)})); c != a2aErrInvalidParams {
		t.Fatalf("wrong digest: %d", c)
	}
	if c := a2aRPCErrCode(answerMsg(viewer, Map{"decision": "approve", "approvalId": data["approvalId"], "argumentsSha256": data["argumentsSha256"]})); c != a2aErrTaskNotFound {
		t.Fatalf("viewer decided: %d", c)
	}
	if c := a2aRPCErrCode(answerMsg(owner, Map{"decision": "approve", "approvalId": data["approvalId"], "argumentsSha256": data["argumentsSha256"], "x": 1})); c != a2aErrInvalidParams {
		t.Fatalf("unknown decision field: %d", c)
	}
	done := a2aRPCResult(t, answerMsg(owner, Map{"decision": "approve", "approvalId": data["approvalId"], "argumentsSha256": data["argumentsSha256"]}))["task"].(map[string]any)
	if a2aTaskState(done) != "TASK_STATE_COMPLETED" {
		t.Fatalf("after approve: %v", done)
	}
	if run := waitRun(t, ae, owner, id); run["result"] != "written" {
		t.Fatalf("run: %v", run)
	}
}

// a2aSSE posts body to path and returns the data objects of the event stream.
func a2aSSE(t *testing.T, ae *attachEnv, key, method, path string, body any) []map[string]any {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ae.env.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("A2A-Version", "1.0")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "text/event-stream" {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("stream: %d %s", r.StatusCode, b)
	}
	var out []map[string]any
	sc := bufio.NewScanner(r.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if line := sc.Text(); strings.HasPrefix(line, "data: ") {
			var m map[string]any
			if err := json.Unmarshal([]byte(line[6:]), &m); err != nil {
				t.Fatalf("data line %q: %v", line, err)
			}
			out = append(out, m)
		}
	}
	return out
}

func TestA2AStreaming(t *testing.T) {
	ae := a2aEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f)
	// JSON-RPC: every event is a JSON-RPC response whose result is one StreamResponse.
	evs := a2aSSE(t, ae, owner, "POST", a2aJSONRPCPath, Map{"jsonrpc": "2.0", "id": 7, "method": "SendStreamingMessage", "params": a2aMsg(pid, "hi")})
	if len(evs) < 3 {
		t.Fatalf("events: %v", evs)
	}
	first := evs[0]["result"].(map[string]any)
	if first["task"] == nil || evs[0]["id"] != float64(7) {
		t.Fatalf("first event: %v", evs[0])
	}
	last := evs[len(evs)-1]["result"].(map[string]any)
	su, _ := last["statusUpdate"].(map[string]any)
	if su == nil || a2aTaskState(su) != "TASK_STATE_COMPLETED" {
		t.Fatalf("last event: %v", last)
	}
	art := evs[len(evs)-2]["result"].(map[string]any)["artifactUpdate"].(map[string]any)
	if !strings.Contains(a2aJSON(art), `"text":"done"`) || art["lastChunk"] != true {
		t.Fatalf("artifact event: %v", art)
	}
	// HTTP+JSON: the same events without the envelope.
	newScript(f)
	rev := a2aSSE(t, ae, owner, "POST", a2aRESTPrefix+"/message:stream", a2aMsg(pid, "hi"))
	if len(rev) < 3 || rev[0]["task"] == nil || rev[len(rev)-1]["statusUpdate"] == nil {
		t.Fatalf("rest events: %v", rev)
	}
}

func TestA2AREST(t *testing.T) {
	ae := a2aEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	outsider, _ := projectKey(t, ae.env)
	newScript(f)
	v := []string{"A2A-Version", "1.0"}
	r := ae.call("POST", a2aRESTPrefix+"/message:send", owner, a2aMsg(pid, "hi"), v...)
	task, _ := r.json["task"].(map[string]any)
	if r.status != 200 || r.h.Get("Content-Type") != "application/a2a+json" || a2aTaskState(task) != "TASK_STATE_COMPLETED" {
		t.Fatalf("send: %d %s", r.status, r.text)
	}
	id := task["id"].(string)
	if g := ae.call("GET", a2aRESTPrefix+"/tasks/"+id, owner, nil, v...); g.status != 200 || g.json["id"] != id {
		t.Fatalf("get: %d %s", g.status, g.text)
	}
	if l := ae.call("GET", a2aRESTPrefix+"/tasks?pageSize=5&status=TASK_STATE_COMPLETED", owner, nil, v...); l.status != 200 || l.json["totalSize"] != float64(1) {
		t.Fatalf("list: %d %s", l.status, l.text)
	}
	// Errors are AIP-193 objects with an ErrorInfo detail (spec section 11.6).
	nf := ae.call("GET", a2aRESTPrefix+"/tasks/"+id, outsider, nil, v...)
	e, _ := nf.json["error"].(map[string]any)
	if nf.status != 404 || e["status"] != "NOT_FOUND" || !strings.Contains(nf.text, `"reason":"TASK_NOT_FOUND"`) ||
		!strings.Contains(nf.text, `"domain":"a2a-protocol.org"`) {
		t.Fatalf("outsider get: %d %s", nf.status, nf.text)
	}
	if c := ae.call("POST", a2aRESTPrefix+"/tasks/"+id+":cancel", owner, Map{}, v...); c.status != 409 {
		t.Fatalf("cancel finished: %d %s", c.status, c.text)
	}
	if p := ae.call("POST", a2aRESTPrefix+"/tasks/"+id+"/pushNotificationConfigs", owner, Map{"url": "https://x.example"}, v...); p.status != 400 ||
		!strings.Contains(p.text, "PUSH_NOTIFICATION_NOT_SUPPORTED") {
		t.Fatalf("push: %d %s", p.status, p.text)
	}
	if nv := ae.call("GET", a2aRESTPrefix+"/tasks", owner, nil); nv.status != 400 || !strings.Contains(nv.text, "VERSION_NOT_SUPPORTED") {
		t.Fatalf("no version: %d %s", nv.status, nv.text)
	}
	if q := ae.call("GET", a2aRESTPrefix+"/tasks?A2A-Version=1.0", owner, nil); q.status != 200 {
		t.Fatalf("version as query parameter: %d %s", q.status, q.text)
	}
	if na := ae.call("GET", a2aRESTPrefix+"/tasks", "", nil, v...); na.status != 401 {
		t.Fatalf("no key: %d", na.status)
	}
}

func a2aJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
