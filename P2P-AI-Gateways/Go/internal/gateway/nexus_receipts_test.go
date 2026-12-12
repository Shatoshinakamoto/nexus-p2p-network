// File: P2P-AI-Gateways/Go/internal/gateway/nexus_receipts_test.go (ADR-061 NI1, C1 B, C3 B)
// Purpose: NEXUS answer receipts (validation, job record for the owner only, never in the answer body, monthly
//
//	savings in /v1/usage, only from NEXUS nodes, admin list off by default) and the sealed per-key chat memory store
//	(config, routes, sealing, per-key isolation, input checks, wrong key file fails closed).
//
// Security: covers CWE-20, CWE-345, CWE-639, CWE-311, CWE-22 and CWE-636.
package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNexusReceiptOf(t *testing.T) {
	hash := strings.Repeat("0f", 32)
	got := nexusReceiptOf(Map{"execution_mode": "live", "runtime_mode": "Balanced", "quality_tier": "q4", "prefix_hash": hash,
		"elapsed_ms": 1500.0, "images_deduped": 1.5, "node": "evil", "upstream": "ollama"})
	if len(got) != 4 || got["execution_mode"] != "live" || got["prefix_hash"] != hash || got["elapsed_ms"] != 1500.0 || got["quality_tier"] != "q4" {
		t.Fatalf("receipt: %v", got)
	}
	for _, bad := range []any{nil, "x", Map{"prefix_hash": "abc"}, Map{"elapsed_ms": -1.0}, Map{"elapsed_ms": 1e12}, Map{"execution_mode": "<b>"}} {
		if nexusReceiptOf(bad) != nil {
			t.Fatalf("must be dropped: %v", bad)
		}
	}
}

func TestNexusReceiptsOnJobsAndUsage(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.extraCaps = Map{"model_engine": "nexus-proxy", "nexus": Map{"profile_version": 1.0, "engine_version": "0.1.0", "features": []any{"stateless"}}}
	f.attach(enroll)
	hash := strings.Repeat("ab", 32)
	f.mu.Lock()
	f.onRun = func(Map) []Map {
		return []Map{{"type": "token", "token": "hello"}, {"type": "completed", "tokens": 1,
			nexusTokensField:  Map{"original": 900, "packed": 300, "saved": 600},
			nexusReceiptField: Map{"execution_mode": "live", "prefix_hash": hash, "elapsed_ms": 42, "node_id": "n-secret"}}}
	}
	f.mu.Unlock()
	f.run()
	defer f.shutdown()
	k, other := ae.userKey(-1), ae.userKey(-1)
	c := ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false}))
	eq(t, c.status, 200, c.text)
	if strings.Contains(c.text, nexusReceiptField) || strings.Contains(c.text, hash) {
		t.Fatalf("the receipt must not be in the answer body: %s", c.text)
	}
	id := c.h.Get("X-P2P-Job-Id")
	j := mustStatus(t, ae.call("GET", "/v1/jobs/"+id, k, nil), 200, "own job").json
	nx, _ := j["nexus"].(map[string]any)
	rec, _ := nx["receipt"].(map[string]any)
	if nx["saved"] != 600.0 || nx["original"] != 900.0 || rec["execution_mode"] != "live" || rec["prefix_hash"] != hash || rec["node_id"] != nil {
		t.Fatalf("job nexus: %v", j)
	}
	// SECURITY: another key cannot read the job or its receipt (CWE-639).
	eq(t, ae.call("GET", "/v1/jobs/"+id, other, nil).status, 404, "other key")
	// The streamed answer carries the receipt in its own p2p comment only after the answer; never in a chunk body.
	s := ae.call("POST", "/v1/chat/completions", k, chat("hi", nil))
	eq(t, s.status, 200, s.text)
	if strings.Contains(s.text, nexusReceiptField) {
		t.Fatalf("no nexus_receipt field in the stream: %s", s.text)
	}
	u := mustStatus(t, ae.call("GET", "/v1/usage", k, nil), 200, "usage").json
	if u["nexus_tokens_saved"] != 1200.0 || u["nexus_tokens_original"] != 1800.0 {
		t.Fatalf("usage: %v", u)
	}
	if o := mustStatus(t, ae.call("GET", "/v1/usage", other, nil), 200, "other usage").json; o["nexus_tokens_saved"] != nil {
		t.Fatalf("savings of another key: %v", o)
	}
	// C1 B: the admin list is off by default.
	r := ae.call("GET", "/v1/admin/nexus/receipts", adminKey, nil)
	if r.status != 404 || errCode(r) != "receipts_admin_off" {
		t.Fatalf("admin list while off: %d %s", r.status, r.text)
	}
	eq(t, ae.call("GET", "/v1/admin/nexus/receipts", k, nil).status, 403, "user key on the admin list")
	ae.gw.Cfg.NexusReceiptsAdmin = true
	l := mustStatus(t, ae.call("GET", "/v1/admin/nexus/receipts", adminKey, nil), 200, "admin list")
	data, _ := l.json["data"].([]any)
	if len(data) != 2 || l.json["tokens_saved"] != 1200.0 || strings.Contains(l.text, "hello") || strings.Contains(l.text, k) {
		t.Fatalf("admin list: %s", l.text)
	}
}

func TestNexusReceiptsOnlyFromNexusNodes(t *testing.T) {
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.attach(enroll) // an ordinary (Ollama) node
	f.mu.Lock()
	f.onRun = func(Map) []Map {
		return []Map{{"type": "token", "token": "hello"}, {"type": "completed", "tokens": 1,
			nexusTokensField: Map{"original": 900, "packed": 1, "saved": 899}, nexusReceiptField: Map{"execution_mode": "live"}}}
	}
	f.mu.Unlock()
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	c := ae.call("POST", "/api/chat", k, chat("hi", Map{"stream": false}))
	eq(t, c.status, 200, c.text)
	j := mustStatus(t, ae.call("GET", "/v1/jobs/"+c.h.Get("X-P2P-Job-Id"), k, nil), 200, "job").json
	if j["nexus"] != nil {
		t.Fatalf("an ordinary node must not fill the inspector: %v", j)
	}
	if u := ae.call("GET", "/v1/usage", k, nil).json; u["nexus_tokens_saved"] != nil {
		t.Fatalf("usage: %v", u)
	}
}

func memoryEnv(t *testing.T) (*env, string) {
	t.Helper()
	keyFile := writeTemp(t, "memory.key", []byte(strings.Repeat("ef", 32)))
	e := setup(t, func(c *Config) { c.ChatMemory, c.ChatMemoryKeyFile = true, keyFile })
	if e.gw.memory == nil {
		t.Fatalf("memory not started: %v", e.gw.initErr)
	}
	return e, keyFile
}

func TestChatMemoryConfig(t *testing.T) {
	if err := validChatMemoryConfig(&Config{ChatMemory: true}); err == nil {
		t.Fatal("memory without a key file must be refused")
	}
	if err := validChatMemoryConfig(&Config{ChatMemory: true, ChatMemoryKeyFile: "/k", RedisURL: "redis://x"}); err == nil {
		t.Fatal("memory with Redis must be refused")
	}
	if err := validChatMemoryConfig(&Config{}); err != nil {
		t.Fatal(err)
	}
	e := setup(t, nil)
	if r := e.call("GET", "/v1/memory", e.userKey(-1), nil); r.status != 404 || errCode(r) != "memory_off" {
		t.Fatalf("memory while off: %d %s", r.status, r.text)
	}
}

func TestChatMemoryStore(t *testing.T) {
	e, _ := memoryEnv(t)
	a, b := e.userKey(-1), e.userKey(-1)
	if r := mustStatus(t, e.call("GET", "/v1/memory", a, nil), 200, "empty"); len(r.json["entries"].([]any)) != 0 || r.json["max_entries"] != 200.0 {
		t.Fatalf("empty: %s", r.text)
	}
	body := Map{"entries": []any{
		Map{"id": "m1", "text": "  I prefer metric units  ", "created_at": 1700000000},
		Map{"id": "m2", "text": "Project codename is Q7-secret\nline two", "created_at": 99},
	}}
	put := mustStatus(t, e.call("PUT", "/v1/memory", a, body), 200, "put").json["entries"].([]any)
	if put[0].(map[string]any)["text"] != "I prefer metric units" || put[0].(map[string]any)["created_at"] != 1700000000.0 {
		t.Fatalf("stored: %v", put)
	}
	if put[1].(map[string]any)["created_at"] == 99.0 {
		t.Fatal("an out-of-range time must become now")
	}
	got := mustStatus(t, e.call("GET", "/v1/memory", a, nil), 200, "get").json["entries"].([]any)
	if len(got) != 2 {
		t.Fatalf("read back: %v", got)
	}
	// SECURITY: another key sees nothing of it (CWE-639).
	if o := mustStatus(t, e.call("GET", "/v1/memory", b, nil), 200, "other").json["entries"].([]any); len(o) != 0 {
		t.Fatalf("other key: %v", o)
	}
	// SECURITY: sealed at rest, owner-only (CWE-311, NIST SC-28).
	files, _ := filepath.Glob(filepath.Join(e.gw.Cfg.WorkspaceDir, "chat-memory", "*.json"))
	if len(files) != 1 {
		t.Fatalf("files: %v", files)
	}
	raw, _ := os.ReadFile(files[0])
	if strings.Contains(string(raw), "Q7-secret") || strings.Contains(string(raw), "metric") {
		t.Fatal("memory text stored in the clear")
	}
	if st, _ := os.Stat(files[0]); !isWindows() && st.Mode().Perm() != 0o600 { // no Unix mode bits on Windows
		t.Fatalf("file mode %v", st.Mode().Perm())
	}
	// A file copied to another key's name does not open (key id is associated data).
	_ = os.WriteFile(e.gw.memory.path(mustKeyID(t, e, b)), raw, 0o600)
	if r := e.call("GET", "/v1/memory", b, nil); r.status != 500 || errCode(r) != "memory_unreadable" {
		t.Fatalf("copied file: %d %s", r.status, r.text)
	}
	// Bad bodies.
	long := strings.Repeat("x", 1025)
	for name, bb := range map[string]Map{
		"unknown field": {"entries": []any{}, "x": 1},
		"not a list":    {"entries": "x"},
		"bad id":        {"entries": []any{Map{"id": "../x", "text": "a"}}},
		"dup id":        {"entries": []any{Map{"id": "a", "text": "a"}, Map{"id": "a", "text": "b"}}},
		"empty text":    {"entries": []any{Map{"id": "a", "text": "   "}}},
		"long text":     {"entries": []any{Map{"id": "a", "text": long}}},
		"control char":  {"entries": []any{Map{"id": "a", "text": "a\x1b[2J"}}},
	} {
		if r := e.call("PUT", "/v1/memory", a, bb); r.status != 400 {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	many := make([]any, 201)
	for i := range many {
		many[i] = Map{"id": "m" + strings.Repeat("x", i%30) + string(rune('a'+i%26)) + string(rune('a'+i/26)), "text": "t"}
	}
	if r := e.call("PUT", "/v1/memory", a, Map{"entries": many}); r.status != 400 {
		t.Fatalf("201 entries: %d", r.status)
	}
	// DELETE removes the file.
	mustStatus(t, e.call("DELETE", "/v1/memory", a, nil), 200, "delete")
	if got := mustStatus(t, e.call("GET", "/v1/memory", a, nil), 200, "after delete").json["entries"].([]any); len(got) != 0 {
		t.Fatalf("after delete: %v", got)
	}
	eq(t, e.call("POST", "/v1/memory", a, Map{}).status, 405, "POST")
	eq(t, e.call("GET", "/v1/memory", "", nil).status, 401, "no key")
}

// mustKeyID finds the key id of a secret through /v1/usage.
func mustKeyID(t *testing.T, e *env, secret string) string {
	t.Helper()
	id, _ := mustStatus(t, e.call("GET", "/v1/usage", secret, nil), 200, "usage").json["key_id"].(string)
	if id == "" {
		t.Fatal("no key id")
	}
	return id
}
