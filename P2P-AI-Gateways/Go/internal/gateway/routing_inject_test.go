package gateway

// routing_inject_test.go — tests for the ADR-039 M9 injection relay (routing_inject.go): a streamed nexus combo
// request with nexus_inject gets a relay session, goes only to an inject-capable attached nexus-proxy node, and an
// inject from the same key reaches that node as a signed inject_job for that job; other keys and unknown ids get the
// same 404 (CWE-639, CWE-204); restart-mode streams need allow_restart; hostile bodies are refused (CWE-20).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func injectSetupFile(t *testing.T, allowRestart bool) string {
	t.Helper()
	setup := Map{"version": 1, "picker": Map{"default": "nx"},
		"ollama": Map{"combos": []Map{}},
		"nexus": Map{"combos": []Map{combo("nx", "m")}, "pass_fields": []string{"nexus_inject"}, "inject_relay": true,
			"allow_restart": allowRestart}}
	path := filepath.Join(t.TempDir(), "routing.json")
	b, _ := json.Marshal(setup)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// injectNode is a fake nexus-proxy node whose stream says inject_ready (mode) and then waits for one inject_job.
func injectNode(t *testing.T, ae *attachEnv, mode string, relay bool) (*fakeNode, chan Map) {
	f := newFakeNode(t, ae)
	f.extraCaps = Map{"model_engine": "nexus-proxy", "inject_relay_v1": relay,
		"nexus": Map{"profile_version": 1, "engine_version": "1.2.3"}}
	got := make(chan Map, 4)
	var once sync.Once
	release := make(chan struct{})
	f.onCmd = func(cmd Map) {
		if cmd["type"] != "inject_job" {
			return
		}
		body := cmd["inject_job"].(Map)
		got <- body
		f.post("/v1/node/command_result", f.token, Map{"command_id": cmd["command_id"], "ok": true, "queued": true, "when": "now"})
		once.Do(func() { close(release) })
	}
	f.onRun = func(body Map) []Map {
		if body["nexus_inject"] == true {
			f.post("/v1/node/events", f.token, Map{"job_id": body["job_id"], "event": Map{"type": "inject_ready", "mode": mode}})
			select {
			case <-release:
			case <-time.After(3 * time.Second):
			}
		}
		return []Map{{"type": "token", "token": "ok"}, {"type": "completed", "tokens": 1}}
	}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	return f, got
}

// waitSession waits until the relay has one session whose mode is known, and returns its id.
func waitSession(t *testing.T, g *Gateway) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r := g.injects()
		r.mu.Lock()
		for sid, e := range r.m {
			if e.mode != "" {
				r.mu.Unlock()
				return sid
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no ready relay session")
	return ""
}

func TestInjectRelayEndToEnd(t *testing.T) {
	path := injectSetupFile(t, false)
	ae := setupAttach(t, func(c *Config) { c.Fabric = defaultFabric(); c.Fabric.RoutingSetupFile = path })
	f, got := injectNode(t, ae, "native", true)
	k := ae.userKey(-1)
	other := ae.userKey(-1)
	ch := ae.chatAsync(k, comboChat("combo:nx", "hi", Map{"stream": true, "nexus_inject": true}))
	sid := waitSession(t, ae.gw)
	url := injectRoutePrefix + sid + "/inject"
	// SECURITY: another key, an unknown id and a malformed id all get the same 404 (CWE-639, CWE-204).
	eq(t, ae.call("POST", url, other, Map{"content": "x"}).status, 404, "other key")
	eq(t, ae.call("POST", injectRoutePrefix+strings.Repeat("0", 32)+"/inject", k, Map{"content": "x"}).status, 404, "unknown")
	eq(t, ae.call("POST", injectRoutePrefix+"../keys/inject", k, Map{"content": "x"}).status, 404, "malformed")
	eq(t, ae.call("POST", url, "", Map{"content": "x"}).status, 401, "no key")
	// Closed body shape (CWE-20).
	for _, bad := range []Map{{}, {"content": ""}, {"content": "x", "when": "later"}, {"content": "x", "as": "system"},
		{"content": "x", "extend_tokens": 9000}, {"content": "x", "url": "http://evil"}, {"content": strings.Repeat("a", 40000)}} {
		if r := ae.call("POST", url, k, bad); r.status != 400 && r.status != 413 {
			t.Fatalf("bad body %v: %d %s", bad, r.status, r.text)
		}
	}
	r := ae.call("POST", url, k, Map{"content": "also mention tests", "when": "now", "as": "context"})
	eq(t, r.status, 202, r.text)
	eq(t, r.json["mode"], "native", "mode")
	body := <-got
	eq(t, body["content"], "also mention tests", "content relayed")
	eq(t, body["as"], "context", "as relayed")
	f.mu.Lock()
	run := f.runs[0]
	f.mu.Unlock()
	eq(t, run["nexus_inject"], true, "node asked to open the stream for injections")
	if _, leaked := run["p2p_inject_sid"]; leaked {
		t.Fatal("the gateway's relay session id was sent to the node")
	}
	if job, _ := body["job_id"].(string); job != run["job_id"] {
		t.Fatalf("inject went to job %v, stream is %v", job, run["job_id"])
	}
	res := within(t, ch, func() {}, "stream")
	eq(t, res.status, 200, res.text)
	if res.h.Get("X-P2P-Nexus-Session") != sid {
		t.Fatalf("session header %q", res.h.Get("X-P2P-Nexus-Session"))
	}
	// The session ends with the answer.
	eq(t, ae.call("POST", url, k, Map{"content": "late"}).status, 404, "ended")
}

func TestInjectRelayRestartNeedsOwnerOptIn(t *testing.T) {
	path := injectSetupFile(t, false)
	ae := setupAttach(t, func(c *Config) { c.Fabric = defaultFabric(); c.Fabric.RoutingSetupFile = path })
	_, got := injectNode(t, ae, "restart", true)
	k := ae.userKey(-1)
	ch := ae.chatAsync(k, comboChat("combo:nx", "hi", Map{"stream": true, "nexus_inject": true}))
	sid := waitSession(t, ae.gw)
	r := ae.call("POST", injectRoutePrefix+sid+"/inject", k, Map{"content": "x"})
	eq(t, r.status, 409, r.text)
	if !strings.Contains(r.text, "restart_not_allowed") {
		t.Fatalf("wrong refusal: %s", r.text)
	}
	select {
	case <-got:
		t.Fatal("a restart-mode inject reached the node without the owner's opt-in")
	default:
	}
	// The fake node waits 3 s for an inject that must not come, and only then ends the stream. `within` gives up after
	// 3 s as well, so on a busy machine it could give up first; this limit is longer than the node's wait on purpose.
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatal("timed out: stream ends after the node's wait")
	}
}

func TestInjectRelayNeedsCapableNode(t *testing.T) {
	path := injectSetupFile(t, true)
	ae := setupAttach(t, func(c *Config) { c.Fabric = defaultFabric(); c.Fabric.RoutingSetupFile = path })
	f, _ := injectNode(t, ae, "native", false) // a nexus-proxy node without inject_relay_v1
	k := ae.userKey(-1)
	r := ae.call("POST", "/v1/chat/completions", k, comboChat("combo:nx", "hi", Map{"stream": true, "nexus_inject": true}))
	eq(t, r.status, 503, r.text)
	// Without nexus_inject the same node serves the combo as usual, and gets no flag.
	r = ae.call("POST", "/v1/chat/completions", k, comboChat("combo:nx", "hi", Map{"stream": false}))
	eq(t, r.status, 200, r.text)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.runs) != 1 || f.runs[0]["nexus_inject"] != nil {
		t.Fatalf("runs: %v", f.runs)
	}
}
