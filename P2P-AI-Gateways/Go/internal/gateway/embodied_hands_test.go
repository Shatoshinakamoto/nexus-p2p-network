// embodied_hands_test.go — tests of the remote-hands relay and body directory (embodied_hands.go, EMB-43, ENW-2,
// gateway half of ENW-6).
//
// Covers: the opt-in switch (404 when off, start-up refuses unknown words); provider adverts only from menus and
// strict grammars (CWE-20, CWE-359) and the per-key provider cap (CWE-770); the directory showing menus without
// owners and filtering; task submit refusals (bad signature CWE-347, another node, app not offered, replay of a scope
// id CWE-294, per-key open-task cap); the long poll waking on a new task; only the requester and the provider's owner
// seeing a task (others 404, CWE-639); heartbeats, cancel, final report words only, one report per task; tasks
// expiring at the scope's end and providers dropping out after 90 s without a poll (dead-man); a provider that is
// working stays registered through its owner's reads of the running task, and nothing else counts as a sign of
// life: not the requester's read, not a read of a finished task, and never past the registration's own end (ENW-PC-5).
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

func handsEnv(t *testing.T) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.EmbodiedHands = "on"
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 // the tests make many calls per key; rate limits have their own tests
	})
}

// handsScope signs a valid desktop.app scope for node with a fresh requester key.
func handsScope(t *testing.T, node string, n int, mod func(*embodiedscope.Scope)) json.RawMessage {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	s := embodiedscope.Scope{V: 1, ID: fmt.Sprintf("sc_%032x", n), Node: node, Capability: "desktop.app",
		Apps: []string{"notepad"}, Intents: []string{"navigate", "click", "edit_document"},
		MaxReversible: embodiedscope.Compensable, Sandbox: "vm", MaxSteps: 5, LeaseS: 60,
		IssuedAt: now.Add(-time.Second).UnixMilli(), NotAfter: now.Add(10 * time.Minute).UnixMilli(),
		VaultHandles: []string{}, RequesterNonce: strings.Repeat("0f", 16)}
	if mod != nil {
		mod(&s)
	}
	w, err := embodiedscope.Sign(s, priv)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(w)
	return b
}

func handsAdvertBody(node string) Map {
	return Map{"node_key": node, "os": "windows:11", "capabilities": []string{"desktop.app"},
		"apps": []string{"notepad"}, "sandboxes": []string{"vm"}, "devices": []string{"speaker:default"}, "ttl_s": 600}
}

func newNodeKey() string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return hex.EncodeToString(pub)
}

func TestHandsOffAndConfig(t *testing.T) {
	e := setup(t, nil)
	k := e.userKey(-1)
	for _, p := range []string{"/v1/embodied/bodies", "/v1/embodied/hands/tasks/ht_0123456789abcdef"} {
		if r := e.call("GET", p, k, nil); r.status != 404 {
			t.Fatalf("off %s: want 404, got %d", p, r.status)
		}
	}
	f := defaultFabric()
	f.EmbodiedHands = "yes"
	if f.validate() == nil {
		t.Fatal("unknown word must fail start-up")
	}
}

func TestHandsRegisterAndDirectory(t *testing.T) {
	e := handsEnv(t)
	prov, other := e.userKey(-1), e.userKey(-1)
	node := newNodeKey()
	if r := e.call("POST", "/v1/embodied/hands", "", handsAdvertBody(node)); r.status != 401 {
		t.Fatalf("no key: want 401, got %d", r.status)
	}
	bad := []func(Map){
		func(b Map) { b["node_key"] = "xyz" },
		func(b Map) { b["os"] = "windows 11 at Alice's house" },
		func(b Map) { b["capabilities"] = []string{"bank.pay"} },
		func(b Map) { b["capabilities"] = []string{} },
		func(b Map) { b["sandboxes"] = []string{"none"} },
		func(b Map) { b["apps"] = []string{"notepad", "notepad"} },
		func(b Map) { b["devices"] = []string{"webcam in bedroom"} },
		func(b Map) { b["ttl_s"] = 5 },
		func(b Map) { b["owner_email"] = "x" },
	}
	for i, m := range bad {
		b := handsAdvertBody(node)
		m(b)
		if r := e.call("POST", "/v1/embodied/hands", prov, b); r.status != 400 {
			t.Fatalf("bad advert %d: want 400, got %d %s", i, r.status, r.text)
		}
	}
	r := e.call("POST", "/v1/embodied/hands", prov, handsAdvertBody(node))
	if r.status != 201 || !handsProviderIDRe(r.json["id"]) {
		t.Fatalf("register: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/embodied/hands", prov, handsAdvertBody(newNodeKey())); r.status != 201 {
		t.Fatalf("second provider: %d", r.status)
	}
	if r := e.call("POST", "/v1/embodied/hands", prov, handsAdvertBody(newNodeKey())); r.status != 429 {
		t.Fatalf("third provider for one key: want 429, got %d", r.status)
	}
	d := e.call("GET", "/v1/embodied/bodies?capability=desktop.app&os=windows", other, nil)
	if d.status != 200 || len(d.json["data"].([]any)) != 2 {
		t.Fatalf("directory: %d %s", d.status, d.text)
	}
	// SECURITY: the directory never names an owner key or the expiry (CWE-359).
	if strings.Contains(d.text, "owner") || strings.Contains(d.text, "expires") {
		t.Fatalf("directory leaks owner data: %s", d.text)
	}
	if d := e.call("GET", "/v1/embodied/bodies?capability=robot.move", other, nil); len(d.json["data"].([]any)) != 0 {
		t.Fatalf("filter: %s", d.text)
	}
	if d := e.call("GET", "/v1/embodied/bodies?capability=bank.pay", other, nil); d.status != 400 {
		t.Fatalf("bad filter: want 400, got %d", d.status)
	}
	// Only the owner may stop a provider.
	id := r.json["id"].(string)
	if s := e.call("DELETE", "/v1/embodied/hands/"+id, other, nil); s.status != 404 {
		t.Fatalf("stop by other: want 404, got %d", s.status)
	}
	if s := e.call("DELETE", "/v1/embodied/hands/"+id, prov, nil); s.status != 200 {
		t.Fatalf("stop: %d", s.status)
	}
}

func handsProviderIDRe(v any) bool {
	s, _ := v.(string)
	return handsProviderPathRe.MatchString("/v1/embodied/hands/" + s)
}

func TestHandsTaskLifecycle(t *testing.T) {
	e := handsEnv(t)
	prov, req, other := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	node := newNodeKey()
	hp := e.call("POST", "/v1/embodied/hands", prov, handsAdvertBody(node)).json["id"].(string)
	tasks := "/v1/embodied/hands/" + hp + "/tasks"

	// Refusals before anything is queued.
	tampered := strings.Replace(string(handsScope(t, node, 1, nil)), "notepad", "notepaf", 1)
	cases := []struct {
		body Map
		code string
	}{
		{Map{"scope": json.RawMessage(tampered)}, "bad_scope"},
		{Map{"scope": handsScope(t, newNodeKey(), 2, nil)}, "not_for_this_node"},
		{Map{"scope": handsScope(t, node, 3, func(s *embodiedscope.Scope) { s.Apps = []string{"excel"} })}, "not_offered"},
		{Map{"scope": handsScope(t, node, 4, func(s *embodiedscope.Scope) { s.Sandbox = "container" })}, "not_offered"},
		{Map{"scope": handsScope(t, node, 5, nil), "extra": 1}, "invalid_request"},
	}
	for i, c := range cases {
		r := e.call("POST", tasks, req, c.body)
		if r.status != 400 || !strings.Contains(r.text, c.code) {
			t.Fatalf("refusal %d: want 400 %s, got %d %s", i, c.code, r.status, r.text)
		}
	}

	// Long poll wakes when a task arrives.
	poll := make(chan resp, 1)
	go func() {
		poll <- e.call("GET", tasks+"?wait_s=10", prov, nil)
	}()
	time.Sleep(200 * time.Millisecond)
	sc := handsScope(t, node, 10, nil)
	sub := e.call("POST", tasks, req, Map{"scope": sc})
	if sub.status != 201 || sub.json["status"] != "queued" {
		t.Fatalf("submit: %d %s", sub.status, sub.text)
	}
	tid := sub.json["id"].(string)
	if r := e.call("POST", tasks, req, Map{"scope": sc}); r.status != 409 {
		t.Fatalf("replayed scope: want 409, got %d", r.status)
	}
	var got resp
	select {
	case got = <-poll:
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake")
	}
	data := got.json["data"].([]any)
	if len(data) != 1 {
		t.Fatalf("poll: %s", got.text)
	}
	task := data[0].(map[string]any)
	if task["id"] != tid || task["status"] != "running" {
		t.Fatalf("poll task: %v", task)
	}
	// The provider gets the exact signed scope and can verify it itself.
	sb, _ := json.Marshal(task["scope"])
	if _, err := embodiedscope.Parse(sb); err != nil {
		t.Fatalf("relayed scope must still verify: %v", err)
	}

	// Visibility: requester and provider owner only (CWE-639).
	tp := "/v1/embodied/hands/tasks/" + tid
	if r := e.call("GET", tp, other, nil); r.status != 404 {
		t.Fatalf("other key: want 404, got %d", r.status)
	}
	if r := e.call("GET", tp, prov, nil); r.status != 200 {
		t.Fatalf("provider owner: %d", r.status)
	}
	if r := e.call("POST", tp+"/heartbeat", prov, nil); r.status != 404 {
		t.Fatalf("only the requester beats: want 404, got %d", r.status)
	}
	if r := e.call("POST", tp+"/heartbeat", req, nil); r.status != 200 || r.json["last_beat_ms"] == nil {
		t.Fatalf("heartbeat: %d %s", r.status, r.text)
	}

	// Reports: words only, by the provider's owner only, once.
	rep := tasks + "/" + tid
	digest := strings.Repeat("ab", 32)
	for i, b := range []Map{
		{"status": "done", "error": "Traceback at C:\\Users\\alice"},
		{"status": "great"},
		{"status": "done", "receipt_digest": "zz"},
		{"status": "done", "steps": 9999},
		{"status": "done", "note": "x"},
	} {
		if r := e.call("POST", rep, prov, b); r.status != 400 {
			t.Fatalf("bad report %d: want 400, got %d", i, r.status)
		}
	}
	if r := e.call("POST", rep, req, Map{"status": "done"}); r.status != 404 {
		t.Fatalf("report by requester: want 404, got %d", r.status)
	}
	if r := e.call("POST", rep, prov, Map{"status": "done", "receipt_digest": digest, "steps": 3}); r.status != 200 {
		t.Fatalf("report: %d %s", r.status, r.text)
	}
	if r := e.call("POST", rep, prov, Map{"status": "failed"}); r.status != 409 {
		t.Fatalf("second report: want 409, got %d", r.status)
	}
	fin := e.call("GET", tp, req, nil)
	if fin.json["status"] != "done" || fin.json["receipt_digest"] != digest || fin.json["steps"].(float64) != 3 {
		t.Fatalf("final: %s", fin.text)
	}
	if r := e.call("POST", tp+"/heartbeat", req, nil); r.status != 409 {
		t.Fatalf("beat after end: want 409, got %d", r.status)
	}
}

func TestHandsCancelCapsExpiry(t *testing.T) {
	e := handsEnv(t)
	prov, req := e.userKey(-1), e.userKey(-1)
	node := newNodeKey()
	hp := e.call("POST", "/v1/embodied/hands", prov, handsAdvertBody(node)).json["id"].(string)
	tasks := "/v1/embodied/hands/" + hp + "/tasks"

	// Queue of 4 per provider (CWE-770).
	var ids []string
	for i := 0; i < 4; i++ {
		r := e.call("POST", tasks, req, Map{"scope": handsScope(t, node, 100+i, nil)})
		if r.status != 201 {
			t.Fatalf("submit %d: %d %s", i, r.status, r.text)
		}
		ids = append(ids, r.json["id"].(string))
	}
	if r := e.call("POST", tasks, req, Map{"scope": handsScope(t, node, 200, nil)}); r.status != 429 {
		t.Fatalf("5th open task: want 429, got %d", r.status)
	}

	// Cancel: the provider's later report is refused.
	if r := e.call("DELETE", "/v1/embodied/hands/tasks/"+ids[0], req, nil); r.status != 200 || r.json["status"] != "cancelled" {
		t.Fatalf("cancel: %d %s", r.status, r.text)
	}
	poll := e.call("GET", tasks+"?wait_s=0", prov, nil)
	if n := len(poll.json["data"].([]any)); n != 3 {
		t.Fatalf("poll after cancel: want 3 tasks, got %d", n)
	}
	if r := e.call("POST", tasks+"/"+ids[0], prov, Map{"status": "done"}); r.status != 409 {
		t.Fatalf("report on cancelled: want 409, got %d", r.status)
	}

	// Expiry at the scope's end, then the idle provider drops out (dead-man).
	h := e.gw.hands
	h.mu.Lock()
	h.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	h.mu.Unlock()
	if r := e.call("GET", "/v1/embodied/hands/tasks/"+ids[1], req, nil); r.json["status"] != "expired" {
		t.Fatalf("expiry: %s", r.text)
	}
	if d := e.call("GET", "/v1/embodied/bodies", req, nil); len(d.json["data"].([]any)) != 0 {
		t.Fatalf("idle provider must drop out: %s", d.text)
	}
	if r := e.call("GET", tasks+"?wait_s=0", prov, nil); r.status != 404 {
		t.Fatalf("poll on dropped provider: want 404, got %d", r.status)
	}
}

func TestHandsStopEndsQueuedTasks(t *testing.T) {
	e := handsEnv(t)
	prov, req := e.userKey(-1), e.userKey(-1)
	node := newNodeKey()
	hp := e.call("POST", "/v1/embodied/hands", prov, handsAdvertBody(node)).json["id"].(string)
	r := e.call("POST", "/v1/embodied/hands/"+hp+"/tasks", req, Map{"scope": handsScope(t, node, 300, nil)})
	tid := r.json["id"].(string)
	e.call("DELETE", "/v1/embodied/hands/"+hp, prov, nil)
	got := e.call("GET", "/v1/embodied/hands/tasks/"+tid, req, nil)
	if got.json["status"] != "stopped" || got.json["error"] != "provider_stopped" {
		t.Fatalf("stop must end queued tasks: %s", got.text)
	}
}

// TestHandsWorkingProviderStaysLive (ENW-PC-5). A provider cannot poll while it runs a task, so the read of that
// task by the provider's owner is its sign of life. The PC check lost a finished 171 s task to the 90 s idle rule.
//   - with a read every 60 s the provider is still registered after 3 minutes without a poll, its report is
//     accepted and the task counts;
//   - SECURITY: nothing else keeps a registration alive. The requester's read does not (a requester must not be able
//     to hold a dead body in the directory), a read of a finished task does not, a stranger's read is a 404, and the
//     registration's own end (ttl_s) is not moved by any read (CWE-613);
//   - a task whose provider went silent shows stopped / provider_gone to the requester at once, whoever asks first.
func TestHandsWorkingProviderStaysLive(t *testing.T) {
	e := handsEnv(t)
	var off atomic.Int64 // test clock: the real clock plus this many nanoseconds
	h := e.gw.hands
	h.mu.Lock()
	h.now = func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	h.mu.Unlock()
	wait := func(d time.Duration) { off.Add(int64(d)) }
	// start registers a provider (ttl in seconds), queues one task and hands it out: the task is running.
	n := 400
	start := func(ttl int) (prov, req, hp, tid string) {
		t.Helper()
		prov, req = e.userKey(-1), e.userKey(-1)
		node := newNodeKey()
		advert := handsAdvertBody(node)
		advert["ttl_s"] = ttl
		hp = e.call("POST", "/v1/embodied/hands", prov, advert).json["id"].(string)
		n++
		// The scope starts on the test clock, so it is still valid after the clock was moved by earlier cases.
		sub := e.call("POST", "/v1/embodied/hands/"+hp+"/tasks", req, Map{"scope": handsScope(t, node, n, func(s *embodiedscope.Scope) {
			now := h.now()
			s.IssuedAt, s.NotAfter = now.Add(-time.Second).UnixMilli(), now.Add(10*time.Minute).UnixMilli()
		})})
		if sub.status != 201 {
			t.Fatalf("submit: %d %s", sub.status, sub.text)
		}
		tid = sub.json["id"].(string)
		if poll := e.call("GET", "/v1/embodied/hands/"+hp+"/tasks?wait_s=0", prov, nil); len(poll.json["data"].([]any)) != 1 {
			t.Fatalf("poll: %s", poll.text)
		}
		return prov, req, hp, tid
	}
	listed := func(key, hp string) bool {
		return strings.Contains(e.call("GET", "/v1/embodied/bodies", key, nil).text, hp)
	}

	// 1. The owner reads its running task every 60 s: 3 minutes without a poll and the provider is still there.
	prov, req, hp, tid := start(600)
	tp := "/v1/embodied/hands/tasks/" + tid
	for i := 0; i < 3; i++ {
		wait(60 * time.Second)
		if r := e.call("GET", tp, prov, nil); r.status != 200 || r.json["status"] != "running" {
			t.Fatalf("owner read %d: %d %s", i, r.status, r.text)
		}
	}
	if !listed(req, hp) {
		t.Fatal("a provider that reads its running task must stay registered")
	}
	if r := e.call("POST", "/v1/embodied/hands/"+hp+"/tasks/"+tid, prov, Map{"status": "done", "steps": 5}); r.status != 200 {
		t.Fatalf("report after 180 s: %d %s", r.status, r.text)
	}
	if r := e.call("GET", tp, req, nil); r.json["status"] != "done" || r.json["steps"] != float64(5) {
		t.Fatalf("the long task must end as done: %s", r.text)
	}

	// 2. A read of the finished task is not a sign of life: 91 s after the last one that counted, the provider is gone.
	wait(60 * time.Second)
	if r := e.call("GET", tp, prov, nil); r.status != 200 {
		t.Fatalf("owner read of the done task: %d", r.status)
	}
	wait(31 * time.Second)
	if r := e.call("GET", tp, prov, nil); r.status != 404 {
		t.Fatalf("the owner of a dropped provider no longer sees its tasks: want 404, got %d", r.status)
	}
	if listed(req, hp) {
		t.Fatal("reading a finished task must not keep a provider registered")
	}

	// 3. The requester's read is not a sign of life either, and it shows the truth at once: provider_gone.
	prov, req, hp, tid = start(600)
	tp = "/v1/embodied/hands/tasks/" + tid
	stranger := e.userKey(-1)
	wait(60 * time.Second)
	if r := e.call("GET", tp, req, nil); r.json["status"] != "running" {
		t.Fatalf("requester read at 60 s: %s", r.text)
	}
	if r := e.call("GET", tp, stranger, nil); r.status != 404 {
		t.Fatalf("stranger: want 404, got %d", r.status)
	}
	wait(31 * time.Second)
	if r := e.call("GET", tp, req, nil); r.json["status"] != "stopped" || r.json["error"] != "provider_gone" {
		t.Fatalf("requester read at 91 s must show the silent provider's task as stopped: %s", r.text)
	}
	if r := e.call("POST", tp+"/heartbeat", req, nil); r.status != 409 {
		t.Fatalf("heartbeat for a task whose provider is gone: want 409, got %d", r.status)
	}
	if r := e.call("GET", tp, prov, nil); r.status != 404 {
		t.Fatalf("owner read after the drop: want 404, got %d", r.status)
	}

	// 4. No read moves the registration's own end: with ttl_s=120 the provider is gone after 2 minutes although
	// its owner read the running task every 30 s.
	prov, req, hp, tid = start(120)
	tp = "/v1/embodied/hands/tasks/" + tid
	for i := 0; i < 3; i++ {
		wait(30 * time.Second)
		if r := e.call("GET", tp, prov, nil); r.status != 200 || r.json["status"] != "running" {
			t.Fatalf("owner read %d inside the ttl: %d %s", i, r.status, r.text)
		}
	}
	wait(31 * time.Second)
	if r := e.call("GET", tp, prov, nil); r.status != 404 {
		t.Fatalf("owner read after the ttl: want 404, got %d", r.status)
	}
	if r := e.call("GET", tp, req, nil); r.json["status"] != "stopped" || r.json["error"] != "provider_gone" || listed(req, hp) {
		t.Fatalf("the registration must end at its ttl: %s", r.text)
	}
}
