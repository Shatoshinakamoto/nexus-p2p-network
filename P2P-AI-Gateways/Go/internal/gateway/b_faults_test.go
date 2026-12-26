package gateway

// b_faults_test.go -- regression tests for faults found while the public pages were written (2026-12-22): small
// attachments, mixture models, key creation, observe keys, open joining without a token, refused modes and cut answers.

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

func TestSmallAttachmentIsPacked(t *testing.T) {
	for _, n := range []int{0, 1, 40, 971, 5000} {
		in := bytes.Repeat([]byte("a"), n)
		zr, err := gzip.NewReader(bytes.NewReader(gzipAlways(in)))
		if err != nil {
			t.Fatalf("%d bytes: not gzip: %v", n, err)
		}
		if out, err := io.ReadAll(zr); err != nil || !bytes.Equal(in, out) {
			t.Fatalf("%d bytes: changed by packing (%v)", n, err)
		}
	}
}

func TestMixtureModelCountsEveryExpert(t *testing.T) {
	for model, want := range map[string]float64{"mix:7b": 5.2, "mix:8x7b": 34.6, "mix:8x22b-q4": 106.6, "mix:1x7b": 5.2, "m:1.5b": 1.9, "plain": 4} {
		if got := ModelVRAMGB(model, nil); got != want {
			t.Errorf("%s: %v GB, want %v", model, got, want)
		}
	}
}

func TestKeyCreationTakesEveryCapAndRefusesTheRest(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "a", "monthly_request_cap": 5, "project_monthly_token_cap": 7})
	mustStatus(t, r, 201, "caps at creation")
	if r.json["monthly_request_cap"] != 5.0 || r.json["project_monthly_token_cap"] != 7.0 {
		t.Fatalf("caps not stored: %s", r.text)
	}
	before := len(e.gw.Keys.List())
	for _, b := range []Map{{"name": "b", "expires": "2027-01-01"}, {"name": "b", "monthly_request_cap": -1}, {"name": "b", "montly_token_cap": 1}} {
		mustStatus(t, e.call("POST", "/v1/admin/keys", adminKey, b), 400, "refused field")
	}
	if n := len(e.gw.Keys.List()); n != before {
		t.Fatalf("a refused request left a key behind: %d, had %d", n, before)
	}
}

func TestObserveKeyMayExplain(t *testing.T) {
	const p = "/v1/admin/scheduler/explain"
	for _, role := range []string{roleAdminObserve, roleAdminPropose} {
		if !adminScopeAllows(role, "POST", p) || adminScopeAllows(role, "GET", p) || adminScopeAllows(role, "DELETE", p) {
			t.Errorf("%s: explain must be POST only", role)
		}
	}
	if adminScopeAllows("user", "POST", p) || adminScopeAllows(roleAdminObserve, "POST", "/v1/admin/config/validate") {
		t.Error("the scope got wider than the one route")
	}
}

func TestOpenJoiningNeedsNoToken(t *testing.T) {
	c := DefaultConfig()
	c.AdminKey, c.Listen, c.NodeListen, c.NodeKeyFile = adminKey, "127.0.0.1:0", "127.0.0.1:8090", "k"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_ENROLL_TOKEN") {
		t.Fatalf("closed joining without a token must be refused: %v", err)
	}
	c.NodeOpenEnrollment = true
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "ENROLL_TOKEN") {
		t.Fatalf("open joining still wants a token: %v", err)
	}
}

func TestCutAnswerSaysLength(t *testing.T) {
	for in, want := range map[any]string{"length": "length", "stop": "stop", "<b>": "stop", nil: "stop", 3.0: "stop"} {
		if got := chatChunk("m", "x", nil, "", true, Map{"done_reason": in}, 1)["done_reason"]; got != want {
			t.Errorf("node says %v: %v, want %s", in, got, want)
		}
	}
}

func TestCapacityRefusalIsBusyNotAFault(t *testing.T) {
	a := &nodeAttach{}
	if r := a.failedResponse("resource_exhausted"); !nodeBusy(r) || r.StatusCode != 503 {
		t.Error("a full node must count as busy")
	}
}

func TestNodeWhoseModeRefusesGetsNoModelWork(t *testing.T) {
	for mode, refuses := range map[string]bool{"": false, "PUBLIC": false, "PRIVATE": true, "TRUSTED": true, "ADMIN_ONLY": true, "DISABLED": true} {
		if peerServesOrigin(Map{"mode": mode}, "public") == refuses {
			t.Errorf("mode %q", mode)
		}
	}
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return 1 })
	n := &Node{Name: "n", Models: []string{"m"}, LastSeen: 1}
	if why := r.excludeReason(n, "m", 1); why != "" {
		t.Fatalf("the open node is refused: %s", why)
	}
	n.modeRefuses = true
	if why := r.excludeReason(n, "m", 1); !strings.Contains(why, "mode") {
		t.Error("the node is still offered")
	}
}

// Every node refuses the request itself: a 400 that says so, not a 502, and the node is not blamed for it.
func TestRefusedRequestIsA400(t *testing.T) {
	ae := setupAttach(t, nil)
	n := newFakeNode(t, ae)
	n.onRun = func(Map) []Map {
		return []Map{{"type": "error", "error": Map{"code": "invalid_argument", "message": "<b>secret</b>"}}}
	}
	n.attach(enroll)
	n.run()
	defer func() { close(n.stop); <-n.done }()
	key := ae.userKey(-1)
	for _, stream := range []bool{false, true} {
		r := ae.call("POST", "/v1/chat/completions", key, chat("hi", Map{"stream": stream}))
		if r.status != 400 || errCode(r) != "unsupported_request" || strings.Contains(r.text, "secret") {
			t.Fatalf("stream %v: %d %s", stream, r.status, r.text)
		}
	}
	ae.gw.Reg.mu.Lock()
	defer ae.gw.Reg.mu.Unlock()
	for _, x := range ae.gw.Reg.Nodes {
		if x.Failures != 0 {
			t.Errorf("the node was blamed: %d", x.Failures)
		}
	}
}

func TestUnknownModelIs404OnlyWhenNodesAreOnline(t *testing.T) {
	e, _ := withLog(t, nil)
	k := e.userKey(-1)
	ask := func() resp {
		return e.call("POST", "/v1/chat/completions", k, chat("hi", Map{"model": "no-such:1b"}))
	}
	eq(t, ask().status, 503, "no node yet: it may still come")
	e.addNode("a", 24, nil)
	r := ask()
	eq(t, r.status, 404, r.text)
	eq(t, errCode(r), "model_not_found", "code")
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 200, "a known model")
	e.gw.Cfg.ModelVRAMGB = map[string]float64{"no-such:1b": 1}
	eq(t, ask().status, 503, "a model the operator sized is expected")
}

func TestNativeModelNamesItsEngine(t *testing.T) {
	e, _ := withLog(t, nil)
	n := &Node{Name: "n", ModelEngine: "ollama"}
	for model, want := range map[string]string{"nexus/m": "nexus-native", "m": "ollama"} {
		j := &job{ID: "j", Model: model}
		e.gw.served(j, &NodeLease{n: n})
		if got := e.gw.jobEngine(j); got != want {
			t.Errorf("%s: %q, want %q", model, got, want)
		}
	}
}

func TestIssuerKeyReadsTheModelListOnly(t *testing.T) {
	e, _ := withLog(t, nil)
	_, k, err := e.gw.Keys.Create("web", roleKeyIssuer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, e.call("GET", "/v1/models", k, nil).status, 200, "model list")
	for _, p := range []string{"/v1/usage", "/v1/admin/usage", "/v1/models/m", "/v1/status"} {
		eq(t, e.call("GET", p, k, nil).status, 403, p)
	}
	eq(t, e.call("POST", "/v1/chat/completions", k, chat("hi", nil)).status, 403, "chat")
}

// With Redis stopped nobody can say whether a key is good: 503, and no address is locked out for asking.
func TestStoppedRedisIsNotAWrongKey(t *testing.T) {
	mr := miniredis.RunT(t)
	e, _ := withLog(t, func(c *Config) { c.RedisURL = "redis://" + mr.Addr() + "/0"; c.RedisPrefix = "p2p"; c.AuthFailLimit = 3 })
	k := e.userKey(-1)
	eq(t, e.call("GET", "/v1/models", k, nil).status, 200, "with Redis")
	eq(t, e.call("GET", "/v1/models", "wrong", nil).status, 401, "a wrong key")
	mr.SetError("LOADING")
	for range 6 {
		r := e.call("GET", "/v1/models", k, nil)
		if r.status != 503 || errCode(r) != "unavailable" {
			t.Fatalf("%d %s", r.status, r.text)
		}
	}
	mr.SetError("")
	eq(t, e.call("GET", "/v1/models", k, nil).status, 200, "back again, not locked out")
}

func TestApprovalWaitsAtMostHalfTheRun(t *testing.T) {
	for run, want := range map[int]int{600: 300, 3600: 600, 1200: 600, 60: 30, 10: 10} {
		if got := defaultApprovalS(run); got != want {
			t.Errorf("a run of %d s: %d, want %d", run, got, want)
		}
	}
}

func TestUnreadSettingsAreNamed(t *testing.T) {
	asked := map[string]bool{}
	if _, err := parseEnv(func(k string) string { asked[k] = true; return "" }); err != nil {
		t.Fatal(err)
	}
	got := unreadSettings([]string{"GATEWAY_LISTEN=x", "GATEWAY_LISTNE=s3cret", "GATEWAY_EMPTY=", "PATH=x", "GATEWAY_bad\nname=x",
		"GATEWAY_COMPRESS_ZSTD=on", "GATEWAY_BENCH=on"}, asked)
	if len(got) != 1 || got[0] != "GATEWAY_LISTNE" {
		t.Fatalf("named %q", got)
	}
	for k := range configSchemaByKey { // a setting of the wizard is never called unknown
		if u := unreadSettings([]string{"GATEWAY_" + k + "=x"}, nil); len(u) != 0 {
			t.Errorf("%v", u)
		}
	}
}

// A slot update opens the node again before its next heartbeat; a malformed one changes nothing.
func TestSlotUpdateOpensTheNode(t *testing.T) {
	ae := setupAttach(t, nil)
	n := newFakeNode(t, ae)
	n.attach(enroll)
	beat := Map{"available_slots": 0, "queued": 0, "standby": false, "loaded": []Map{{"name": "m", "digest": strings.Repeat("a", 64)}}}
	if st, _ := n.post("/v1/node/heartbeat", n.token, Map{"status": beat}); st != 200 {
		t.Fatal(st)
	}
	open := func() bool { return len(ae.gw.Reg.Candidates("m", 1, TrustPublic)) == 1 }
	if open() {
		t.Fatal("a full node is offered")
	}
	for _, bad := range []Map{{}, {"available_slots": "1"}, {"available_slots": -1}} {
		if st, _ := n.post("/v1/node/events", n.token, Map{"slot_update": bad}); st != 200 || open() {
			t.Fatalf("%v: status %d, open %v", bad, st, open())
		}
	}
	if st, _ := n.post("/v1/node/events", "wrong", Map{"slot_update": Map{"available_slots": 1}}); st != 401 || open() {
		t.Fatal("a slot update without a session was taken")
	}
	if st, _ := n.post("/v1/node/events", n.token, Map{"slot_update": Map{"available_slots": 1, "queued": 0, "standby": false}}); st != 200 || !open() {
		t.Fatal("the node is still closed")
	}
}
