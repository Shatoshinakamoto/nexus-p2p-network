package gateway

// remote_control_test.go — tests for SHP-N9 (remote_control.go): off by default, dual confirmation, deny by default,
// one-use rate-limited codes, CSRF, own key only, publish opt-in, revoke, key deletion and hostile input.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// remotePhoneT plays one browser: its cookie and CSRF token.
type remotePhoneT struct {
	e            *env
	cookie, csrf string
}

func (p *remotePhoneT) hdr(extra ...string) []string {
	csrf := p.csrf
	if csrf == "" {
		csrf = "1"
	}
	h := []string{"Origin", p.e.srv.URL, "Content-Type", "application/json", remoteCSRFHeader, csrf}
	if p.cookie != "" {
		h = append(h, "Cookie", remoteCookie+"="+p.cookie)
	}
	return append(h, extra...) // later headers win
}

func (p *remotePhoneT) post(action string, body Map, extra ...string) resp {
	r := p.e.call("POST", "/remote/api/"+action, "", body, p.hdr(extra...)...)
	if c := r.h.Get("Set-Cookie"); strings.HasPrefix(c, remoteCookie+"=") {
		p.cookie, _, _ = strings.Cut(strings.TrimPrefix(c, remoteCookie+"="), ";")
	}
	if s, ok := r.json["csrf"].(string); ok {
		p.csrf = s
	}
	return r
}

func (p *remotePhoneT) state() resp {
	return p.e.call("GET", "/remote/api/state", "", nil, "Cookie", remoteCookie+"="+p.cookie)
}

func remoteOpen(t *testing.T, e *env, key string) (id, code string) {
	t.Helper()
	r := mustStatus(t, e.call("POST", "/v1/remote/pairings", key, nil), 201, "pairing")
	return r.json["pairing_id"].(string), r.json["code"].(string)
}

// remotePair runs both halves of the dual approval.
func remotePair(t *testing.T, e *env, key string, publish bool) (*remotePhoneT, string) {
	t.Helper()
	id, code := remoteOpen(t, e, key)
	p := &remotePhoneT{e: e}
	r := mustStatus(t, p.post("claim", Map{"code": strings.ToLower(code), "device_name": "my phone"}), 200, "claim")
	check := r.json["check"].(string)
	mustStatus(t, p.post("confirm", Map{}), 200, "phone confirm")
	mustStatus(t, e.call("POST", "/v1/remote/pairings/"+id+"/confirm", key, Map{"check": check, "allow_publish": publish}), 200, "host confirm")
	return p, id
}

func remoteCfg(c *Config) { c.RemoteControl = true }

func TestRemoteControlOffByDefault(t *testing.T) {
	ae := agentEnv(t, nil)
	k := ae.userKey(-1)
	for _, c := range [][2]string{{"GET", "/remote"}, {"GET", "/remote/remote.js"}, {"POST", "/remote/api/claim"},
		{"POST", "/v1/remote/pairings"}, {"GET", "/v1/remote/devices"}} {
		if r := ae.call(c[0], c[1], k, Map{}); r.status != 404 {
			t.Fatalf("%v while off: %d %s", c, r.status, r.text)
		}
	}
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey, c.RemoteControl = adminKey, enroll, signKey, true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_REMOTE_CONTROL") {
		t.Fatalf("without agent runs: %v", err)
	}
}

func TestRemotePageHeadersAndTransport(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	for _, path := range []string{"/remote", "/remote/remote.js", "/remote/remote.css"} {
		r := mustStatus(t, ae.call("GET", path, "", nil), 200, path)
		if r.h.Get("Content-Security-Policy") != remoteCSP || r.h.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s headers: %v", path, r.h)
		}
	}
	if r := ae.call("GET", "/remote/../config", "", nil); r.status == 200 && strings.Contains(r.text, "package") {
		t.Fatal("path traversal")
	}
	page, _ := remoteAssets.ReadFile("assets/remote.html")
	js, _ := remoteAssets.ReadFile("assets/remote.js")
	if strings.Contains(string(js), "innerHTML") || strings.Contains(string(page), "<script>") || strings.Contains(string(page), "onclick") {
		t.Fatal("the page must not use inline script or HTML injection sinks (CWE-79)")
	}
	// Plain HTTP from another machine is refused; a forged forwarding header does not help.
	for _, remote := range []string{"192.0.2.9:5555", "[2001:db8::1]:5"} {
		req := httptest.NewRequest("GET", "/remote", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		ae.gw.Handler().ServeHTTP(w, req)
		if w.Code != 403 || w.Header().Get("Content-Security-Policy") != remoteCSP {
			t.Fatalf("%s over plain HTTP: %d %s", remote, w.Code, w.Body.String())
		}
	}
}

func TestRemotePairingNeedsBothSides(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	k, other := ae.userKey(-1), ae.userKey(-1)
	if r := ae.call("POST", "/v1/remote/pairings", "", nil); r.status != 401 {
		t.Fatalf("no key: %d", r.status)
	}
	id, code := remoteOpen(t, ae.env, k)
	confirm := "/v1/remote/pairings/" + id + "/confirm"
	if r := ae.call("POST", confirm, k, Map{"check": "000000"}); r.status != 409 || errCode(r) != "not_claimed" {
		t.Fatalf("confirm before a phone: %d %s", r.status, r.text)
	}
	p := &remotePhoneT{e: ae.env}
	r := mustStatus(t, p.post("claim", Map{"code": code}), 200, "claim")
	check := r.json["check"].(string)
	c := r.h.Get("Set-Cookie")
	for _, want := range []string{"HttpOnly", "Secure", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(c, want) {
			t.Fatalf("cookie %q lacks %s", c, want)
		}
	}
	// SECURITY: a used code is dead.
	if r := (&remotePhoneT{e: ae.env}).post("claim", Map{"code": code}); r.status != 401 {
		t.Fatalf("second claim: %d %s", r.status, r.text)
	}
	// SECURITY: the host API never shows the number or the code.
	l := mustStatus(t, ae.call("GET", "/v1/remote/pairings", k, nil), 200, "list")
	if strings.Contains(l.text, check) || strings.Contains(l.text, code) {
		t.Fatalf("list leaks: %s", l.text)
	}
	// Another key can neither see, confirm nor delete it (CWE-639).
	if r := ae.call("GET", "/v1/remote/pairings", other, nil); len(r.json["data"].([]any)) != 0 {
		t.Fatalf("other key sees: %s", r.text)
	}
	if r := ae.call("POST", confirm, other, Map{"check": check}); r.status != 404 {
		t.Fatalf("other key confirms: %d", r.status)
	}
	if r := ae.call("DELETE", "/v1/remote/pairings/"+id, other, nil); r.status != 404 {
		t.Fatalf("other key deletes: %d", r.status)
	}
	// Host alone is not enough.
	mustStatus(t, ae.call("POST", confirm, k, Map{"check": check}), 200, "host confirm")
	if s := p.state(); s.json["paired"] != false || s.json["runs"] != nil {
		t.Fatalf("paired by the host alone: %s", s.text)
	}
	if r := p.post("decide", Map{"run_id": "x", "approval_id": "y", "decision": "reject"}); r.status != 403 {
		t.Fatalf("decide while pending: %d %s", r.status, r.text)
	}
	mustStatus(t, p.post("confirm", Map{}), 200, "phone confirm")
	if s := p.state(); s.json["paired"] != true || s.json["allow_publish"] != false {
		t.Fatalf("state: %s", s.text)
	}
	d := mustStatus(t, ae.call("GET", "/v1/remote/devices", k, nil), 200, "devices")
	if len(d.json["data"].([]any)) != 1 || strings.Contains(d.text, p.cookie) {
		t.Fatalf("devices: %s", d.text)
	}
}

func TestRemoteCheckNumberTriesAndExpiry(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	k := ae.userKey(-1)
	id, code := remoteOpen(t, ae.env, k)
	p := &remotePhoneT{e: ae.env}
	check := mustStatus(t, p.post("claim", Map{"code": code}), 200, "claim").json["check"].(string)
	wrong := "000000"
	if check == wrong {
		wrong = "111111"
	}
	confirm := "/v1/remote/pairings/" + id + "/confirm"
	for _, body := range []Map{{"check": 5}, {"check": check, "allow_publish": "yes"}, {"check": check, "x": 1}} {
		mustStatus(t, ae.call("POST", confirm, k, body), 400, "bad confirm")
	}
	for i := 0; i < 3; i++ {
		mustStatus(t, ae.call("POST", confirm, k, Map{"check": wrong}), 409, "wrong number")
	}
	mustStatus(t, ae.call("POST", confirm, k, Map{"check": check}), 404, "dropped pairing")
	mustStatus(t, p.state(), 401, "phone of a dropped pairing")

	// An expired code does not pair.
	_, code = remoteOpen(t, ae.env, k)
	now := time.Now()
	ae.gw.remote.mu.Lock()
	ae.gw.remote.now = func() time.Time { return now.Add(remotePairingTTL + time.Second) }
	ae.gw.remote.mu.Unlock()
	mustStatus(t, (&remotePhoneT{e: ae.env}).post("claim", Map{"code": code}), 401, "expired code")
}

func TestRemoteCodeGuessingIsLimited(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	k := ae.userKey(-1)
	_, code := remoteOpen(t, ae.env, k)
	p := &remotePhoneT{e: ae.env}
	for i := 0; i < remoteMaxWrongPerAddr; i++ {
		bad := []string{"AAAA-AAAA", "' OR 1=1", strings.Repeat("A", 3000), "", "<script>"}[i%5]
		mustStatus(t, p.post("claim", Map{"code": bad}), 401, "wrong code")
	}
	// SECURITY: after the budget even the right code is refused from this address.
	if r := p.post("claim", Map{"code": code}); r.status != 429 {
		t.Fatalf("after guessing: %d %s", r.status, r.text)
	}
}

func TestRemoteCSRFAndHostileInput(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	k := ae.userKey(-1)
	_, code := remoteOpen(t, ae.env, k)
	anon := &remotePhoneT{e: ae.env}
	for name, h := range map[string][]string{
		"foreign origin": {"Origin", "https://evil.example"},
		"null origin":    {"Origin", "null"},
		"no origin":      {"Origin", ""},
		"form post":      {"Content-Type", "text/plain"},
		"no header":      {remoteCSRFHeader, ""},
	} {
		if r := anon.post("claim", Map{"code": code}, h...); r.status != 403 || errCode(r) != "csrf" {
			t.Fatalf("%s: %d %s", name, r.status, r.text)
		}
	}
	mustStatus(t, anon.post("claim", Map{"code": code, "device_name": "<img src=x>"}), 400, "hostile name")
	mustStatus(t, anon.post("claim", Map{"code": code, "admin": true}), 400, "unknown field")
	mustStatus(t, anon.post("claim", Map{"code": code, "device_name": strings.Repeat("a", 5000)}), 413, "big body")
	mustStatus(t, ae.call("GET", "/remote/api/claim", "", nil), 405, "GET claim")

	p, _ := remotePair(t, ae.env, k, false)
	if r := p.post("forget", Map{}, remoteCSRFHeader, strings.Repeat("0", 64)); r.status != 403 {
		t.Fatalf("wrong token: %d %s", r.status, r.text)
	}
	mustStatus(t, (&remotePhoneT{e: ae.env, cookie: strings.Repeat("a", 64)}).state(), 401, "forged cookie")
	// SECURITY: the cookie is not an API key.
	mustStatus(t, ae.call("GET", "/v1/agents/runs", "", nil, "Cookie", remoteCookie+"="+p.cookie), 401, "cookie as key")
	mustStatus(t, ae.call("GET", "/v1/remote/devices", "", nil, "Cookie", remoteCookie+"="+p.cookie), 401, "cookie on host API")
	mustStatus(t, p.post("forget", Map{}), 200, "forget")
}

func TestRemoteDecideFollowsScopeAndOwner(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "from-phone"})))
	p, _ := remotePair(t, ae.env, owner, false)
	stranger, _ := remotePair(t, ae.env, ae.userKey(-1), true)
	id := startRun(t, ae, owner, runBody(pid, "write_file"))
	a := pendingOf(t, ae, owner, id)

	st := mustStatus(t, p.state(), 200, "state")
	runs := st.json["runs"].([]any)
	seen := runs[0].(map[string]any)["approval"].(map[string]any)
	if seen["id"] != a["id"] || seen["may_approve"] != true {
		t.Fatalf("state: %s", st.text)
	}
	body := func() Map {
		return Map{"run_id": id, "approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}
	}
	// SECURITY: another key's phone sees nothing of this run and decides nothing (CWE-639).
	if s := stranger.state(); len(s.json["runs"].([]any)) != 0 {
		t.Fatalf("stranger sees: %s", s.text)
	}
	mustStatus(t, stranger.post("decide", body()), 404, "stranger decides")
	wrongDigest := body()
	wrongDigest["arguments_sha256"] = argsDigest(Map{"path": "c"})
	mustStatus(t, p.post("decide", wrongDigest), 409, "other arguments")
	extra := body()
	extra["extra"] = 1
	mustStatus(t, p.post("decide", extra), 400, "unknown field")
	if tn.count() != 0 {
		t.Fatalf("ran before a good decision: %d", tn.count())
	}
	mustStatus(t, p.post("decide", body()), 200, "approve")
	waitRun(t, ae, owner, id)
	if tn.count() != 1 {
		t.Fatalf("node calls: %d", tn.count())
	}
	mustStatus(t, p.post("decide", body()), 409, "second decision")
}

func TestRemoteMayApproveIsAnAllowList(t *testing.T) {
	no := remoteDevice{}
	if !remoteMayApprove(no, &agentApproval{Tool: "write_file"}) {
		t.Fatal("project file write should be allowed")
	}
	// SECURITY: connector, shared and unknown tools, and everything that executes or reaches out, need the opt-in.
	calls := []*agentApproval{{Tool: "github_create_pull_request", Connector: "github"}, {Tool: "peer_anything"},
		{Tool: "write_file", Connector: "x"}}
	for name, tool := range workspaceTools {
		if tool.Exec || tool.Net || !tool.Write {
			calls = append(calls, &agentApproval{Tool: name})
		}
	}
	for _, a := range calls {
		if remoteMayApprove(no, a) {
			t.Fatalf("allowed without opt-in: %s", a.Tool)
		}
		if !remoteMayApprove(remoteDevice{allowPublish: true}, a) {
			t.Fatalf("refused with opt-in: %s", a.Tool)
		}
	}
}

func TestRemoteConnectorCallNeedsOptInAndCanBeRejected(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "x"})))
	p, _ := remotePair(t, ae.env, owner, false)
	id := startRun(t, ae, owner, runBody(pid, "write_file"))
	a := pendingOf(t, ae, owner, id)
	// Make the held call look like a connector write (the shape awaitApproval gives it).
	ae.gw.agents.mu.Lock()
	ae.gw.agents.live[id].approval.Connector = "github"
	ae.gw.agents.mu.Unlock()
	body := Map{"run_id": id, "approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}
	if r := p.post("decide", body); r.status != 403 || errCode(r) != "outside_scope" {
		t.Fatalf("connector approve: %d %s", r.status, r.text)
	}
	body["decision"] = "reject"
	mustStatus(t, p.post("decide", body), 200, "reject is always allowed")
	waitRun(t, ae, owner, id)
}

func TestRemoteRevokeAndKeyDeletion(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	k := ae.userKey(-1)
	p, id := remotePair(t, ae.env, k, false)
	mustStatus(t, p.state(), 200, "paired")
	mustStatus(t, ae.call("DELETE", "/v1/remote/devices/"+id, k, nil), 200, "revoke")
	mustStatus(t, p.state(), 401, "revoked")
	mustStatus(t, p.post("decide", Map{}), 401, "revoked decide")

	created := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "gone"}).json
	key := created["key"].(string)
	p2, _ := remotePair(t, ae.env, key, false)
	k2 := ae.gw.Keys.Authenticate(key)
	if !ae.gw.Keys.Delete(k2.ID) {
		t.Fatal("delete key")
	}
	mustStatus(t, p2.state(), 401, "phone of a deleted key")
}

func TestRemoteLimits(t *testing.T) {
	ae := agentEnv(t, remoteCfg)
	k := ae.userKey(-1)
	for i := 0; i < remoteMaxPendingPerKey; i++ {
		remoteOpen(t, ae.env, k)
	}
	if r := ae.call("POST", "/v1/remote/pairings", k, nil); r.status != http.StatusTooManyRequests {
		t.Fatalf("pending cap: %d %s", r.status, r.text)
	}
}
