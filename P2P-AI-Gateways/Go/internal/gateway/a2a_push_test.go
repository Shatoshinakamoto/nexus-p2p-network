// a2a_push_test.go tests A2A push notifications (a2a_push.go, plan A2A-4b): off unless switched on with a host
// list, the address guard that keeps deliveries off internal networks (also after DNS), the URL and credential
// rules, object-level access, both bindings' config methods, and an end-to-end delivery to a local TLS webhook that
// carries the token and bearer credential and the same StreamResponse objects SubscribeToTask streams.
package gateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// a2aPushEnv is a2aEnv with push on for example.com (the name httptest's TLS certificate is issued for).
func a2aPushEnv(t *testing.T) *attachEnv {
	t.Helper()
	return a2aEnv(t, func(c *Config) {
		c.A2APush = true
		c.A2APushHosts = []string{"example.com", ".hooks.example.org"}
	})
}

// hookRecorder is a local TLS webhook; the gateway's push client is pointed at it for every host.
type hookRecorder struct {
	mu   sync.Mutex
	reqs []recordedHook
}

type recordedHook struct {
	path, token, auth, version string
	body                       map[string]any
}

func (h *hookRecorder) snapshot() []recordedHook {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]recordedHook{}, h.reqs...)
}

func startHook(t *testing.T, ae *attachEnv) *hookRecorder {
	t.Helper()
	rec := &hookRecorder{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, recordedHook{r.URL.Path, r.Header.Get("X-A2A-Notification-Token"),
			r.Header.Get("Authorization"), r.Header.Get("A2A-Version"), m})
		rec.mu.Unlock()
		w.WriteHeader(204)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	addr := srv.Listener.Addr().String()
	ae.gw.a2aPush.client = newA2APushClient(func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}, pool)
	return rec
}

func TestA2APushConfigChecks(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"no a2a", func(c *Config) { c.A2APush = true; c.A2APushHosts = []string{"example.com"} }, "needs GATEWAY_A2A"},
		{"no hosts", func(c *Config) { c.A2A = true; c.A2APush = true }, "needs GATEWAY_A2A_PUSH_HOSTS"},
		{"ip host", func(c *Config) { c.A2APushHosts = []string{"10.0.0.1"} }, "public host name"},
		{"local host", func(c *Config) { c.A2APushHosts = []string{"hook.internal"} }, "public host name"},
		{"wildcard", func(c *Config) { c.A2APushHosts = []string{"*"} }, "public host name"},
	} {
		c := DefaultConfig()
		tc.mod(&c)
		err := validA2APushConfig(&c)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	c := DefaultConfig()
	c.A2A, c.A2APush, c.A2APushHosts = true, true, []string{" Example.COM. ", "example.com", ".b.example.org"}
	if err := validA2APushConfig(&c); err != nil || strings.Join(c.A2APushHosts, ",") != ".b.example.org,example.com" {
		t.Fatalf("normalized: %v %v", err, c.A2APushHosts)
	}
}

// SECURITY: the dial-time guard (CWE-918, CWE-350).
func TestA2APushControl(t *testing.T) {
	allowed := func(s string) bool { return a2aPushControl("tcp", net.JoinHostPort(s, "443"), nil) == nil }
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "255.255.255.255", "224.0.0.1", "192.0.2.5", "198.18.0.1", "::1", "fe80::1", "fc00::1", "::",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "2001:db8::1", "2001::1"} {
		if allowed(s) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"93.184.215.14", "1.1.1.1", "2606:4700:4700::1111"} {
		if !allowed(s) {
			t.Errorf("%s refused", s)
		}
	}
	if a2aPushControl("tcp4", "93.184.215.14:8443", nil) == nil {
		t.Fatal("port other than 443 dialed")
	}
	// The production client refuses a loopback peer before any byte is sent.
	resp, err := newA2APushClient(nil, nil).Post("https://127.0.0.1/hook", "application/json", strings.NewReader("{}"))
	if err == nil {
		resp.Body.Close()
		t.Fatal("loopback reached")
	}
	if !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("loopback error: %v", err)
	}
}

func TestA2APushOffAnswersNotSupported(t *testing.T) {
	ae := a2aEnv(t, nil)
	newToolNode(t, ae, toolCaps(false)) // copiedProject needs a node that can hold the workspace
	owner, _, _ := copiedProject(t, ae)
	card := ae.call("GET", a2aCardPath, "", nil)
	if card.json["capabilities"].(map[string]any)["pushNotifications"] != false {
		t.Fatalf("card: %s", card.text)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "ListTaskPushNotificationConfigs", Map{"taskId": "x"})); c != a2aErrPushNotSupported {
		t.Fatalf("list off: %d", c)
	}
}

func TestA2APushConfigMethods(t *testing.T) {
	ae := a2aPushEnv(t)
	startHook(t, ae)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	args := Map{"path": "b.txt", "text": "beta"}
	newScript(f, callTools(toolCallOf("write_file", args)), func(Map) []Map { return answer("written") })
	card := ae.call("GET", a2aCardPath, "", nil)
	if card.json["capabilities"].(map[string]any)["pushNotifications"] != true {
		t.Fatalf("card: %s", card.text)
	}
	task := a2aRPCResult(t, a2aRPC(ae, owner, "SendMessage", a2aMsg(pid, "Write b.txt", "read_file", "write_file")))["task"].(map[string]any)
	id := task["id"].(string)
	if a2aTaskState(task) != "TASK_STATE_INPUT_REQUIRED" {
		t.Fatalf("state: %v", task)
	}
	good := Map{"taskId": id, "url": "https://example.com/hook", "token": "tok-1",
		"authentication": Map{"scheme": "Bearer", "credentials": "cred-1"}}
	// SECURITY: hostile webhook addresses and values are refused (CWE-918, CWE-319, CWE-113).
	for name, mut := range map[string]func(Map){
		"http":          func(m Map) { m["url"] = "http://example.com/hook" },
		"ip":            func(m Map) { m["url"] = "https://93.184.215.14/hook" },
		"loopback name": func(m Map) { m["url"] = "https://localhost/hook" },
		"unlisted":      func(m Map) { m["url"] = "https://evil.example.net/hook" },
		"lookalike":     func(m Map) { m["url"] = "https://notexample.com/hook" },
		"port":          func(m Map) { m["url"] = "https://example.com:8443/hook" },
		"userinfo":      func(m Map) { m["url"] = "https://u:p@example.com/hook" },
		"token crlf":    func(m Map) { m["token"] = "a\r\nX-Evil: 1" },
		"scheme":        func(m Map) { m["authentication"] = Map{"scheme": "Basic", "credentials": "x"} },
		"no creds":      func(m Map) { m["authentication"] = Map{"scheme": "Bearer"} },
		"unknown":       func(m Map) { m["extra"] = 1 },
		"tenant":        func(m Map) { m["tenant"] = "t" },
	} {
		m := Map{}
		for k, v := range good {
			m[k] = v
		}
		mut(m)
		if c := a2aRPCErrCode(a2aRPC(ae, owner, "CreateTaskPushNotificationConfig", m)); c != a2aErrInvalidParams {
			t.Errorf("%s: %d", name, c)
		}
	}
	// SECURITY: another key cannot add, list or read webhooks of the task (CWE-639).
	if c := a2aRPCErrCode(a2aRPC(ae, viewer, "CreateTaskPushNotificationConfig", good)); c != a2aErrTaskNotFound {
		t.Fatalf("viewer create: %d", c)
	}
	created := a2aRPCResult(t, a2aRPC(ae, owner, "CreateTaskPushNotificationConfig", good))
	cid, _ := created["id"].(string)
	// SECURITY: the token and the credential are never returned (CWE-522).
	if !strings.HasPrefix(cid, "push_") || created["token"] != nil || strings.Contains(a2aJSON(created), "cred-1") {
		t.Fatalf("created: %v", created)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, viewer, "ListTaskPushNotificationConfigs", Map{"taskId": id})); c != a2aErrTaskNotFound {
		t.Fatalf("viewer list: %d", c)
	}
	got := a2aRPCResult(t, a2aRPC(ae, owner, "GetTaskPushNotificationConfig", Map{"taskId": id, "id": cid}))
	if got["url"] != "https://example.com/hook" || strings.Contains(a2aJSON(got), "tok-1") {
		t.Fatalf("get: %v", got)
	}
	// Subdomain of a ".domain" entry is accepted; the per-task cap is 4.
	sub := Map{"taskId": id, "url": "https://a.hooks.example.org/x"}
	for i := 0; i < 3; i++ {
		a2aRPCResult(t, a2aRPC(ae, owner, "CreateTaskPushNotificationConfig", sub))
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "CreateTaskPushNotificationConfig", sub)); c != a2aErrInvalidParams {
		t.Fatalf("fifth config: %d", c)
	}
	list := a2aRPCResult(t, a2aRPC(ae, owner, "ListTaskPushNotificationConfigs", Map{"taskId": id}))
	if l, _ := list["configs"].([]any); len(l) != 4 {
		t.Fatalf("list: %v", list)
	}
	// HTTP+JSON binding: list, get, delete.
	h := []string{"A2A-Version", "1.0"}
	base := a2aRESTPrefix + "/tasks/" + id + "/pushNotificationConfigs"
	if r := ae.call("GET", base+"/"+cid, owner, nil, h...); r.status != 200 || r.json["id"] != cid {
		t.Fatalf("rest get: %d %s", r.status, r.text)
	}
	if r := ae.call("DELETE", base+"/"+cid, owner, nil, h...); r.status != 200 {
		t.Fatalf("rest delete: %d %s", r.status, r.text)
	}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "GetTaskPushNotificationConfig", Map{"taskId": id, "id": cid})); c != a2aErrTaskNotFound {
		t.Fatalf("get deleted: %d", c)
	}
	if r := ae.call("GET", base, owner, nil, h...); r.status != 200 || len(r.json["configs"].([]any)) != 3 {
		t.Fatalf("rest list: %d %s", r.status, r.text)
	}
	if r := ae.call("POST", base, owner, Map{"url": "https://example.com/two"}, h...); r.status != 200 || r.json["url"] != "https://example.com/two" {
		t.Fatalf("rest create: %d %s", r.status, r.text)
	}
	if r := ae.call("POST", base, owner, Map{"url": "https://example.com/three"}, h...); r.status == 200 {
		t.Fatalf("rest create over cap: %s", r.text)
	}
	// A config only comes with a new task in SendMessage.
	withPush := a2aMsg(pid, "x")
	withPush["message"].(Map)["taskId"] = id
	withPush["configuration"] = Map{"taskPushNotificationConfig": Map{"url": "https://example.com/hook"}}
	if c := a2aRPCErrCode(a2aRPC(ae, owner, "SendMessage", withPush)); c != a2aErrInvalidParams {
		t.Fatalf("push with existing task: %d", c)
	}
}

func TestA2APushDelivers(t *testing.T) {
	ae := a2aPushEnv(t)
	rec := startHook(t, ae)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f, callTools(toolCallOf("read_file", Map{"path": "a.txt"})))

	msg := a2aMsg(pid, "Summarize a.txt", "read_file")
	msg["configuration"] = Map{"returnImmediately": true, "taskPushNotificationConfig": Map{
		"url": "https://example.com/hook", "token": "tok-1", "authentication": Map{"scheme": "bearer", "credentials": "cred-1"}}}
	task := a2aRPCResult(t, a2aRPC(ae, owner, "SendMessage", msg))["task"].(map[string]any)
	id := task["id"].(string)

	deadline := time.Now().Add(10 * time.Second)
	var got []recordedHook
	for time.Now().Before(deadline) {
		got = rec.snapshot()
		if n := len(got); n > 0 && strings.Contains(a2aJSON(got[n-1].body), "TASK_STATE_COMPLETED") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	n := len(got)
	if n < 2 || !strings.Contains(a2aJSON(got[n-1].body), "TASK_STATE_COMPLETED") {
		t.Fatalf("deliveries: %+v", got)
	}
	last, art := got[n-1], got[n-2]
	if last.path != "/hook" || last.token != "tok-1" || last.auth != "Bearer cred-1" || last.version != "1.0" {
		t.Fatalf("headers: %+v", last)
	}
	su, _ := last.body["statusUpdate"].(map[string]any)
	if su["taskId"] != id {
		t.Fatalf("status update: %v", last.body)
	}
	if !strings.Contains(a2aJSON(art.body["artifactUpdate"]), `"text":"done"`) {
		t.Fatalf("artifact update: %v", art.body)
	}
	// The watcher ends with the task and forgets its configs.
	for time.Now().Before(deadline) {
		ae.gw.a2aPush.mu.Lock()
		left := ae.gw.a2aPush.total
		ae.gw.a2aPush.mu.Unlock()
		if left == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("configs kept after the task finished")
}
