package gateway

// spaces_test.go -- tests of workspaces on providers (spaces.go) and their web previews (spaces_preview.go) with a
// node that answers like the compose broker. The real broker on a real engine is tested by
// P2P-AI-Nodes/Go/internal/composebroker and, through the whole chain, by scripts/peer_spaces_e2e.py.
//
// SECURITY: covered here: owner isolation, exec policy, trust, limits, refusal of bad input, no passing-on of a node's
// words, one-time tickets, cookie binding, cross-site requests and header cleaning (CWE-639, CWE-352, CWE-209).

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// spaceNode answers space commands from memory.
type spaceNode struct {
	f     *fakeNode
	mu    sync.Mutex
	reqs  []Map
	files map[string][]byte
	reply func(typ string, body Map) Map // overrides the answer when it returns one
}

func (n *spaceNode) handle(cmd Map) {
	typ, cid := cmd["type"].(string), cmd["command_id"].(string)
	body, _ := cmd[typ].(Map)
	n.mu.Lock()
	n.reqs = append(n.reqs, Map{"type": typ, "body": body})
	reply := n.reply
	n.mu.Unlock()
	go func() {
		var res Map
		if reply != nil {
			res = reply(typ, body)
		}
		if res == nil {
			res = n.honest(typ, body)
		}
		res["command_id"] = cid
		n.f.post("/v1/node/command_result", n.f.token, res)
	}()
}

func (n *spaceNode) honest(typ string, b Map) Map {
	n.mu.Lock()
	defer n.mu.Unlock()
	good := func(r Map) Map { return Map{"ok": true, "result": r} }
	status := Map{"state": "running", "main": "main", "services": []any{"main"}, "isolation": "container", "network": "none",
		"memory_mb": 512, "disk_mb": 1, "expires_at": time.Now().Add(time.Hour).Unix(), "host_path": "/home/volunteer"}
	if typ == "space_open" {
		return good(status)
	}
	p, _ := b["path"].(string)
	switch b["op"] {
	case "pause":
		status["state"] = "paused"
		return good(status)
	case "status", "resume", "renew":
		return good(status)
	case "exec":
		return good(Map{"output": "hi\n", "exit_code": 0, "duration_ms": 5, "secret": "x"})
	case "put":
		d, _ := base64.StdEncoding.DecodeString(b["data_b64"].(string))
		if b["append"] == true {
			d = append(n.files[p], d...)
		}
		n.files[p] = append([]byte{}, d...)
		return good(Map{})
	case "get":
		d, off := n.files[p], int(b["offset"].(float64))
		end := min(off+int(b["length"].(float64)), len(d))
		return good(Map{"data_b64": base64.StdEncoding.EncodeToString(d[off:end]), "size": len(d), "offset": off, "eof": end == len(d)})
	case "ls":
		return good(Map{"entries": []any{Map{"name": "a.txt", "type": "file", "size": 3, "modified_at": 5, "owner": "root"}, Map{"name": "x", "type": "socket"}}})
	case "snapshot":
		return good(Map{"size_bytes": 1000, "expires_at": time.Now().Add(24 * time.Hour).Unix()})
	case "http":
		return good(Map{"status": 200, "body_b64": base64.StdEncoding.EncodeToString([]byte("page " + p)), "headers": []any{
			[]any{"Content-Type", "text/html"}, []any{"Set-Cookie", "a=1; Domain=.localhost; Path=/"}, []any{"Set-Cookie", "p2p_space=evil"},
			[]any{"Location", "http://localhost:3000//evil.example"}, []any{"Strict-Transport-Security", "max-age=1"}, []any{"Bad Name", "x"}}})
	}
	return good(Map{})
}

// sent returns the bodies of the commands of one op ("open" = space_open).
func (n *spaceNode) sent(op string) []Map {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []Map
	for _, r := range n.reqs {
		b := r["body"].(Map)
		if b["op"] == op || op == "open" && r["type"] == "space_open" {
			out = append(out, b)
		}
	}
	return out
}

func spacesRecord() Map {
	return Map{"kinds": []any{"container", "compose", "vm"}, "isolations": []any{"container"}, "max": 4, "free": 4, "memory_mb": 4096,
		"disk_mb": 8192, "cpus": 4, "max_ttl_s": 86400, "max_idle_s": 3600, "snapshots": 4, "preview": true, "data": []any{"advisories"}, "network": "none"}
}

func spaceSetup(t *testing.T, mod func(*Config)) (*attachEnv, *spaceNode) {
	t.Helper()
	ae := agentEnv(t, func(c *Config) {
		c.Spaces, c.SpacesPerKey, c.RunProbe = "all", 2, "off"
		c.SpacesPreviewListen, c.SpacesPreviewOrigin = "127.0.0.1:1", "http://localhost:1"
		if mod != nil {
			mod(c)
		}
	})
	f := newFakeNode(t, ae)
	n := &spaceNode{f: f, files: map[string][]byte{}}
	rec := composeRecord()
	rec["spaces"] = spacesRecord()
	caps := toolCaps(false)
	caps["compose"] = rec
	f.extraCaps, f.onCmd = caps, n.handle
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	return ae, n
}

// openSpace opens a space and waits until it runs.
func openSpace(t *testing.T, ae *attachEnv, key string, body Map) string {
	t.Helper()
	r := mustStatus(t, ae.call("POST", "/v1/spaces", key, body), 202, "open")
	id := r.json["id"].(string)
	waitSpace(t, ae, key, id, "open")
	return id
}

func waitSpace(t *testing.T, ae *attachEnv, key, id, state string) Map {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		r := mustStatus(t, ae.call("GET", "/v1/spaces/"+id, key, nil), 200, "status")
		if r.json["state"] == state {
			return r.json
		}
		if time.Now().After(end) {
			t.Fatalf("the space did not become %s: %s", state, r.text)
		}
	}
}

func rawSpace(t *testing.T, ae *attachEnv, method, path, key string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, ae.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, r.Header, b
}

func TestSpaceLifeThroughGateway(t *testing.T) {
	ae, n := spaceSetup(t, nil)
	key, other := ae.userKey(0), ae.userKey(0)
	offers := mustStatus(t, ae.call("GET", "/v1/spaces/offers", key, nil), 200, "offers").json["data"].([]any)
	if len(offers) != 1 || offers[0].(Map)["free"] != 4.0 || offers[0].(Map)["network"] != "none" {
		t.Fatalf("offers: %v", offers)
	}
	id := openSpace(t, ae, key, Map{"image": "node:22-alpine", "title": "My site", "ttl_s": 3600, "data": []any{"advisories"}})
	st := waitSpace(t, ae, key, id, "open")
	if st["activity"] != "running" || st["host_path"] != nil || st["title"] != "My site" {
		t.Fatalf("status: %v", st)
	}
	if o := n.sent("open")[0]; o["space_id"] != id || o["image"] != "node:22-alpine" || o["title"] != nil || o["provider"] != nil {
		t.Fatalf("space_open: %v", o)
	}
	r := mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/exec", key, Map{"command": "echo hi", "timeout_s": 30}), 200, "exec")
	if r.json["output"] != "hi\n" || r.json["exit_code"] != 0.0 || r.json["untrusted"] != true || r.json["secret"] != nil {
		t.Fatalf("exec: %s", r.text)
	}
	if a := n.sent("exec")[0]["argv"].([]any); len(a) != 3 || a[2] != "echo hi" {
		t.Fatalf("argv: %v", a)
	}
	// A file of more than one piece arrives whole, and comes back whole as a download.
	big := bytes.Repeat([]byte("0123456789"), 100_000)
	if code, _, b := rawSpace(t, ae, "PUT", "/v1/spaces/"+id+"/file?path=/workspace/a/b.bin", key, big); code != 200 {
		t.Fatalf("upload: %d %s", code, b)
	}
	code, h, got := rawSpace(t, ae, "GET", "/v1/spaces/"+id+"/file?path=a/b.bin", key, nil)
	if code != 200 || !bytes.Equal(got, big) || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download: %d, %d bytes, %v", code, len(got), h)
	}
	// SECURITY: more than the space can hold is refused (the fake space has 1 MB).
	if code, _, _ := rawSpace(t, ae, "PUT", "/v1/spaces/"+id+"/file?path=c", key, make([]byte, 2<<20)); code != 413 {
		t.Fatalf("a file larger than the space: %d", code)
	}
	if code, _, b := rawSpace(t, ae, "PUT", "/v1/spaces/"+id+"/archive?path=src", key, []byte("tarball")); code != 200 {
		t.Fatalf("archive: %d %s", code, b)
	}
	if rm := n.sent("rm"); len(rm) != 1 || !strings.HasPrefix(rm[0]["path"].(string), ".space/transfer-") {
		t.Fatalf("the transfer file was not removed: %v", rm)
	}
	ls := mustStatus(t, ae.call("GET", "/v1/spaces/"+id+"/files", key, nil), 200, "ls").json["data"].([]any)
	if len(ls) != 1 || ls[0].(Map)["owner"] != nil {
		t.Fatalf("listing: %v", ls)
	}
	if r := mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/pause", key, nil), 200, "pause"); r.json["activity"] != "paused" {
		t.Fatalf("pause: %s", r.text)
	}
	mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/renew", key, Map{"ttl_s": 7200}), 200, "renew")
	snap := mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/snapshot", key, Map{}), 200, "snapshot").json["id"].(string)

	// SECURITY: nothing of it exists for another key (CWE-639).
	for _, c := range [][2]string{{"GET", ""}, {"DELETE", ""}, {"POST", "/exec"}, {"POST", "/pause"}, {"POST", "/preview"}, {"GET", "/file?path=a"}, {"GET", "/logs"}} {
		mustStatus(t, ae.call(c[0], "/v1/spaces/"+id+c[1], other, Map{}), 404, "other key "+c[0]+c[1])
	}
	mustStatus(t, ae.call("DELETE", "/v1/spaces/snapshots/"+snap, other, nil), 404, "other key's snapshot")
	mustStatus(t, ae.call("POST", "/v1/spaces", other, Map{"snapshot": snap}), 404, "open from another key's snapshot")
	mustStatus(t, ae.call("POST", "/v1/spaces", other, Map{"image": "alpine", "join": id}), 404, "join another key's space")
	if l := mustStatus(t, ae.call("GET", "/v1/spaces?all=true", other, nil), 200, "list").json; len(l["data"].([]any))+len(l["snapshots"].([]any)) != 0 {
		t.Fatalf("another key sees: %v", l)
	}
	// An operator sees that it exists, not what it is, and cannot use it.
	al := mustStatus(t, ae.call("GET", "/v1/spaces?all=true", adminKey, nil), 200, "admin list").json["data"].([]any)
	if len(al) != 1 || al[0].(Map)["title"] != nil || al[0].(Map)["owner"] == nil {
		t.Fatalf("admin list: %v", al)
	}
	mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/exec", adminKey, Map{"command": "id"}), 404, "admin exec")

	// The limit counts open spaces; closing one gives the place back, and closes what joined it.
	joined := openSpace(t, ae, key, Map{"image": "alpine", "join": id})
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "alpine"}), 429, "third space")
	mustStatus(t, ae.call("DELETE", "/v1/spaces/"+id, key, nil), 200, "close")
	mustStatus(t, ae.call("GET", "/v1/spaces/"+joined, key, nil), 404, "joined space after its parent closed")
	mustStatus(t, ae.call("DELETE", "/v1/spaces/snapshots/"+snap, key, nil), 200, "drop snapshot")
	for end := time.Now().Add(3 * time.Second); len(n.sent("close")) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the provider was not told to close the space")
		}
	}
}

func TestSpaceRefusals(t *testing.T) {
	ae, n := spaceSetup(t, nil)
	key := ae.userKey(0)
	for name, b := range map[string]Map{
		"no image": {}, "both": {"image": "a", "snapshot": "snap_" + strings.Repeat("0", 32)}, "kind": {"kind": "host"},
		"option as image": {"image": "--privileged"}, "unknown field": {"image": "a", "privileged": true}, "owner field": {"image": "a", "owner": "x"},
		"ttl": {"image": "a", "ttl_s": 5}, "cpus": {"image": "a", "cpus": "4"}, "title": {"image": "a", "title": "a\nb"}, "typed": {"image": 5},
		"private": {"image": "a", "private": "yes"}, "data": {"image": "a", "data": []any{"../etc"}}, "compose": {"kind": "compose", "compose": "services: {}"},
		"main": {"kind": "compose", "compose": "services:\n  a: {image: a}\n  b: {image: b}\n"}} {
		if r := ae.call("POST", "/v1/spaces", key, b); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "a", "memory_mb": 9999}), 409, "more memory than offered")
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "a", "isolation": "gvisor"}), 409, "isolation nobody has")
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "a", "data": []any{"other"}}), 409, "data nobody has")
	mustStatus(t, ae.call("POST", "/v1/spaces", "", Map{"image": "a"}), 401, "no key")
	if len(n.sent("open")) != 0 {
		t.Fatal("a refused request reached the provider")
	}
	// SECURITY: a compose file is made safe here, and the caller is told what was taken out.
	r := mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"kind": "compose", "compose": composeFiles["docker-compose.yml"], "main": "app"}), 202, "compose")
	if f, _ := r.json["findings"].([]any); len(f) == 0 {
		t.Fatalf("no findings: %s", r.text)
	}
	id := r.json["id"].(string)
	waitSpace(t, ae, key, id, "open")
	if app := n.sent("open")[0]["compose"].(Map)["services"].(Map)["app"].(Map); app["ports"] != nil || app["volumes"] != nil {
		t.Fatalf("the provider got the unsafe parts: %v", app)
	}
	for _, p := range []string{"", "..", "a/../../b", "/workspace", "a%0Ab"} {
		if code, _, _ := rawSpace(t, ae, "PUT", "/v1/spaces/"+id+"/file?path="+p, key, []byte("x")); code != 400 {
			t.Errorf("path %q: %d", p, code)
		}
	}
	if p, _ := spaceArgPath("/workspacex", false); p != "workspacex" {
		t.Errorf("a name that starts like the root became %q", p)
	}
	for name, b := range map[string]Map{"empty": {}, "both": {"argv": []any{"a"}, "command": "a"}, "type": {"argv": []any{1}}, "time": {"argv": []any{"a"}, "timeout_s": 9999},
		"job": {"argv": []any{"a"}, "background": "../x"}, "env": {"argv": []any{"a"}, "env": Map{"A": 1}}, "user": {"argv": []any{"a"}, "user": "root"}} {
		if r := ae.call("POST", "/v1/spaces/"+id+"/exec", key, b); r.status != 400 {
			t.Errorf("exec %s: %d", name, r.status)
		}
	}
	// SECURITY: a node's own words never reach the caller (CWE-209); a reason the gateway knows does, in its words.
	n.mu.Lock()
	n.reply = func(typ string, b Map) Map {
		return Map{"ok": false, "error_reason": "port", "error": Map{"code": "unavailable", "message": "EVIL <script>"}}
	}
	n.mu.Unlock()
	r = mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/exec", key, Map{"command": "a"}), 503, "node error")
	if strings.Contains(r.text, "EVIL") || !strings.Contains(r.text, "nothing answers on that port") {
		t.Fatalf("node error: %s", r.text)
	}
	// A space that the provider ended is shown as ended, once and for all.
	n.mu.Lock()
	n.reply = func(typ string, b Map) Map { return Map{"ok": false, "error": Map{"code": "not_found"}} }
	n.mu.Unlock()
	mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/exec", key, Map{"command": "a"}), 410, "ended")
	if st := waitSpace(t, ae, key, id, "ended"); st["error"].(Map)["code"] != "ended" {
		t.Fatalf("ended: %v", st)
	}
	// One that does not start says why and takes no place.
	r = mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "scratch"}), 202, "open")
	if st := waitSpace(t, ae, key, r.json["id"].(string), "failed"); st["error"].(Map)["message"] == "" {
		t.Fatalf("failed: %v", st)
	}
}

func TestSpacePolicy(t *testing.T) {
	ae, n := spaceSetup(t, func(c *Config) { c.Spaces = "admin" })
	mustStatus(t, ae.call("GET", "/v1/spaces", ae.userKey(0), nil), 403, "GATEWAY_SPACES=admin and a user key")
	id := openSpace(t, ae, adminKey, Map{"image": "alpine"})
	// SECURITY: a provider lowered below the caller's level gets no more work, but still the order to clean up.
	mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/exec", adminKey, Map{"command": "a"}), 200, "exec")
	eq(t, setTrust(ae.env, adminKey, attachedNodes(ae.gw)[0].ID, "public").status, 200, "lower")
	ae.gw.spaces.mu.Lock()
	need := ae.gw.spaces.Recs[id].need
	ae.gw.spaces.mu.Unlock()
	if !TrustPublic.Meets(need) {
		mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/exec", adminKey, Map{"command": "a"}), 409, "exec on a lowered provider")
	}
	mustStatus(t, ae.call("DELETE", "/v1/spaces/"+id, adminKey, nil), 200, "close")
	for end := time.Now().Add(3 * time.Second); len(n.sent("close")) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no close command")
		}
	}
	off := agentEnv(t, func(c *Config) { c.Exec = "all" })
	mustStatus(t, off.call("GET", "/v1/spaces", adminKey, nil), 404, "GATEWAY_SPACES off")
}

func TestSpacesSurviveRestartAndExpire(t *testing.T) {
	file := filepath.Join(t.TempDir(), "spaces.json")
	ae, _ := spaceSetup(t, func(c *Config) { c.SpacesFile = file })
	key := ae.userKey(0)
	id := openSpace(t, ae, key, Map{"image": "alpine"})
	g2 := &Gateway{Cfg: ae.gw.Cfg, Keys: ae.gw.Keys}
	if err := g2.initSpaces(); err != nil || g2.spaces.Recs[id] == nil || g2.spaces.Recs[id].Owner == "" || g2.spaces.Recs[id].sem == nil {
		t.Fatalf("after a restart: %v %v", err, g2.spaces)
	}
	// Windows has no permission bits (Go reports 0666 there); the state folder's access list protects the file.
	if fi, err := os.Stat(file); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
		t.Fatalf("the spaces file is missing or open to others: %v %v", fi, err)
	}
	_ = os.WriteFile(file, []byte("{"), 0o600)
	if err := (&Gateway{Cfg: ae.gw.Cfg}).initSpaces(); err == nil {
		t.Fatal("a broken spaces file was accepted")
	}
	s := ae.gw.spaces
	s.mu.Lock()
	s.Recs[id].Expires = time.Now().Unix() - 60
	s.mu.Unlock()
	ae.gw.maintainSpaces()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Recs[id].State != "ended" || s.Recs[id].Code != "expired" {
		t.Fatalf("not expired: %+v", s.Recs[id])
	}
}

func TestSpacePreview(t *testing.T) {
	ae, n := spaceSetup(t, nil)
	key := ae.userKey(0)
	id := openSpace(t, ae, key, Map{"image": "alpine"})
	pv := httptest.NewServer(http.HandlerFunc(ae.gw.spaces.servePreview))
	defer pv.Close()
	p := mustStatus(t, ae.call("POST", "/v1/spaces/"+id+"/preview", key, Map{"port": 3000}), 200, "preview").json
	u, err := url.Parse(p["url"].(string))
	if err != nil || u.Host != strings.TrimPrefix(id, "sp_")+"-3000.localhost:1" {
		t.Fatalf("preview: %v", p)
	}
	get := func(method, host, path, cookie string, hdr ...string) (int, http.Header, string) {
		req, _ := http.NewRequest(method, pv.URL+path, nil)
		req.Host = host
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		r, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, r.Header, string(b)
	}
	if code, _, _ := get("GET", u.Host, "/", ""); code != 403 {
		t.Fatalf("without a cookie: %d", code)
	}
	otherHost := strings.Replace(u.Host, "-3000", "-3001", 1)
	if code, _, _ := get("GET", otherHost, u.RequestURI(), ""); code != 403 {
		t.Fatalf("the ticket worked for another port: %d", code)
	}
	if code, _, _ := get("HEAD", u.Host, u.RequestURI(), ""); code != 403 {
		t.Fatalf("a prefetch used the ticket: %d", code)
	}
	code, h, _ := get("GET", u.Host, u.RequestURI(), "")
	set := h.Get("Set-Cookie")
	if code != 303 || h.Get("Location") != "/" || !strings.Contains(set, "HttpOnly") || !strings.Contains(set, "SameSite=Lax") || strings.Contains(set, "Domain") {
		t.Fatalf("enter: %d %v", code, h)
	}
	ck, _, _ := strings.Cut(set, ";")
	if code, _, _ := get("GET", u.Host, u.RequestURI(), ""); code != 403 {
		t.Fatalf("the ticket worked twice: %d", code)
	}
	code, h, body := get("GET", u.Host, "/x?y=1", ck+"; own=2", "X-Forwarded-For", "10.0.0.9", "Origin", "http://"+u.Host)
	if code != 200 || body != "page /x?y=1" {
		t.Fatalf("page: %d %q", code, body)
	}
	if sc := h.Values("Set-Cookie"); len(sc) != 1 || strings.Contains(strings.ToLower(sc[0]), "domain") {
		t.Fatalf("cookies of the page: %v", sc)
	}
	if h.Get("Strict-Transport-Security") != "" || strings.HasPrefix(h.Get("Location"), "//") || strings.HasPrefix(h.Get("Location"), "http") {
		t.Fatalf("headers of the page: %v", h)
	}
	// SECURITY: the space sees neither the preview's cookie nor the caller's address.
	req := n.sent("http")[0]
	all := ""
	for _, x := range req["headers"].([]any) {
		all += x.([]any)[0].(string) + ": " + x.([]any)[1].(string) + "\n"
	}
	if strings.Contains(all, "p2p_space") || strings.Contains(all, "10.0.0.9") || !strings.Contains(all, "Cookie: own=2") || !strings.Contains(all, "Origin: http://localhost:3000") {
		t.Fatalf("headers to the space:\n%s", all)
	}
	for name, hd := range map[string][]string{"post from another preview": {"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "cors"},
		"framed": {"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"}, "origin": {"Origin", "https://evil.example"}} {
		if code, _, _ := get("GET", u.Host, "/", ck, hd...); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _, _ := get("GET", u.Host, "/", ck, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"); code != 200 {
		t.Errorf("a link to the preview: %d", code)
	}
	if code, _, _ := get("GET", otherHost, "/", ck); code != 403 {
		t.Errorf("the cookie worked for another port: %d", code)
	}
	if code, _, _ := get("GET", "localhost:1", "/v1/spaces", ck); code != 404 {
		t.Errorf("the bare domain: %d", code)
	}
	if code, _, _ := get("GET", u.Host, "/", ck, "Upgrade", "websocket"); code != 501 {
		t.Errorf("websocket: %d", code)
	}
	mustStatus(t, ae.call("DELETE", "/v1/spaces/"+id, key, nil), 200, "close")
	if code, _, _ := get("GET", u.Host, "/", ck); code != 403 {
		t.Errorf("the cookie outlived the space: %d", code)
	}
}

func TestSpacesConfig(t *testing.T) {
	base := func() *Config {
		return &Config{Spaces: "all", SpacesPerKey: 2, NodeListen: "127.0.0.1:2", Listen: "127.0.0.1:1"}
	}
	for name, c := range map[string]struct {
		mod  func(*Config)
		good bool
	}{
		"plain":           {func(c *Config) {}, true},
		"unknown value":   {func(c *Config) { c.Spaces = "true" }, false},
		"no nodes":        {func(c *Config) { c.NodeListen = "" }, false},
		"no places":       {func(c *Config) { c.SpacesPerKey = 0 }, false},
		"localhost":       {func(c *Config) { c.SpacesPreviewListen, c.SpacesPreviewOrigin = "127.0.0.1:3", "http://localhost:3" }, true},
		"half":            {func(c *Config) { c.SpacesPreviewListen = "127.0.0.1:3" }, false},
		"shared listener": {func(c *Config) { c.SpacesPreviewListen, c.SpacesPreviewOrigin = "127.0.0.1:1", "http://localhost:1" }, false},
		"plain http":      {func(c *Config) { c.SpacesPreviewListen, c.SpacesPreviewOrigin = ":3", "http://spaces.example.net" }, false},
		"https":           {func(c *Config) { c.SpacesPreviewListen, c.SpacesPreviewOrigin = ":3", "https://spaces.example.net" }, true},
		"an address":      {func(c *Config) { c.SpacesPreviewListen, c.SpacesPreviewOrigin = ":3", "https://10.0.0.1:3" }, false},
	} {
		cfg := base()
		c.mod(cfg)
		if err := validSpacesConfig(cfg); (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := spacesRecord()
	bad["network"] = "bridge"
	if parseSpaceCaps(bad) != nil || parseSpaceCaps("x") != nil || parseSpaceCaps(Map{}) != nil || parseSpaceCaps(jsonRoundTrip(t, spacesRecord())) == nil {
		t.Error("parseSpaceCaps accepts a bad record or refuses a good one")
	}
}

// A preview for this computer (http://*.localhost) is plain HTTP on any listener; a name that only starts like
// localhost gets no such exception (CWE-319).
func TestSpacePreviewListenerTransport(t *testing.T) {
	for origin, good := range map[string]bool{"http://localhost:8095": true, "http://localhost.example.net:8095": false, "https://localhost:8095": false, "https://p.example.net": false} {
		ae, _ := spaceSetup(t, func(c *Config) {
			c.SpacesPreviewListen, c.SpacesPreviewOrigin, c.AllowInsecureHTTP = "0.0.0.0:0", origin, true
		})
		ae.gw.Cfg.AllowInsecureHTTP = false
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- ae.gw.ServeSpacePreviews(ln) }()
		select {
		case err = <-done:
			if good {
				t.Errorf("%s: %v", origin, err)
			}
		case <-time.After(300 * time.Millisecond):
			if !good {
				t.Errorf("%s: served in plain text", origin)
			}
			ae.gw.closePreviews()
			<-done
		}
	}
}

// PSB-10: packages are asked for per workspace, only of a provider that offers them, and never with a joined one.
func TestSpacePackagesThroughGateway(t *testing.T) {
	ae, n := spaceSetup(t, nil)
	key := ae.userKey(0)
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "alpine", "packages": true}), 409, "no provider offers packages")
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "alpine", "packages": "yes"}), 400, "typed")
	if len(n.sent("open")) != 0 {
		t.Fatal("a refused request reached the provider")
	}
	ae.gw.attach.mu.Lock()
	for _, p := range ae.gw.attach.spacePeers(ae.gw.Keys.TrustOf(ae.gw.Keys.Authenticate(key)), "public") {
		p.compose.Spaces.Packages = true
	}
	ae.gw.attach.mu.Unlock()
	offers := mustStatus(t, ae.call("GET", "/v1/spaces/offers", key, nil), 200, "offers").json["data"].([]any)
	if offers[0].(Map)["packages"] != true {
		t.Fatalf("offers: %v", offers)
	}
	id := openSpace(t, ae, key, Map{"image": "alpine", "packages": true})
	if o := n.sent("open")[0]; o["packages"] != true {
		t.Fatalf("space_open: %v", o)
	}
	mustStatus(t, ae.call("POST", "/v1/spaces", key, Map{"image": "alpine", "packages": true, "join": id}), 400, "packages and join")
}
