// Tests for the recorded-capture replica (B5, 2026-12-12; docs/features/recorded-capture-replica.md).
//
// Security exercised: credentials in the HAR never reach memory or the wire (CWE-522, CWE-532); third-party sites
// are not replayed (CWE-346); header injection is dropped (CWE-113); hostile URLs and bodies are refused (CWE-20);
// limits hold (CWE-400); the replica binds loopback only (CWE-1327); summaries carry no query values (CWE-200).
package labreplica

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type hdr struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// entry builds one HAR entry as a generic map so tests can also put in fields the loader must ignore.
func entry(method, url string, status int, mime, text, enc string, resp []hdr, reqHeaders []hdr, post string) map[string]any {
	req := map[string]any{"method": method, "url": url, "headers": reqHeaders,
		"cookies": []map[string]string{{"name": "session", "value": "REQ-COOKIE-SECRET"}}}
	if post != "" {
		req["postData"] = map[string]string{"mimeType": "application/json", "text": post}
	}
	content := map[string]any{"mimeType": mime, "text": text}
	if enc != "" {
		content["encoding"] = enc
	}
	return map[string]any{"request": req, "response": map[string]any{"status": status, "headers": resp, "content": content}}
}

func harBytes(t testing.TB, entries ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var png1 = []byte{0x89, 'P', 'N', 'G', 0, 1, 2, 3}

func sample(t testing.TB) []byte {
	auth := []hdr{{"Authorization", "Bearer REQ-AUTH-SECRET"}, {"Cookie", "session=REQ-COOKIE-SECRET"}}
	return harBytes(t,
		entry("GET", "https://app.example:8443/?b=2&a=1", 200, "text/html", "<h1>home</h1>", "",
			[]hdr{{"Content-Type", "text/html; charset=utf-8"}, {"Content-Security-Policy", "default-src 'self'"},
				{"Set-Cookie", "session=RESP-COOKIE-SECRET; Path=/; HttpOnly; Secure; SameSite=Lax"},
				{"X-Internal-Trace", "drop-me"}, {"X-Frame-Options", "DENY\r\nX-Injected: 1"}, {":status", "200"}},
			auth, ""),
		entry("GET", "https://cdn.other.example/lib.js", 200, "text/javascript", "evil()", "", nil, nil, ""),
		entry("GET", "data:text/plain,hi", 200, "text/plain", "hi", "", nil, nil, ""),
		entry("GET", "https://app.example:8443/blocked", 0, "", "", "", nil, nil, ""),
		entry("GET", "https://app.example:8443/logo.png", 200, "image/png", base64.StdEncoding.EncodeToString(png1), "base64",
			[]hdr{{"content-type", "image/png"}}, nil, ""),
		entry("GET", "https://app.example:8443/broken.png", 200, "image/png", "!!!not base64", "base64", nil, nil, ""),
		entry("GET", "https://app.example:8443/out", 302, "", "", "",
			[]hdr{{"Location", "https://evil.example/phish"}}, nil, ""),
		entry("GET", "https://app.example:8443/login", 302, "", "", "",
			[]hdr{{"Location", "https://app.example:8443/home?x=1"}}, nil, ""),
		entry("GET", "https://app.example:8443/items", 200, "application/json", `[]`, "",
			[]hdr{{"Content-Type", "application/json"}}, nil, ""),
		entry("POST", "https://app.example:8443/items", 201, "application/json", `{"id":1}`, "",
			[]hdr{{"Content-Type", "application/json"}}, auth, `{"name":"a"}`),
		entry("GET", "https://app.example:8443/items", 200, "application/json", `[{"id":1}]`, "",
			[]hdr{{"Content-Type", "application/json"}}, nil, ""),
		entry("GET", "https://user:pw@app.example:8443/userinfo", 200, "text/plain", "x", "", nil, nil, ""),
	)
}

func load(t *testing.T, b []byte, o Options) *Capture {
	t.Helper()
	c, err := Load(bytes.NewReader(b), o)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestLoadKeepsOriginDropsTheRestAndRedacts(t *testing.T) {
	c := load(t, sample(t), Options{})
	if len(c.Origins) != 1 || c.Origins[0] != "app.example:8443" {
		t.Fatalf("origin = %v, want the first HTML page's host", c.Origins)
	}
	// home, logo.png, out (Location dropped, entry kept), login, items x3 = 7
	if len(c.Entries) != 7 {
		t.Fatalf("kept %d entries, want 7: %+v", len(c.Entries), c.Dropped)
	}
	for _, want := range []string{"another site (not a chosen origin)", "not an http or https URL", "no usable response status",
		"body could not be decoded or is over the limit"} {
		if c.Dropped[want] == 0 {
			t.Errorf("dropped[%q] = 0; dropped = %v", want, c.Dropped)
		}
	}
	// SECURITY: no credential from the HAR survives anywhere in the capture (CWE-522).
	dump := fmt.Sprintf("%+v", c)
	for _, secret := range []string{"REQ-AUTH-SECRET", "REQ-COOKIE-SECRET", "RESP-COOKIE-SECRET", "drop-me", "X-Injected", ":status", "evil()"} {
		if strings.Contains(dump, secret) {
			t.Errorf("capture still holds %q", secret)
		}
	}
	if c.CookiesRedacted != 1 {
		t.Errorf("cookies redacted = %d, want 1", c.CookiesRedacted)
	}
	home := c.Entries[0]
	if home.Query != "a=1&b=2" {
		t.Errorf("query not normalised: %q", home.Query)
	}
	var cookie, csp string
	for _, h := range home.Response.Headers {
		switch h.Name {
		case "Set-Cookie":
			cookie = h.Value
		case "Content-Security-Policy":
			csp = h.Value
		case "X-Frame-Options":
			t.Errorf("header with CR/LF kept: %q", h.Value)
		}
	}
	if cookie != "session=REDACTED; Path=/; HttpOnly; Secure; SameSite=Lax" {
		t.Errorf("cookie = %q", cookie)
	}
	if csp != "default-src 'self'" {
		t.Errorf("CSP = %q", csp)
	}
}

func TestLoadLimitsAndBadInput(t *testing.T) {
	big := sample(t)
	if _, err := Load(bytes.NewReader(big), Options{MaxBytes: int64(len(big) - 1)}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over MaxBytes: err = %v", err)
	}
	if c := load(t, big, Options{MaxEntries: 2}); len(c.Entries) != 2 || c.Dropped["over the entry limit"] == 0 {
		t.Errorf("MaxEntries not applied: %d entries, %v", len(c.Entries), c.Dropped)
	}
	if c := load(t, big, Options{MaxBody: 4}); c.Dropped["body could not be decoded or is over the limit"] < 3 {
		t.Errorf("MaxBody not applied: %v", c.Dropped)
	}
	for _, bad := range [][]string{{"http://app.example"}, {"app.example/path"}, {"user@app.example"}, {"app example"},
		{"a", "b", "c", "d", "e", "f", "g", "h", "i"}} {
		if _, err := Load(bytes.NewReader(big), Options{Origins: bad}); err == nil {
			t.Errorf("origins %q accepted", bad)
		}
	}
	for _, raw := range []string{"", "not json", `{"log":{"entries":[]}}`, `[1,2]`} {
		if _, err := Load(strings.NewReader(raw), Options{}); err == nil {
			t.Errorf("Load(%q) accepted", raw)
		}
	}
	// A chosen origin that has nothing recorded is an error, not an empty replica.
	if _, err := Load(bytes.NewReader(big), Options{Origins: []string{"nothing.example"}}); err == nil {
		t.Error("origin with no entries accepted")
	}
	// Errors carry no capture content (CWE-209).
	_, err := Load(strings.NewReader(`{"log": "REQ-AUTH-SECRET"`), Options{})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error leaks content: %v", err)
	}
}

func TestLoadWithoutHTMLPicksTheMostFrequentHost(t *testing.T) {
	b := harBytes(t,
		entry("GET", "http://api.example/a", 200, "application/json", "1", "", nil, nil, ""),
		entry("GET", "http://other.example/x", 200, "application/json", "1", "", nil, nil, ""),
		entry("GET", "http://api.example/b", 200, "application/json", "2", "", nil, nil, ""))
	if c := load(t, b, Options{}); c.Origins[0] != "api.example" || len(c.Entries) != 2 {
		t.Fatalf("origins %v entries %d", c.Origins, len(c.Entries))
	}
}

// serve starts a replica on a free loopback port and returns its base URL.
func serve(t *testing.T, c *Capture) string {
	t.Helper()
	ln, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- New(c).Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("replica did not stop")
		}
	})
	return "http://" + ln.Addr().String()
}

func do(t *testing.T, method, url, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func TestReplayAnswersFromTheCaptureOnly(t *testing.T) {
	base := serve(t, load(t, sample(t), Options{}))

	res, body := do(t, "GET", base+"/?a=1&b=2", "") // recorded as ?b=2&a=1
	if res.StatusCode != 200 || body != "<h1>home</h1>" || res.Header.Get("X-P2P-Replica") != "1" {
		t.Fatalf("home: %d %q %v", res.StatusCode, body, res.Header)
	}
	if res.Header.Get("Content-Security-Policy") != "default-src 'self'" || !strings.Contains(res.Header.Get("Set-Cookie"), "session=REDACTED") {
		t.Errorf("headers: %v", res.Header)
	}
	if res.Header.Get("X-Internal-Trace") != "" || res.Header.Get("X-Injected") != "" {
		t.Errorf("non-allow-listed header replayed: %v", res.Header)
	}

	res, body = do(t, "GET", base+"/logo.png", "")
	if res.StatusCode != 200 || body != string(png1) {
		t.Errorf("png: %d %q", res.StatusCode, body)
	}
	res, body = do(t, "HEAD", base+"/logo.png", "")
	if res.StatusCode != 200 || body != "" {
		t.Errorf("HEAD: %d %q", res.StatusCode, body)
	}

	// Unknown paths, traversal probes and other methods get the fixed 404 (no echo).
	for _, p := range []string{"/nope", "/items/../admin", "/%2e%2e/etc/passwd", "/?a=1"} {
		res, body = do(t, "GET", base+p, "")
		if res.StatusCode != 404 || body != "not in the recorded capture\n" {
			t.Errorf("GET %s: %d %q", p, res.StatusCode, body)
		}
	}
	if res, _ = do(t, "DELETE", base+"/items", ""); res.StatusCode != 404 {
		t.Errorf("DELETE /items: %d", res.StatusCode)
	}

	// Redirects: same-origin absolute -> path; cross-origin Location dropped.
	res, _ = do(t, "GET", base+"/login", "")
	if res.StatusCode != 302 || res.Header.Get("Location") != "/home?x=1" {
		t.Errorf("login redirect: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = do(t, "GET", base+"/out", "")
	if res.StatusCode != 302 || res.Header.Get("Location") != "" {
		t.Errorf("cross-origin Location replayed: %q", res.Header.Get("Location"))
	}

	// Recorded sequence: GET /items answered [] then [{"id":1}], and the last answer repeats.
	for i, want := range []string{`[]`, `[{"id":1}]`, `[{"id":1}]`} {
		if _, body = do(t, "GET", base+"/items", ""); body != want {
			t.Errorf("GET /items #%d = %q, want %q", i, body, want)
		}
	}
	// POST matches by body hash first, and falls back to method + path for another body.
	if res, body = do(t, "POST", base+"/items", `{"name":"a"}`); res.StatusCode != 201 || body != `{"id":1}` {
		t.Errorf("POST exact: %d %q", res.StatusCode, body)
	}
	if res, _ = do(t, "POST", base+"/items", `{"name":"' OR 1=1 --"}`); res.StatusCode != 201 {
		t.Errorf("POST loose: %d", res.StatusCode)
	}
}

func TestListenIsLoopbackOnly(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", ":0", "10.0.0.1:80", "192.168.1.5:8080", "example.com:80", "127.0.0.1", "[::]:0", "169.254.1.1:80"} {
		if _, err := LoopbackAddr(bad); !errors.Is(err, ErrNotLoopback) {
			t.Errorf("LoopbackAddr(%q) = %v, want ErrNotLoopback", bad, err)
		}
	}
	for in, want := range map[string]string{"localhost:0": "127.0.0.1:0", "127.0.0.1:8080": "127.0.0.1:8080", "[::1]:0": "[::1]:0", "127.1.2.3:9": "127.1.2.3:9"} {
		if got, err := LoopbackAddr(in); err != nil || got != want {
			t.Errorf("LoopbackAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestSummaryHasNamesNotValues(t *testing.T) {
	b := harBytes(t,
		entry("GET", "https://app.example/search?q=VALUE-SECRET&page=2", 200, "text/html", "r", "",
			[]hdr{{"Content-Type", "text/html"}}, nil, ""),
		entry("GET", "https://app.example/search?q=other", 500, "text/html", "e", "", nil, nil, ""))
	s := New(load(t, b, Options{})).Summary()
	out, _ := json.Marshal(s)
	if strings.Contains(string(out), "VALUE-SECRET") {
		t.Fatalf("summary leaks a query value: %s", out)
	}
	if len(s.Endpoints) != 1 || s.Endpoints[0].Recorded != 2 || fmt.Sprint(s.Endpoints[0].Statuses) != "[200 500]" ||
		fmt.Sprint(s.Endpoints[0].QueryNames) != "[page q]" || s.Endpoints[0].ContentType != "text/html" {
		t.Fatalf("summary = %s", out)
	}
}

func TestCookieAndLocationHelpers(t *testing.T) {
	if _, ok := redactCookie("noequals"); ok {
		t.Error("cookie without = accepted")
	}
	if v, ok := redactCookie("id=abc"); !ok || v != "id=REDACTED" {
		t.Errorf("redactCookie = %q %v", v, ok)
	}
	for _, loc := range []string{"//evil.example/x", "javascript:alert(1)", "ftp://app.example/x"} {
		if _, ok := localLocation(loc, []string{"app.example"}); ok {
			t.Errorf("Location %q kept", loc)
		}
	}
	if v, ok := localLocation("/next", []string{"app.example"}); !ok || v != "/next" {
		t.Errorf("relative Location = %q %v", v, ok)
	}
	if canonical("x-content-type-options") != "X-Content-Type-Options" {
		t.Error("canonical")
	}
}

// FuzzLoad: any input either fails cleanly or yields a capture whose replayed headers are safe to write.
func FuzzLoad(f *testing.F) {
	f.Add(sample(f))
	f.Add([]byte(`{"log":{"entries":[{"request":{"method":"GET","url":"http://a/"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"a=b"}],"content":{"text":"x"}}}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Load(bytes.NewReader(b), Options{MaxBytes: 1 << 20})
		if err != nil {
			return
		}
		for _, o := range c.Origins {
			if NormaliseHost(o) != o {
				t.Fatalf("bad origin %q", o)
			}
		}
		for _, e := range c.Entries {
			if strings.ContainsAny(e.Path, "\r\n\x00") || !methodRe.MatchString(e.Method) {
				t.Fatalf("bad entry %q %q", e.Method, e.Path)
			}
			for _, h := range e.Response.Headers {
				if !replayHeaders[h.Name] || strings.ContainsAny(h.Value, "\r\n\x00") {
					t.Fatalf("unsafe header %q: %q", h.Name, h.Value)
				}
				if h.Name == "Set-Cookie" && !strings.Contains(h.Value, "=REDACTED") {
					t.Fatalf("cookie not redacted: %q", h.Value)
				}
			}
		}
		_ = New(c).Summary()
	})
}
