// File: accounts_test.go — tests of the universal account service (ADR-030 phase A1), including
// malicious inputs: open redirects, PKCE bypass, code reuse, CSRF, token forgery and tampering,
// refresh-token replay, brute force, XSS in reflected values and damaged or loose state files.
//
// The tests run the real HTTP handler on httptest (plain HTTP on loopback, allowed only for tests and
// development) with a small PBKDF2 iteration count so they stay fast; production always uses 600,000.
package accounts

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	testIterations = 1000
	os.Exit(m.Run())
}

const adminKey = "test-admin-key-0123456789abcdefghijkl"

type fixture struct {
	t    *testing.T
	srv  *httptest.Server
	h    *Server
	dir  string
	now  time.Time
	logs *strings.Builder
}

func newFixture(t *testing.T, mod func(*Config)) *fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	f := &fixture{t: t, dir: dir, now: time.Unix(1_800_000_000, 0), logs: &strings.Builder{}}
	cfg := Config{Listen: "127.0.0.1:0", Issuer: "http://accounts.test", DataDir: dir, AdminKeyFile: "x", AllowInsecureHTTP: true,
		MaxAccounts: 100, SessionDays: 30, AccessTTL: 5 * time.Minute, WebClients: map[string]string{"site": "https://site.example/cb"}}
	if mod != nil {
		mod(&cfg)
	}
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadOrCreateKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(cfg, st, k, slog.New(slog.NewJSONHandler(f.logs, nil)))
	svc.Now = func() time.Time { return f.now }
	f.h = NewServer(svc, adminKey)
	f.h.limits.now = func() time.Time { return f.now }
	f.h.signups.now = func() time.Time { return f.now }
	f.srv = httptest.NewServer(f.h)
	t.Cleanup(f.srv.Close)
	return f
}

func noRedirect() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (f *fixture) do(method, path, auth, ctype, body string) (*http.Response, string) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := noRedirect().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (f *fixture) createAccount(email string) (string, string) {
	f.t.Helper()
	resp, body := f.do("POST", "/v1/admin/accounts", adminKey, "application/json", `{"email":"`+email+`","name":"Test"}`)
	if resp.StatusCode != 201 {
		f.t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	var out struct {
		Account struct{ ID string } `json:"account"`
		OTP     string              `json:"one_time_password"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return out.Account.ID, out.OTP
}

const verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"

func challenge(v string) string {
	s := sha256.Sum256([]byte(v))
	return b64u.EncodeToString(s[:])
}

func authQuery(client, redirect string) url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"st-123"},
		"code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// signIn runs the browser part and returns the redirect Location (or the page on failure).
func (f *fixture) signIn(c *http.Client, q url.Values, email, pw, code string) (*http.Response, string) {
	f.t.Helper()
	resp, err := c.Get(f.srv.URL + "/authorize?" + q.Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := csrfRe.FindStringSubmatch(string(page))
	if m == nil {
		return resp, string(page)
	}
	form := url.Values{}
	for k, v := range q {
		form[k] = v
	}
	form.Set("csrf", m[1])
	form.Set("email", email)
	form.Set("password", pw)
	form.Set("device", "laptop")
	if code != "" {
		form.Set("code", code)
	}
	resp, err = c.PostForm(f.srv.URL+"/authorize", form)
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (f *fixture) tokenCall(form url.Values) (int, map[string]any) {
	f.t.Helper()
	resp, body := f.do("POST", "/token", "", "application/x-www-form-urlencoded", form.Encode())
	out := map[string]any{}
	_ = json.Unmarshal([]byte(body), &out)
	return resp.StatusCode, out
}

// fullSignIn returns refresh token and account-scoped access token.
func (f *fixture) fullSignIn(email, pw string) (string, string) {
	f.t.Helper()
	q := authQuery("p2p-ai-ide", "http://127.0.0.1:53111/cb")
	resp, body := f.signIn(noRedirect(), q, email, pw, "")
	if resp.StatusCode != 303 {
		f.t.Fatalf("sign-in: %d %s", resp.StatusCode, body)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	st, out := f.tokenCall(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {"p2p-ai-ide"},
		"redirect_uri": {"http://127.0.0.1:53111/cb"}, "code_verifier": {verifier}, "resource": {"http://accounts.test"}})
	if st != 200 {
		f.t.Fatalf("token: %d %v", st, out)
	}
	return out["refresh_token"].(string), out["access_token"].(string)
}

func TestConfig(t *testing.T) {
	env := map[string]string{"ACCOUNTS_DATA_DIR": "/d", "ACCOUNTS_ADMIN_KEY_FILE": "/k", "ACCOUNTS_ISSUER": "https://a.example"}
	get := func(k string) string { return env[k] }
	if _, err := ConfigFromEnv(get); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("no TLS must fail: %v", err)
	}
	env["ACCOUNTS_ALLOW_INSECURE_HTTP"] = "on"
	env["ACCOUNTS_LISTEN"] = "0.0.0.0:8095"
	if _, err := ConfigFromEnv(get); err == nil {
		t.Fatal("plain HTTP on a non-loopback address must fail")
	}
	env["ACCOUNTS_LISTEN"] = "127.0.0.1:8095"
	c, err := ConfigFromEnv(get)
	if err != nil || c.SignupOpen || c.MaxAccounts != 1000 || c.AccessTTL != 5*time.Minute {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	// Plain http only on a loopback IP literal with a port (a web app on this machine, INSECURE — DEV ONLY).
	for _, bad := range []string{"site=http://x.example/cb", "site=http://localhost:3000/cb", "site=http://127.0.0.1/cb", "site=http://10.0.0.5:3000/cb",
		"site=https://x.example/cb?a=1", "site=https://u@x.example/", "p2p-ai-ide=https://x.example/", "Bad=https://x.example/"} {
		env["ACCOUNTS_WEB_CLIENTS"] = bad
		if _, err := ConfigFromEnv(get); err == nil {
			t.Fatalf("web client %q must be refused", bad)
		}
	}
	for _, good := range []string{"site=http://127.0.0.1:3000/api/auth/account/callback", "site=http://[::1]:3000/cb", "site=https://x.example/cb"} {
		env["ACCOUNTS_WEB_CLIENTS"] = good
		if _, err := ConfigFromEnv(get); err != nil {
			t.Fatalf("web client %q must be accepted: %v", good, err)
		}
	}
	env["ACCOUNTS_WEB_CLIENTS"] = ""
	env["ACCOUNTS_MAX"] = "0"
	if _, err := ConfigFromEnv(get); err == nil {
		t.Fatal("ACCOUNTS_MAX=0 must fail")
	}
}

func TestPasswordRules(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil || !VerifyPassword("correct horse battery", h) || VerifyPassword("wrong horse battery", h) {
		t.Fatal("hash/verify")
	}
	for _, enc := range []string{"", "md5$x", "pbkdf2-sha256$1$AAAA$AAAA", "pbkdf2-sha256$99999999$AAAA$AAAA", "pbkdf2-sha256$1000$!!$AAAA"} {
		if VerifyPassword("x", enc) {
			t.Fatalf("malformed %q verified", enc)
		}
	}
	cases := map[string]string{"short": "at least 10", "1234567890": "too common", "alice@example.org": "email", "ALICE12345": ""}
	for pw, want := range cases {
		got := CheckPassword(pw, "alice@example.org")
		if want == "" && pw == "ALICE12345" {
			continue
		}
		if !strings.Contains(got, want) {
			t.Fatalf("%q: got %q want %q", pw, got, want)
		}
	}
	if CheckPassword(strings.Repeat("é", 129), "") == "" || CheckPassword("a good long passphrase", "") != "" {
		t.Fatal("length rules count characters")
	}
}

func TestTOTP(t *testing.T) {
	sec, _ := NewTOTPSecret()
	raw, _ := b32.DecodeString(sec)
	now := time.Unix(1_800_000_000, 0)
	code := totpCode(raw, now.Unix()/30)
	step := CheckTOTP(sec, code, 0, now)
	if step == 0 {
		t.Fatal("valid code refused")
	}
	if CheckTOTP(sec, code, step, now) != 0 {
		t.Fatal("replayed code accepted")
	}
	if CheckTOTP(sec, "12345a", 0, now) != 0 || CheckTOTP(sec, "1234567", 0, now) != 0 {
		t.Fatal("malformed code accepted")
	}
	// RFC 6238 appendix B vector (SHA-1, T=59 -> 94287082, last 6 digits 287082).
	if totpCode([]byte("12345678901234567890"), 59/30) != "287082" {
		t.Fatal("RFC 6238 vector")
	}
}

func TestTokens(t *testing.T) {
	k, err := LoadOrCreateKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	base := Claims{Iss: "https://a", Sub: "u_x", Aud: "gw-one", Iat: now.Unix(), Exp: now.Unix() + 300, Jti: "j", Scope: "chat", ClientID: "p2p-ai-ide"}
	tok, _ := k.Sign(base)
	if c, err := Verify(tok, k.PublicKeys(), "https://a", "gw-one", now); err != nil || c.Sub != "u_x" || !c.HasScope("chat") {
		t.Fatalf("valid token: %v", err)
	}
	if _, err := Verify(tok, k.PublicKeys(), "https://a", "gw-two", now); err == nil {
		t.Fatal("token used at another gateway")
	}
	if _, err := Verify(tok, k.PublicKeys(), "https://evil", "gw-one", now); err == nil {
		t.Fatal("wrong issuer")
	}
	if _, err := Verify(tok, k.PublicKeys(), "https://a", "gw-one", now.Add(301*time.Second)); err == nil {
		t.Fatal("expired token")
	}
	other, _ := LoadOrCreateKeys(t.TempDir())
	if _, err := Verify(tok, other.PublicKeys(), "https://a", "gw-one", now); err == nil {
		t.Fatal("unknown key")
	}
	parts := strings.Split(tok, ".")
	bad := []string{
		parts[0] + "." + b64u.EncodeToString([]byte(`{"iss":"https://a","sub":"admin","aud":"gw-one","exp":1900000000,"iat":1800000000,"jti":"j","scope":"chat","client_id":"x"}`)) + "." + parts[2],
		b64u.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt","kid":"`+k.KeyID+`"}`)) + "." + parts[1] + ".",
		parts[0] + "." + parts[1],
		strings.Repeat("a", MaxTokenBytes+1),
	}
	for i, b := range bad {
		if _, err := Verify(b, k.PublicKeys(), "https://a", "gw-one", now); err == nil {
			t.Fatalf("forged token %d accepted", i)
		}
	}
	for name, c := range map[string]Claims{
		"future iat":    {Iss: "https://a", Sub: "u", Aud: "gw-one", Iat: now.Unix() + 120, Exp: now.Unix() + 300, Jti: "j"},
		"long lifetime": {Iss: "https://a", Sub: "u", Aud: "gw-one", Iat: now.Unix(), Exp: now.Unix() + 3600, Jti: "j"},
		"unknown scope": {Iss: "https://a", Sub: "u", Aud: "gw-one", Iat: now.Unix(), Exp: now.Unix() + 300, Jti: "j", Scope: "admin"},
		"no subject":    {Iss: "https://a", Aud: "gw-one", Iat: now.Unix(), Exp: now.Unix() + 300, Jti: "j"},
	} {
		tk, _ := k.Sign(c)
		if _, err := Verify(tk, k.PublicKeys(), "https://a", "gw-one", now); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	a, b := k.PairwiseSubject("acct_1", "gw-one"), k.PairwiseSubject("acct_1", "gw-two")
	if a == b || a != k.PairwiseSubject("acct_1", "gw-one") || !strings.HasPrefix(a, "u_") {
		t.Fatal("pairwise subjects must differ per gateway and be stable")
	}
	if ValidAudience("GW", "x") || ValidAudience("-gw", "x") || ValidAudience("gw/../x", "x") || !ValidAudience("gw-one.example:1", "x") {
		t.Fatal("audience rules")
	}
}

func TestFullFlowAndRotation(t *testing.T) {
	f := newFixture(t, nil)
	id, otp := f.createAccount("Alice@Example.org")
	rt, at := f.fullSignIn("alice@example.org", otp)

	resp, body := f.do("GET", "/v1/me", at, "", "")
	if resp.StatusCode != 200 || !strings.Contains(body, `"must_change":true`) || !strings.Contains(body, id) {
		t.Fatalf("me: %d %s", resp.StatusCode, body)
	}
	// No gateway token until the one-time password is replaced.
	if st, out := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"p2p-ai-ide"}, "resource": {"gw-one"}}); st != 403 || out["error"] != "password_change_required" {
		t.Fatalf("one-time password opened a gateway: %d %v", st, out)
	}
	if resp, body := f.do("POST", "/v1/me/password", at, "application/json", `{"current":"`+otp+`","new":"alice picks a passphrase"}`); resp.StatusCode != 200 {
		t.Fatal(body)
	}
	// A gateway token: pairwise subject, verifies only for that gateway, and is refused by the
	// account API (wrong audience).
	st, out := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"p2p-ai-ide"}, "resource": {"gw-one"}, "scope": {"chat"}})
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, out)
	}
	gwTok, rt2 := out["access_token"].(string), out["refresh_token"].(string)
	c, err := Verify(gwTok, f.h.S.Keys.PublicKeys(), "http://accounts.test", "gw-one", f.now)
	if err != nil || c.Sub == id || c.Scope != "chat" || !strings.HasPrefix(c.Sid, "s_") { // PRC-B-39: pairwise sid, never the real session id
		t.Fatalf("gateway token: %+v %v", c, err)
	}
	if resp, _ := f.do("GET", "/v1/me", gwTok, "", ""); resp.StatusCode != 401 {
		t.Fatal("a gateway token must not open the account API")
	}
	// "account" scope never goes to a gateway.
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt2}, "client_id": {"p2p-ai-ide"}, "resource": {"gw-one"}, "scope": {"account"}}); st != 400 {
		t.Fatal("account scope at a gateway")
	}
	// A refused request does not rotate, so the app keeps a working refresh token. The default
	// scopes for a gateway leave "account" out.
	st, out = f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt2}, "client_id": {"p2p-ai-ide"}, "resource": {"gw-two"}})
	if st != 200 || strings.Contains(out["scope"].(string), "account") {
		t.Fatalf("refresh after a refused request: %d %v", st, out)
	}
	// Replay of the first, already rotated token ends the session.
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"p2p-ai-ide"}, "resource": {"gw-one"}}); st != 400 {
		t.Fatal("rotated token replay must fail")
	}
	if resp, _ := f.do("GET", "/v1/me", at, "", ""); resp.StatusCode != 401 {
		t.Fatal("after replay the session must be gone, and its account token with it")
	}
	if !strings.Contains(f.logs.String(), "refresh_reuse_detected") {
		t.Fatal("replay not audited")
	}
}

func TestReplayOfPreviousTokenKillsSession(t *testing.T) {
	f := newFixture(t, nil)
	_, otp := f.createAccount("bob@example.org")
	rt, _ := f.fullSignIn("bob@example.org", otp)
	st, out := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"p2p-ai-ide"}, "resource": {"http://accounts.test"}})
	if st != 200 {
		t.Fatal(out)
	}
	rt2 := out["refresh_token"].(string)
	// The thief replays the old token: refused and the whole session ends...
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"p2p-ai-ide"}, "resource": {"http://accounts.test"}}); st != 400 {
		t.Fatal("replay accepted")
	}
	// ...so the real app's new token stops working too.
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt2}, "client_id": {"p2p-ai-ide"}, "resource": {"http://accounts.test"}}); st != 400 {
		t.Fatal("session survived a replay")
	}
	if !strings.Contains(f.logs.String(), "refresh_reuse_detected") {
		t.Fatal("replay not audited")
	}
	// Another client cannot use a token issued to the IDE.
	rt3, _ := f.fullSignIn("bob@example.org", otp)
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt3}, "client_id": {"tandemforge"}, "resource": {"http://accounts.test"}}); st != 400 {
		t.Fatal("refresh token used by another client")
	}
}

func TestAuthorizeAttacks(t *testing.T) {
	f := newFixture(t, nil)
	_, otp := f.createAccount("carol@example.org")
	for name, q := range map[string]url.Values{
		"evil host":             authQuery("p2p-ai-ide", "http://evil.example:5000/cb"),
		"localhost":             authQuery("p2p-ai-ide", "http://localhost:5000/cb"),
		"https loopback":        authQuery("p2p-ai-ide", "https://127.0.0.1:5000/cb"),
		"no port":               authQuery("p2p-ai-ide", "http://127.0.0.1/cb"),
		"user info":             authQuery("p2p-ai-ide", "http://a@127.0.0.1:5000/cb"),
		"unknown client":        authQuery("nope", "http://127.0.0.1:5000/cb"),
		"9router, not loopback": authQuery("9router", "http://192.168.1.4:5000/cb"),
		"web mismatch":          authQuery("site", "https://site.example/cb2"),
	} {
		resp, body := f.signIn(noRedirect(), q, "carol@example.org", otp, "")
		if resp.StatusCode != 400 || resp.Header.Get("Location") != "" || !strings.Contains(body, "not valid") {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	q := authQuery("p2p-ai-ide", "http://127.0.0.1:5000/cb")
	q.Set("code_challenge_method", "plain")
	if resp, _ := f.signIn(noRedirect(), q, "carol@example.org", otp, ""); resp.StatusCode != 400 {
		t.Fatal("plain PKCE accepted")
	}
	q.Del("code_challenge_method")
	q.Del("code_challenge")
	if resp, _ := f.signIn(noRedirect(), q, "carol@example.org", otp, ""); resp.StatusCode != 400 {
		t.Fatal("missing PKCE accepted")
	}
	// XSS: state and email are reflected only HTML-encoded.
	q = authQuery("site", "https://site.example/cb")
	q.Set("state", `"><script>alert(1)</script>`)
	resp, body := f.signIn(noRedirect(), q, `"><img src=x onerror=alert(1)>@x.org`, "wrong-password-1", "")
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") || resp.StatusCode != 401 {
		t.Fatalf("reflected XSS or wrong status: %d", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://site.example") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP: %s", csp)
	}
	// CSRF: a POST without the cookie, or from another origin, is refused.
	form := authQuery("p2p-ai-ide", "http://127.0.0.1:5000/cb")
	form.Set("csrf", "x")
	form.Set("email", "carol@example.org")
	form.Set("password", otp)
	if resp, _ := f.do("POST", "/authorize", "", "application/x-www-form-urlencoded", form.Encode()); resp.StatusCode != 403 {
		t.Fatalf("CSRF without cookie: %d", resp.StatusCode)
	}
	c := noRedirect()
	r0, _ := c.Get(f.srv.URL + "/authorize?" + authQuery("p2p-ai-ide", "http://127.0.0.1:5000/cb").Encode())
	pg, _ := io.ReadAll(r0.Body)
	r0.Body.Close()
	form.Set("csrf", csrfRe.FindStringSubmatch(string(pg))[1])
	req, _ := http.NewRequest("POST", f.srv.URL+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	r1, _ := c.Do(req)
	r1.Body.Close()
	if r1.StatusCode != 403 {
		t.Fatalf("cross-origin POST: %d", r1.StatusCode)
	}
}

func TestCodeAndPKCE(t *testing.T) {
	f := newFixture(t, nil)
	_, otp := f.createAccount("dan@example.org")
	q := authQuery("p2p-ai-ide", "http://[::1]:6000/cb")
	resp, body := f.signIn(noRedirect(), q, "dan@example.org", otp, "")
	if resp.StatusCode != 303 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Host != "[::1]:6000" || loc.Query().Get("state") != "st-123" || loc.Query().Get("iss") != "http://accounts.test" {
		t.Fatalf("redirect %s", loc)
	}
	code := loc.Query().Get("code")
	base := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"p2p-ai-ide"}, "redirect_uri": {"http://[::1]:6000/cb"}}
	wrong := url.Values{}
	for k, v := range base {
		wrong[k] = v
	}
	wrong.Set("code_verifier", strings.Repeat("x", 50))
	if st, _ := f.tokenCall(wrong); st != 400 {
		t.Fatal("wrong verifier accepted")
	}
	// The failed attempt used up the code (single use), so even the right verifier now fails.
	base.Set("code_verifier", verifier)
	if st, _ := f.tokenCall(base); st != 400 {
		t.Fatal("code reused after a failed exchange")
	}
	// Fresh code: works once, then never again; expires after 60 s.
	resp, _ = f.signIn(noRedirect(), q, "dan@example.org", otp, "")
	loc, _ = url.Parse(resp.Header.Get("Location"))
	base.Set("code", loc.Query().Get("code"))
	if st, out := f.tokenCall(base); st != 200 || out["access_token"] != nil {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if st, _ := f.tokenCall(base); st != 400 {
		t.Fatal("code used twice")
	}
	resp, _ = f.signIn(noRedirect(), q, "dan@example.org", otp, "")
	loc, _ = url.Parse(resp.Header.Get("Location"))
	base.Set("code", loc.Query().Get("code"))
	f.now = f.now.Add(61 * time.Second)
	if st, _ := f.tokenCall(base); st != 400 {
		t.Fatal("expired code accepted")
	}
	if st, _ := f.tokenCall(url.Values{"grant_type": {"password"}, "client_id": {"p2p-ai-ide"}}); st != 400 {
		t.Fatal("password grant must not exist")
	}
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "client_id": {"evil"}}); st != 401 {
		t.Fatal("unknown client at token endpoint")
	}
}

func TestLockoutAndSameAnswer(t *testing.T) {
	f := newFixture(t, nil)
	_, otp := f.createAccount("erin@example.org")
	q := authQuery("p2p-ai-ide", "http://127.0.0.1:5000/cb")
	_, unknown := f.signIn(noRedirect(), q, "nobody@example.org", "whatever-password", "")
	_, wrong := f.signIn(noRedirect(), q, "erin@example.org", "whatever-password", "")
	if !strings.Contains(unknown, "wrong email or password") || !strings.Contains(wrong, "wrong email or password") {
		t.Fatal("unknown email and wrong password must answer the same")
	}
	for i := 0; i < 4; i++ {
		f.signIn(noRedirect(), q, "erin@example.org", "whatever-password", "")
	}
	resp, _ := f.signIn(noRedirect(), q, "erin@example.org", otp, "")
	if resp.StatusCode != 429 {
		t.Fatalf("locked account signed in: %d", resp.StatusCode)
	}
	f.now = f.now.Add(16 * time.Minute)
	if resp, _ := f.signIn(noRedirect(), q, "erin@example.org", otp, ""); resp.StatusCode != 303 {
		t.Fatalf("lock must end: %d", resp.StatusCode)
	}
	if strings.Contains(f.logs.String(), "erin@") || strings.Contains(f.logs.String(), otp) {
		t.Fatal("audit log holds an email or password")
	}
	// Per-IP limit on the token endpoint.
	for i := 0; i < 25; i++ {
		f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "client_id": {"p2p-ai-ide"}, "resource": {"gw"}, "refresh_token": {"p2prt_x"}})
	}
	if st, _ := f.tokenCall(url.Values{"grant_type": {"refresh_token"}, "client_id": {"p2p-ai-ide"}}); st != 429 {
		t.Fatal("token endpoint not rate limited")
	}
}

// An address without an account must answer like one with an account through the whole lock cycle (CWE-204): the same
// status, page and Retry-After at every try, and the same end of the lock.
func TestLockDoesNotRevealAccounts(t *testing.T) {
	f := newFixture(t, nil)
	f.createAccount("erin@example.org")
	s := f.h.S
	for round := 0; round < 2; round++ {
		for i := 1; i <= maxFailures+2; i++ {
			_, known := s.Authenticate("erin@example.org", "whatever-password", "", "198.51.100.1")
			_, unknown := s.Authenticate(" Nobody@Example.org ", "whatever-password", "", "198.51.100.1")
			if known == nil || unknown == nil || *known != *unknown {
				t.Fatalf("round %d try %d: known %+v, unknown %+v", round, i, known, unknown)
			}
			if locked := known.Status == 429; locked != (i > maxFailures) {
				t.Fatalf("round %d try %d: %+v", round, i, known)
			}
		}
		// Another address without an account is not locked by the first one.
		if _, e := s.Authenticate("other@example.org", "whatever-password", "", "198.51.100.1"); e.Status != 401 {
			t.Fatalf("other address: %+v", e)
		}
		f.now = f.now.Add(lockFor + time.Second)
	}
	// SECURITY: neither the address nor its counter's name reaches the audit trail (CWE-532).
	if l := f.logs.String(); strings.Contains(strings.ToLower(l), "nobody@") || strings.Contains(l, unknownPrefix) {
		t.Fatal("audit log names the address or its counter")
	}
}

// A flood of made-up addresses cannot grow the failure tables without bound (CWE-770).
func TestUnknownAddressCountersAreBounded(t *testing.T) {
	f := newFixture(t, nil)
	seen := map[string]bool{}
	for i := 0; i < 200_000; i++ {
		seen[f.h.S.unknownKey(strconv.Itoa(i)+"@example.org")] = true
	}
	if len(seen) > 1<<16 {
		t.Fatalf("%d counters", len(seen))
	}
}

func TestAccountAPI(t *testing.T) {
	f := newFixture(t, nil)
	id, otp := f.createAccount("fay@example.org")
	_, at := f.fullSignIn("fay@example.org", otp)
	rtOther, atOther := f.fullSignIn("fay@example.org", otp)
	_ = rtOther
	// Weak and wrong passwords.
	if resp, _ := f.do("POST", "/v1/me/password", at, "application/json", `{"current":"bad-current-pw","new":"a fine new passphrase"}`); resp.StatusCode != 403 {
		t.Fatal("wrong current password")
	}
	if resp, _ := f.do("POST", "/v1/me/password", at, "application/json", `{"current":"`+otp+`","new":"1234567890"}`); resp.StatusCode != 400 {
		t.Fatal("common password accepted")
	}
	if resp, _ := f.do("POST", "/v1/me/password", at, "application/json", `{"current":"`+otp+`","new":"a fine new passphrase","admin":true}`); resp.StatusCode != 400 {
		t.Fatal("unknown field accepted")
	}
	if resp, body := f.do("POST", "/v1/me/password", at, "application/json", `{"current":"`+otp+`","new":"a fine new passphrase"}`); resp.StatusCode != 200 {
		t.Fatalf("change: %s", body)
	}
	// This session stays; the other device is signed out at once.
	if resp, _ := f.do("GET", "/v1/me", at, "", ""); resp.StatusCode != 200 {
		t.Fatal("current session ended")
	}
	if resp, _ := f.do("GET", "/v1/me", atOther, "", ""); resp.StatusCode != 401 {
		t.Fatal("other session survived a password change")
	}
	if len(f.h.S.Store.Revocations(0)) == 0 {
		t.Fatal("no revocation recorded for gateways")
	}
	// TOTP setup, enable, then sign-in needs the code.
	resp, body := f.do("POST", "/v1/me/totp/setup", at, "", "")
	var setup struct{ Secret string }
	_ = json.Unmarshal([]byte(body), &setup)
	if resp.StatusCode != 200 || setup.Secret == "" {
		t.Fatal(body)
	}
	raw, _ := b32.DecodeString(setup.Secret)
	if resp, _ := f.do("POST", "/v1/me/totp/enable", at, "application/json", `{"code":"000000"}`); resp.StatusCode != 400 {
		t.Fatal("wrong enable code")
	}
	if resp, _ := f.do("POST", "/v1/me/totp/enable", at, "application/json", `{"code":"`+totpCode(raw, f.now.Unix()/30)+`"}`); resp.StatusCode != 200 {
		t.Fatal("enable")
	}
	q := authQuery("p2p-ai-ide", "http://127.0.0.1:5000/cb")
	resp, body = f.signIn(noRedirect(), q, "fay@example.org", "a fine new passphrase", "")
	if resp.StatusCode != 401 || !strings.Contains(body, "6-digit") || !strings.Contains(body, `name="code"`) {
		t.Fatalf("TOTP not asked: %d", resp.StatusCode)
	}
	// The code used to enable is spent; the next step's code works once.
	f.now = f.now.Add(30 * time.Second)
	next := totpCode(raw, f.now.Unix()/30)
	if resp, _ := f.signIn(noRedirect(), q, "fay@example.org", "a fine new passphrase", next); resp.StatusCode != 303 {
		t.Fatal("TOTP sign-in")
	}
	if resp, _ := f.signIn(noRedirect(), q, "fay@example.org", "a fine new passphrase", next); resp.StatusCode != 401 {
		t.Fatal("TOTP code replayed")
	}
	// Sessions list and ending one.
	resp, body = f.do("GET", "/v1/me/sessions", at, "", "")
	if resp.StatusCode != 200 || strings.Contains(body, "digest") || !strings.Contains(body, `"current":true`) {
		t.Fatalf("sessions: %s", body)
	}
	if resp, _ := f.do("DELETE", "/v1/me/sessions/ses_doesnotexist0000", at, "", ""); resp.StatusCode != 404 {
		t.Fatal("end unknown session")
	}
	// Disable ends everything at once.
	if resp, _ := f.do("POST", "/v1/admin/accounts/"+id+"/disable", adminKey, "", ""); resp.StatusCode != 200 {
		t.Fatal("disable")
	}
	if resp, _ := f.do("GET", "/v1/me", at, "", ""); resp.StatusCode != 401 {
		t.Fatal("disabled account still works")
	}
}

func TestAdminAndSignup(t *testing.T) {
	f := newFixture(t, nil)
	if resp, _ := f.do("GET", "/v1/admin/accounts", "", "", ""); resp.StatusCode != 401 {
		t.Fatal("admin without key")
	}
	if resp, _ := f.do("POST", "/v1/register", "", "application/json", `{"email":"g@example.org","password":"a good passphrase"}`); resp.StatusCode != 403 {
		t.Fatal("sign-up must be closed by default")
	}
	for i := 0; i < 21; i++ {
		f.do("GET", "/v1/admin/accounts", "wrong-key", "", "")
	}
	if resp, _ := f.do("GET", "/v1/admin/accounts", adminKey, "", ""); resp.StatusCode != 429 {
		t.Fatal("admin key guessing not limited")
	}
	g := newFixture(t, func(c *Config) { c.SignupOpen = true; c.MaxAccounts = 2 })
	g.h.signups.max = 100 // the per-IP sign-up limit is tested below on its own
	reg := func(email, pw string) int {
		resp, _ := g.do("POST", "/v1/register", "", "application/json", `{"email":"`+email+`","password":"`+pw+`"}`)
		return resp.StatusCode
	}
	if reg("not-an-email", "a good passphrase") != 400 || reg("h@example.org", "short") != 400 {
		t.Fatal("validation")
	}
	if reg("h@example.org", "a good passphrase") != 201 || reg("H@EXAMPLE.ORG", "a good passphrase") != 409 {
		t.Fatal("register or duplicate")
	}
	if reg("i@example.org", "a good passphrase") != 201 || reg("j@example.org", "a good passphrase") != 403 {
		t.Fatal("account cap")
	}
	g.h.signups.max = 5
	g.h.signups.m = map[string]*window{}
	for i := 0; i < 5; i++ {
		reg("x@example.org", "x")
	}
	if reg("y@example.org", "a good passphrase") != 429 {
		t.Fatal("sign-up not limited per IP")
	}
	if strings.Contains(g.logs.String(), "h@example.org") {
		t.Fatal("email in audit log")
	}
	resp, body := g.do("GET", "/v1/keys", "", "", "")
	if resp.StatusCode != 200 || !strings.Contains(body, `"crv":"Ed25519"`) || strings.Contains(body, `"d"`) {
		t.Fatalf("keys: %s", body)
	}
	resp, _ = g.do("GET", "/.well-known/oauth-authorization-server", "", "", "")
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers")
	}
	if resp, _ := g.do("POST", "/v1/admin/accounts", adminKey, "application/json", `{"email":"`+strings.Repeat("a", maxBody+10)+`"}`); resp.StatusCode != 400 {
		t.Fatal("oversized body")
	}
}

func TestStoreFiles(t *testing.T) {
	f := newFixture(t, nil)
	id, otp := f.createAccount("kim@example.org")
	rt, _ := f.fullSignIn("kim@example.org", otp)
	// Reload: accounts and sessions survive a restart; tokens are stored only as digests.
	raw, _ := os.ReadFile(filepath.Join(f.dir, "accounts.json"))
	if strings.Contains(string(raw), rt) || strings.Contains(string(raw), otp) {
		t.Fatal("secret stored in clear")
	}
	st, err := OpenStore(f.dir)
	if err != nil || st.accounts[id] == nil || st.byDigest[digest(rt)] == nil {
		t.Fatalf("reload: %v", err)
	}
	// Owner-only: 0600/0700 on POSIX, a DACL for only the user, SYSTEM and Administrators on Windows.
	assertPrivate(t, f.dir)
	for _, name := range []string{"accounts.json", "signing.key", "pairwise.key"} {
		assertPrivate(t, filepath.Join(f.dir, name))
	}
	// Loose permissions and damage stop start-up.
	loosen(t, filepath.Join(f.dir, "accounts.json"))
	if _, err := OpenStore(f.dir); err == nil {
		t.Fatal("0644 state file accepted")
	}
	tighten(t, filepath.Join(f.dir, "accounts.json"))
	_ = os.WriteFile(filepath.Join(f.dir, "accounts.json"), []byte(`{"version":1,"accounts":[],"sessions":[],"revocations":[],"admin":true}`), 0o600)
	if _, err := OpenStore(f.dir); err == nil {
		t.Fatal("unknown field accepted")
	}
	loosen(t, filepath.Join(f.dir, "signing.key"))
	if _, err := LoadOrCreateKeys(f.dir); err == nil {
		t.Fatal("0644 key accepted")
	}
	loose := filepath.Join(t.TempDir(), "loose")
	_ = os.Mkdir(loose, 0o700)
	loosen(t, loose)
	if _, err := OpenStore(loose); err == nil {
		t.Fatal("0755 data dir accepted")
	}
	tighten(t, loose)
	kf := filepath.Join(loose, "admin.key")
	_ = os.WriteFile(kf, []byte("short\n"), 0o600)
	if _, err := LoadAdminKey(kf); err == nil {
		t.Fatal("short admin key")
	}
	_ = os.WriteFile(kf, []byte(adminKey+"\n"), 0o600)
	if k, err := LoadAdminKey(kf); err != nil || k != adminKey {
		t.Fatal("good admin key refused")
	}
	loosen(t, kf)
	if _, err := LoadAdminKey(kf); err == nil {
		t.Fatal("0644 admin key")
	}
	_ = ed25519.PublicKeySize
}
