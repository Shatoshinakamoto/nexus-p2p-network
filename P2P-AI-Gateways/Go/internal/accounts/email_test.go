// File: email_test.go — tests of email verification (email.go): settings, header-injection refusal, the mailed
// link end to end over HTTP (GET never changes state, POST confirms once, foreign Origin refused), the per-account
// send cap, a failing mailer, require mode for the operate/contribute scopes, the operator switch, and the SMTP
// mailer against a small in-process relay on loopback.
package accounts

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEmailConfig(t *testing.T) {
	base := map[string]string{"ACCOUNTS_DATA_DIR": "/d", "ACCOUNTS_ADMIN_KEY_FILE": "/k", "ACCOUNTS_ISSUER": "http://127.0.0.1:8095",
		"ACCOUNTS_ALLOW_INSECURE_HTTP": "on"}
	try := func(extra map[string]string) (Config, error) {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range extra {
			env[k] = v
		}
		return ConfigFromEnv(func(k string) string { return env[k] })
	}
	if c, err := try(nil); err != nil || c.EmailVerify != "off" {
		t.Fatalf("default: %v %q", err, c.EmailVerify)
	}
	good := []map[string]string{
		{"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_DIR": "/m", "ACCOUNTS_MAIL_FROM": "accounts@example.org"},
		{"ACCOUNTS_EMAIL_VERIFY": "require", "ACCOUNTS_SMTP_ADDR": "smtp.example.org:587", "ACCOUNTS_MAIL_FROM": "accounts@example.org",
			"ACCOUNTS_SMTP_USER": "u", "ACCOUNTS_SMTP_PASSWORD_FILE": "/p"},
	}
	for _, g := range good {
		if _, err := try(g); err != nil {
			t.Fatalf("good %v: %v", g, err)
		}
	}
	bad := map[string]map[string]string{
		"bad mode":         {"ACCOUNTS_EMAIL_VERIFY": "yes"},
		"mail while off":   {"ACCOUNTS_MAIL_DIR": "/m"},
		"no transport":     {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_FROM": "a@example.org"},
		"two transports":   {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_DIR": "/m", "ACCOUNTS_SMTP_ADDR": "h:25", "ACCOUNTS_MAIL_FROM": "a@example.org"},
		"no from":          {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_DIR": "/m"},
		"display name":     {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_DIR": "/m", "ACCOUNTS_MAIL_FROM": "P2P <a@example.org>"},
		"crlf from":        {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_DIR": "/m", "ACCOUNTS_MAIL_FROM": "a@example.org\r\nBcc: x@y.z"},
		"bad smtp addr":    {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_SMTP_ADDR": "smtp.example.org", "ACCOUNTS_MAIL_FROM": "a@example.org"},
		"bad smtp port":    {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_SMTP_ADDR": "h:99999", "ACCOUNTS_MAIL_FROM": "a@example.org"},
		"user without pw":  {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_SMTP_ADDR": "h:587", "ACCOUNTS_MAIL_FROM": "a@example.org", "ACCOUNTS_SMTP_USER": "u"},
		"user on dir mail": {"ACCOUNTS_EMAIL_VERIFY": "on", "ACCOUNTS_MAIL_DIR": "/m", "ACCOUNTS_MAIL_FROM": "a@example.org", "ACCOUNTS_SMTP_USER": "u", "ACCOUNTS_SMTP_PASSWORD_FILE": "/p"},
	}
	for name, b := range bad {
		if _, err := try(b); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestBuildMessage(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range [][3]string{
		{"a@example.org", "b@example.org\r\nBcc: evil@example.org", "s"},
		{"a@example.org", "b@example.org", "s\nBcc: evil@example.org"},
		{"a@example.org\n", "b@example.org", "s"},
		{"a@example.org", "not an address", "s"},
	} {
		if _, err := BuildMessage(c[0], c[1], c[2], "x", now); err == nil {
			t.Fatalf("accepted %q", c)
		}
	}
	m, err := BuildMessage("a@example.org", "b@example.org", "Hello", "line1\nline2\n", now)
	if err != nil || !strings.Contains(string(m), "To: b@example.org\r\n") || !strings.Contains(string(m), "\r\n\r\nline1\r\nline2\r\n") ||
		!strings.Contains(string(m), "Message-ID: <") || !strings.Contains(string(m), "@example.org>") {
		t.Fatalf("message: %v %q", err, m)
	}
}

type failMailer struct{ n int }

func (m *failMailer) Send(string, string, string) error {
	m.n++
	return errors.New("relay down\r\nInjected: x")
}

var linkRe = regexp.MustCompile(`https?://[^\s]+/verify-email\?t=(ev1_[A-Za-z0-9_-]+)`)

func readLink(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		t.Fatalf("no mail in %s: %v", dir, err)
	}
	var newest string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".eml") && e.Name() > newest {
			newest = e.Name()
		}
	}
	p := filepath.Join(dir, newest)
	st, _ := os.Stat(p)
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 { // Windows: DACL, checked in perms_windows_test.go
		t.Fatalf("mail file is not owner-only: %v", st.Mode())
	}
	b, _ := os.ReadFile(p)
	m := linkRe.FindStringSubmatch(string(b))
	if m == nil {
		t.Fatalf("no link in %q", b)
	}
	return m[1]
}

func (f *fixture) postVerify(tok, origin string) (*http.Response, string) {
	f.t.Helper()
	req, _ := http.NewRequest("POST", f.srv.URL+"/verify-email", strings.NewReader(url.Values{"t": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := noRedirect().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	b := make([]byte, 4096)
	n, _ := resp.Body.Read(b)
	resp.Body.Close()
	return resp, string(b[:n])
}

func TestEmailVerificationFlow(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.EmailVerify = "on" })
	// Off: the routes answer, but say so.
	if r, _ := f.do("GET", "/verify-email?t=ev1_x", "", "", ""); r.StatusCode != 400 {
		t.Fatalf("page while off: %d", r.StatusCode)
	}
	mailDir := filepath.Join(t.TempDir(), "mail")
	f.h.S.EnableEmail(&DirMailer{Dir: mailDir, From: "accounts@example.org", Now: func() time.Time { return f.now }})
	if r, b := f.do("GET", "/v1/config", "", "", ""); !strings.Contains(b, `"email_verify":"on"`) {
		t.Fatalf("config: %d %s", r.StatusCode, b)
	}
	id, otp := f.createAccount("verify@example.org")
	_, at := f.fullSignIn("verify@example.org", otp)
	if r, b := f.do("GET", "/v1/me", at, "", ""); !strings.Contains(b, `"email_verified":false`) {
		t.Fatalf("me before: %d %s", r.StatusCode, b)
	}
	if r, b := f.do("POST", "/v1/me/email/verify", "", "", ""); r.StatusCode != 401 {
		t.Fatalf("send without a token: %d %s", r.StatusCode, b)
	}
	if r, b := f.do("POST", "/v1/me/email/verify", at, "", ""); r.StatusCode != 200 {
		t.Fatalf("send: %d %s", r.StatusCode, b)
	}
	tok := readLink(t, mailDir)
	if strings.Contains(f.logs.String(), tok) {
		t.Fatal("the link token reached the audit log")
	}
	// GET shows a button and changes nothing (mail scanners).
	if r, b := f.do("GET", "/verify-email?t="+tok, "", "", ""); r.StatusCode != 200 || !strings.Contains(b, "Confirm my email address") ||
		!strings.Contains(r.Header.Get("Content-Security-Policy"), "form-action 'self'") || strings.Contains(r.Header.Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("page: %d %s", r.StatusCode, b)
	}
	if f.h.S.EmailVerified(id) {
		t.Fatal("GET verified the address")
	}
	// A foreign Origin is refused and does not use the link up.
	if r, _ := f.postVerify(tok, "https://evil.example"); r.StatusCode != 400 || f.h.S.EmailVerified(id) {
		t.Fatalf("foreign origin: %d", r.StatusCode)
	}
	if r, b := f.postVerify(tok, "http://accounts.test"); r.StatusCode != 200 || !strings.Contains(b, "confirmed") {
		t.Fatalf("confirm: %d %s", r.StatusCode, b)
	}
	if !f.h.S.EmailVerified(id) || !strings.Contains(f.logs.String(), "email_verified") {
		t.Fatal("not verified or not audited")
	}
	// Single use.
	if r, _ := f.postVerify(tok, "http://accounts.test"); r.StatusCode != 400 {
		t.Fatalf("reuse: %d", r.StatusCode)
	}
	if r, b := f.do("POST", "/v1/me/email/verify", at, "", ""); r.StatusCode != 409 {
		t.Fatalf("send when verified: %d %s", r.StatusCode, b)
	}
	// Persisted.
	st, err := OpenStore(f.dir)
	if err != nil || st.accounts[id].EmailVerified == 0 {
		t.Fatalf("not persisted: %v", err)
	}
	// Guessed and malformed tokens.
	for _, bad := range []string{"", "ev1_" + strings.Repeat("A", 43), "xx_" + tok[4:], tok + strings.Repeat("A", 40)} {
		if r, _ := f.postVerify(bad, ""); r.StatusCode != 400 {
			t.Fatalf("token %q: %d", bad, r.StatusCode)
		}
	}
}

func TestEmailVerificationLimitsAndFailures(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.EmailVerify = "on" })
	mailDir := filepath.Join(t.TempDir(), "mail")
	f.h.S.EnableEmail(&DirMailer{Dir: mailDir, From: "accounts@example.org", Now: func() time.Time { return f.now }})
	id, _ := f.createAccount("limit@example.org")
	for i := 0; i < emailSendsPerHour; i++ {
		if e := f.h.S.SendEmailVerification(id, "127.0.0.1"); e != nil {
			t.Fatalf("send %d: %v", i, e)
		}
	}
	if e := f.h.S.SendEmailVerification(id, "127.0.0.1"); e == nil || e.Status != 429 {
		t.Fatalf("4th send in an hour: %v", e)
	}
	f.now = f.now.Add(61 * time.Minute)
	if e := f.h.S.SendEmailVerification(id, "127.0.0.1"); e != nil {
		t.Fatalf("send after an hour: %v", e)
	}
	// The link expires after 24 hours.
	tok := readLink(t, mailDir)
	f.now = f.now.Add(25 * time.Hour)
	if e := f.h.S.ConfirmEmail(tok, "127.0.0.1"); e == nil {
		t.Fatal("expired link accepted")
	}
	// A link for an address the account no longer has is refused.
	f.now = f.now.Add(2 * time.Hour)
	_ = f.h.S.SendEmailVerification(id, "127.0.0.1")
	tok = readLink(t, mailDir)
	f.h.S.Store.mu.Lock()
	f.h.S.Store.accounts[id].Email = "other@example.org"
	f.h.S.Store.mu.Unlock()
	if e := f.h.S.ConfirmEmail(tok, "127.0.0.1"); e == nil || f.h.S.EmailVerified(id) {
		t.Fatal("link for an old address accepted")
	}
	// A mailer failure: 503, link dropped, error logged on one line.
	fm := &failMailer{}
	f.h.S.EnableEmail(fm)
	if e := f.h.S.SendEmailVerification(id, "127.0.0.1"); e == nil || e.Code != "mail_failed" || fm.n != 1 {
		t.Fatalf("failing mailer: %v", e)
	}
	if strings.Contains(f.logs.String(), "\nInjected") || f.h.S.email.tokens.m == nil || len(f.h.S.email.tokens.m) != 0 {
		t.Fatal("failed mail left a link or broke the log line")
	}
	// Operator switch.
	if e := f.h.S.AdminSetEmailVerified(id, true, "127.0.0.1"); e != nil || !f.h.S.EmailVerified(id) {
		t.Fatalf("operator verify: %v", e)
	}
	if r, _ := f.do("DELETE", "/v1/admin/accounts/"+id+"/email-verified", adminKey, "", ""); r.StatusCode != 200 || f.h.S.EmailVerified(id) {
		t.Fatalf("operator clear: %d", r.StatusCode)
	}
	if r, _ := f.do("POST", "/v1/admin/accounts/"+id+"/email-verified", "wrong", "", ""); r.StatusCode != 401 || f.h.S.EmailVerified(id) {
		t.Fatalf("operator route without the key: %d", r.StatusCode)
	}
}

func TestEmailRequireForPublicScopes(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.EmailVerify = "require" })
	f.h.S.EnableEmail(&DirMailer{Dir: filepath.Join(t.TempDir(), "mail"), From: "accounts@example.org", Now: func() time.Time { return f.now }})
	id, otp := f.createAccount("req@example.org")
	sec, _ := NewTOTPSecret()
	raw, _ := b32.DecodeString(sec)
	f.h.S.Store.accounts[id].TOTP = sec
	q := authQuery("p2p-desktop", "http://127.0.0.1:53111/cb")
	q.Set("scope", "chat contribute")
	resp, body := f.signIn(noRedirect(), q, "req@example.org", otp, totpCode(raw, f.now.Unix()/30))
	if resp.StatusCode != 403 || !strings.Contains(body, "confirmed email address") || !strings.Contains(f.logs.String(), "contribute_needs_verified_email") {
		t.Fatalf("contribute without a verified address: %d", resp.StatusCode)
	}
	// Ordinary scopes still work without it.
	f.now = f.now.Add(31 * time.Second)
	q2 := authQuery("p2p-desktop", "http://127.0.0.1:53111/cb")
	if resp, _ := f.signIn(noRedirect(), q2, "req@example.org", otp, totpCode(raw, f.now.Unix()/30)); resp.StatusCode != 303 {
		t.Fatalf("chat sign-in under require: %d", resp.StatusCode)
	}
	_ = f.h.S.AdminSetEmailVerified(id, true, "127.0.0.1")
	f.now = f.now.Add(31 * time.Second)
	if resp, _ := f.signIn(noRedirect(), q, "req@example.org", otp, totpCode(raw, f.now.Unix()/30)); resp.StatusCode != 303 {
		t.Fatalf("contribute with a verified address: %d", resp.StatusCode)
	}
}

// fakeSMTP is a minimal SMTP relay on loopback without TLS (allowed by SMTPMailer only on loopback).
func fakeSMTP(t *testing.T, starttls bool) (string, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r, w := bufio.NewReader(c), bufio.NewWriter(c)
		say := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
		say("220 fake ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					got <- data.String()
					say("250 ok")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"):
				if starttls {
					say("250-fake\r\n250 STARTTLS")
				} else {
					say("250 fake")
				}
			case strings.HasPrefix(cmd, "STARTTLS"):
				say("454 TLS not available")
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				say("250 ok")
			case cmd == "DATA":
				inData = true
				say("354 go")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("502 no")
			}
		}
	}()
	return ln.Addr().String(), got
}

func TestSMTPMailer(t *testing.T) {
	addr, got := fakeSMTP(t, false)
	m := NewSMTPMailer(addr, "", "", "accounts@example.org", nil)
	if err := m.Send("b@example.org", "Confirm", "link https://a.example/verify-email?t=ev1_x\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		if !strings.Contains(msg, "Subject: Confirm") || !strings.Contains(msg, "ev1_x") {
			t.Fatalf("message: %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message")
	}
	// A relay that offers STARTTLS but fails it: nothing is sent in clear text.
	addr2, got2 := fakeSMTP(t, true)
	if err := NewSMTPMailer(addr2, "", "", "accounts@example.org", nil).Send("b@example.org", "s", "b"); err == nil {
		t.Fatal("sent after a failed STARTTLS")
	}
	select {
	case <-got2:
		t.Fatal("message delivered after a failed STARTTLS")
	case <-time.After(200 * time.Millisecond):
	}
	if err := m.Send("b@example.org\r\nBcc: x@example.org", "s", "b"); err == nil {
		t.Fatal("header injection accepted")
	}
	if isLoopbackHost("smtp.example.org") || !isLoopbackHost("127.0.0.1") || !isLoopbackHost("localhost") {
		t.Fatal("isLoopbackHost")
	}
}

func TestLoadSMTPPassword(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "pw")
	_ = os.WriteFile(p, []byte("s3cret\n"), 0o600)
	if pw, err := LoadSMTPPassword(p); err != nil || pw != "s3cret" {
		t.Fatalf("good: %q %v", pw, err)
	}
	_ = os.Chmod(p, 0o644)
	if _, err := LoadSMTPPassword(p); err == nil && runtime.GOOS != "windows" {
		t.Fatal("world-readable password file accepted")
	}
	_ = os.WriteFile(filepath.Join(d, "e"), []byte("\n"), 0o600)
	if _, err := LoadSMTPPassword(filepath.Join(d, "e")); err == nil {
		t.Fatal("empty password accepted")
	}
}
