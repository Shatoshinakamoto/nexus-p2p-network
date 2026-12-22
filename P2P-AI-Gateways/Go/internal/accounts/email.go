// File: email.go — email verification for the account service (opt-in, ACCOUNTS_EMAIL_VERIFY; P2P-AI roadmap
// follow-up of PRC-B-31, public-network design 5 "verified email"; feature page docs/features/account-service.md
// section "Email verification").
//
// Purpose: prove that the person who holds an account can read mail at its address. A signed-in person asks for a
// link (POST /v1/me/email/verify, or automatically at sign-up); the service mails a single-use link
// <issuer>/verify-email?t=<token>; the GET page only shows a button (mail scanners follow links with GET, so GET never
// changes anything) and the button's POST marks the address verified. With ACCOUNTS_EMAIL_VERIFY=require the scopes
// that act in public under the person's name (operate, contribute) are granted only to verified addresses.
//
// Inputs: the operator's mail settings (trusted, validated); the link token from a browser (untrusted).
// Outputs: mails through SMTP (STARTTLS or implicit TLS) or into an owner-only folder; Account.EmailVerified.
// Security controls:
//   - Link token: 32 bytes from crypto/rand; only its SHA-256 is kept, in memory, for 24 hours, single use, bound to
//     the account and to the address it was sent to (a changed address cannot be verified with an old link)
//     (CWE-330, CWE-640, NIST SP 800-63B 5.1.1.2 out-of-band).
//   - At most 3 mails per account per hour, plus the per-IP limiter on the route (CWE-770, CWE-799: no mail bombing).
//   - Mail headers come only from validated values; any CR or LF refuses the mail (header injection, CWE-93).
//   - SMTP: TLS 1.2+ with certificate checks; STARTTLS is required unless the relay is on loopback; implicit TLS on
//     port 465; credentials only over TLS (net/smtp PlainAuth also refuses clear text off loopback) (NIST SC-8,
//     CWE-319). The SMTP password comes from an owner-only file (CWE-256, CWE-732).
//   - The confirm POST checks Origin like the sign-in form (CWE-352); pages send a strict CSP and no-store.
//   - Failures are uniform ("this link is not valid or has expired") and audited without the token (CWE-209, CWE-532).
//
// Dependencies: Go standard library only (net/smtp, crypto/tls, html/template).
package accounts

import (
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
)

const (
	emailTokenTTL      = 24 * time.Hour
	emailSendsPerHour  = 3
	maxEmailSendTracks = 10000
	smtpTimeout        = 20 * time.Second
)

// Mailer sends one plain-text mail. Implementations must refuse CR/LF in to and subject.
type Mailer interface {
	Send(to, subject, body string) error
}

// emailPending is what a live link token stands for.
type emailPending struct {
	AccountID, Email string
}

// emailState is the in-memory part of email verification (reset on restart: the person asks for a new link).
type emailState struct {
	mailer Mailer
	tokens *ttlMap[emailPending]
	mu     sync.Mutex
	sends  map[string][]time.Time // account id -> recent sends
}

// EnableEmail turns on email verification with mailer (call before serving; ACCOUNTS_EMAIL_VERIFY on or require).
func (s *Service) EnableEmail(m Mailer) {
	s.email = &emailState{mailer: m, tokens: newTTLMap[emailPending](), sends: map[string][]time.Time{}}
}

// EmailVerifyMode is off, on or require.
func (s *Service) EmailVerifyMode() string {
	if s.email == nil {
		return "off"
	}
	return s.Cfg.EmailVerify
}

// EmailVerified reports, under the store lock, whether the account's address is confirmed.
func (s *Service) EmailVerified(id string) bool {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[id]
	return a != nil && a.EmailVerified != 0
}

// SendEmailVerification mails a verification link to the account's address.
//
// Errors: 404 email_verify_off, 404 not_found, 409 already_verified, 429 slow_down (3 per hour), 503 busy (too many
// open links) or mail_failed (the mail could not be handed over; the link is dropped).
func (s *Service) SendEmailVerification(accountID, ip string) *Error {
	if s.email == nil {
		return errf(404, "email_verify_off", "email verification is not turned on for this service")
	}
	s.Store.mu.Lock()
	a := s.Store.accounts[accountID]
	var email string
	var verified, disabled bool
	if a != nil {
		email, verified, disabled = a.Email, a.EmailVerified != 0, a.Disabled
	}
	s.Store.mu.Unlock()
	if a == nil || disabled {
		return errf(404, "not_found", "no such account")
	}
	if verified {
		return errf(409, "already_verified", "this email address is already verified")
	}
	now := s.Now()
	// SECURITY: per-account send cap (CWE-770, CWE-799), bounded map (CWE-400).
	s.email.mu.Lock()
	recent := s.email.sends[accountID][:0]
	for _, t := range s.email.sends[accountID] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= emailSendsPerHour {
		s.email.sends[accountID] = recent
		s.email.mu.Unlock()
		return &Error{Status: 429, Code: "slow_down", Msg: "a link was sent several times in the last hour; check your mail or try later", RetryAfter: 3600}
	}
	if len(s.email.sends) >= maxEmailSendTracks {
		for k, ts := range s.email.sends {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Hour {
				delete(s.email.sends, k)
			}
		}
	}
	if _, known := s.email.sends[accountID]; !known && len(s.email.sends) >= maxEmailSendTracks {
		s.email.mu.Unlock()
		return errf(503, "busy", "too many verification mails right now; try again later")
	}
	s.email.sends[accountID] = append(recent, now)
	s.email.mu.Unlock()

	tok := randomToken("ev1_") // SECURITY: CSPRNG, 256 bits (CWE-330)
	key := digest(tok)
	if !s.email.tokens.put(key, emailPending{AccountID: accountID, Email: email}, now, emailTokenTTL) {
		return errf(503, "busy", "too many open verification links; try again later")
	}
	link := s.Cfg.Issuer + "/verify-email?t=" + tok
	body := "Hello,\n\nSomeone (hopefully you) asked to confirm this address for a P2P-AI account at " + hostOf(s.Cfg.Issuer) +
		".\n\nOpen this link and press the button to confirm it (valid for 24 hours, one use):\n\n" + link +
		"\n\nIf this was not you, ignore this mail; nothing changes.\n"
	if err := s.email.mailer.Send(email, "Confirm your P2P-AI account email", body); err != nil {
		s.email.tokens.take(key, now) // a link that never arrived must not stay usable
		s.audit("email_verify_mail_failed", "account", accountID, "ip", ip, "error", sanitizeLog(err.Error()))
		return errf(503, "mail_failed", "the verification mail could not be sent; try again later")
	}
	s.audit("email_verify_sent", "account", accountID, "ip", ip)
	return nil
}

// ConfirmEmail uses a link token: marks the account's address verified when the token is live, single use, and the
// account still has the address the link was sent to.
func (s *Service) ConfirmEmail(tok, ip string) *Error {
	bad := errf(400, "invalid_link", "this link is not valid or has expired; ask for a new one from your account")
	if s.email == nil {
		return bad
	}
	if !strings.HasPrefix(tok, "ev1_") || len(tok) > 64 {
		s.audit("email_verify_refused", "ip", ip, "why", "format")
		return bad
	}
	p, ok := s.email.tokens.take(digest(tok), s.Now())
	if !ok {
		s.audit("email_verify_refused", "ip", ip, "why", "unknown_or_expired")
		return bad
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[p.AccountID]
	// SECURITY: the link proves control of the address it was sent to, nothing else (CWE-640).
	if a == nil || a.Disabled || a.Email != p.Email {
		s.audit("email_verify_refused", "ip", ip, "why", "account_changed")
		return bad
	}
	if a.EmailVerified == 0 {
		a.EmailVerified = s.Now().Unix()
		if err := s.Store.saveLocked(); err != nil {
			a.EmailVerified = 0
			return errf(500, "internal", "could not save the account")
		}
	}
	s.audit("email_verified", "account", a.ID, "ip", ip)
	return nil
}

// AdminSetEmailVerified lets the operator mark an address verified (for example for accounts it created after
// checking the address another way). verified=false clears it.
func (s *Service) AdminSetEmailVerified(id string, verified bool, ip string) *Error {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[id]
	if a == nil {
		return errf(404, "not_found", "no such account")
	}
	old := a.EmailVerified
	if verified && a.EmailVerified == 0 {
		a.EmailVerified = s.Now().Unix()
	} else if !verified {
		a.EmailVerified = 0
	}
	if err := s.Store.saveLocked(); err != nil {
		a.EmailVerified = old
		return errf(500, "internal", "could not save the account")
	}
	s.audit("email_verified_by_operator", "account", id, "verified", verified, "ip", ip)
	return nil
}

// ---- HTTP ----

func (h *Server) emailVerifySend(w http.ResponseWriter, r *http.Request, c acctCtx) {
	if h.limited(w, h.limits, c.ip) {
		return
	}
	if e := h.S.SendEmailVerification(c.id, c.ip); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sent": true})
}

var verifyPage = template.Must(template.New("v").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confirm email · P2P-AI account</title><link rel="stylesheet" href="/static/style.css"></head>
<body><main>
<h1>Confirm your email address</h1>
{{if .Err}}<p class="err" role="alert">{{.Err}}</p>
{{else if .Done}}<p>Thank you. Your email address is confirmed. You can close this page.</p>
{{else}}<p>Press the button to confirm the address of your P2P-AI account on {{.Host}}.</p>
<form method="post" action="/verify-email"><input type="hidden" name="t" value="{{.Token}}">
<button type="submit">Confirm my email address</button></form>{{end}}
</main></body></html>`))

type verifyData struct {
	Err, Host, Token string
	Done             bool
}

func (h *Server) renderVerify(w http.ResponseWriter, status int, d verifyData) {
	d.Host = hostOf(h.S.Cfg.Issuer)
	// SECURITY: no script at all; the one form posts to this service (CWE-79, CWE-352).
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	// Same reason as the sign-in page: "same-origin" so the POST carries an Origin the check can compare.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = verifyPage.Execute(w, d)
}

// verifyEmailPage (GET) shows the confirm button. It never changes state, so a mail scanner that opens the link does
// not use it up.
func (h *Server) verifyEmailPage(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if h.S.email == nil || !strings.HasPrefix(t, "ev1_") || len(t) > 64 {
		h.renderVerify(w, 400, verifyData{Err: "This link is not valid or has expired. Ask for a new one from your account."})
		return
	}
	h.renderVerify(w, 200, verifyData{Token: t})
}

func (h *Server) verifyEmailSubmit(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if sec := h.limits.take(ip); sec > 0 { // SECURITY: link guessing is rate limited per IP (CWE-307)
		w.Header().Set("Retry-After", strconv.Itoa(sec))
		h.renderVerify(w, 429, verifyData{Err: "Too many attempts. Wait a minute and try again."})
		return
	}
	if err := r.ParseForm(); err != nil || !h.sameOrigin(r) {
		h.renderVerify(w, 400, verifyData{Err: "The form could not be read. Open the link from your mail again."})
		return
	}
	if e := h.S.ConfirmEmail(r.PostForm.Get("t"), ip); e != nil {
		h.renderVerify(w, e.Status, verifyData{Err: "This link is not valid or has expired. Ask for a new one from your account."})
		return
	}
	h.renderVerify(w, 200, verifyData{Done: true})
}

func (h *Server) adminEmailVerified(verified bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, ip string) {
		if e := h.S.AdminSetEmailVerified(r.PathValue("id"), verified, ip); e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "email_verified": verified})
	}
}

// ---- mailers ----

// BuildMessage formats one RFC 5322 plain-text message. It refuses CR or LF in from, to and subject (CWE-93).
func BuildMessage(from, to, subject, body string, now time.Time) ([]byte, error) {
	for _, v := range []string{from, to, subject} {
		if strings.ContainsAny(v, "\r\n") {
			return nil, errors.New("mail header contains a line break")
		}
	}
	if _, err := mail.ParseAddress(to); err != nil {
		return nil, errors.New("invalid recipient address")
	}
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: <" + randomToken("") + "@" + domainOf(from) + ">\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	return []byte(b.String()), nil
}

// DirMailer writes each mail as an .eml file into an owner-only folder (ACCOUNTS_MAIL_DIR), for a local mail
// transfer agent's pickup folder, or for development and tests.
type DirMailer struct {
	Dir, From string
	Now       func() time.Time
}

// Send implements Mailer.
func (m *DirMailer) Send(to, subject, body string) error {
	msg, err := BuildMessage(m.From, to, subject, body, m.Now())
	if err != nil {
		return err
	}
	// SECURITY: owner-only folder and files; the links inside are secrets (CWE-732, CWE-276).
	if err := CheckPrivateDir(m.Dir); err != nil {
		return err
	}
	f, err := createPrivateTemp(m.Dir)
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(msg); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return replacefile.Rename(tmp, filepath.Join(m.Dir, fmt.Sprintf("%d-%s.eml", m.Now().UnixNano(), randomToken("")[:12])))
}

// SMTPMailer sends through one SMTP relay (ACCOUNTS_SMTP_ADDR host:port).
type SMTPMailer struct {
	Addr, User, Password, From string
	Now                        func() time.Time
	tlsConf                    *tls.Config
}

// NewSMTPMailer builds an SMTPMailer; tlsConf may be nil (system roots, TLS 1.2+).
func NewSMTPMailer(addr, user, password, from string, tlsConf *tls.Config) *SMTPMailer {
	host, _, _ := net.SplitHostPort(addr)
	if tlsConf == nil {
		tlsConf = &tls.Config{}
	}
	tlsConf = tlsConf.Clone()
	tlsConf.ServerName = host
	if tlsConf.MinVersion < tls.VersionTLS12 {
		tlsConf.MinVersion = tls.VersionTLS12 // SECURITY: NIST SP 800-52 Rev. 2
	}
	return &SMTPMailer{Addr: addr, User: user, Password: password, From: from, Now: time.Now, tlsConf: tlsConf}
}

// Send implements Mailer.
func (m *SMTPMailer) Send(to, subject, body string) error {
	msg, err := BuildMessage(m.From, to, subject, body, m.Now())
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(m.Addr)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: smtpTimeout}
	var conn net.Conn
	implicit := port == "465"
	if implicit {
		conn, err = tls.DialWithDialer(&d, "tcp", m.Addr, m.tlsConf)
	} else {
		conn, err = d.Dial("tcp", m.Addr)
	}
	if err != nil {
		return errors.New("mail relay unreachable")
	}
	_ = conn.SetDeadline(time.Now().Add(smtpTimeout)) // SECURITY: a stuck relay cannot hold a handler (CWE-400)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return errors.New("mail relay refused the connection")
	}
	defer c.Close()
	if !implicit {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(m.tlsConf); err != nil {
				return errors.New("mail relay TLS failed")
			}
		} else if !isLoopbackHost(host) {
			// SECURITY: never send links or credentials in clear text over a network (CWE-319).
			return errors.New("mail relay does not offer STARTTLS")
		}
	}
	if m.User != "" {
		if err := c.Auth(smtp.PlainAuth("", m.User, m.Password, host)); err != nil {
			return errors.New("mail relay refused the login")
		}
	}
	fromAddr, _ := mail.ParseAddress(m.From)
	toAddr, _ := mail.ParseAddress(to)
	if fromAddr == nil || toAddr == nil {
		return errors.New("invalid mail address")
	}
	if err := c.Mail(fromAddr.Address); err != nil {
		return errors.New("mail relay refused the sender")
	}
	if err := c.Rcpt(toAddr.Address); err != nil {
		return errors.New("mail relay refused the recipient")
	}
	wc, err := c.Data()
	if err != nil {
		return errors.New("mail relay refused the message")
	}
	if _, err := wc.Write(msg); err != nil {
		wc.Close()
		return errors.New("mail relay cut the message")
	}
	if err := wc.Close(); err != nil {
		return errors.New("mail relay refused the message")
	}
	return c.Quit()
}

// LoadSMTPPassword reads ACCOUNTS_SMTP_PASSWORD_FILE (owner-only, at most 512 bytes, trimmed).
func LoadSMTPPassword(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := checkPrivateFile(f); err != nil { // SECURITY: CWE-732
		return "", err
	}
	buf := make([]byte, 513)
	n, _ := f.Read(buf)
	if n > 512 {
		return "", errors.New("the SMTP password file is longer than 512 bytes")
	}
	p := strings.TrimSpace(string(buf[:n]))
	if p == "" {
		return "", errors.New("the SMTP password file is empty")
	}
	return p, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func hostOf(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	return u
}

func domainOf(from string) string {
	if a, err := mail.ParseAddress(from); err == nil {
		if i := strings.LastIndexByte(a.Address, '@'); i >= 0 {
			return a.Address[i+1:]
		}
	}
	return "localhost"
}

// sanitizeLog keeps one short line for the audit log (CWE-117).
func sanitizeLog(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
