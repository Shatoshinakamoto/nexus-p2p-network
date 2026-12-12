// File: server.go — the account service's HTTP routes: the sign-in page with OAuth 2.0
// authorization code + PKCE, the token and revocation endpoints, the public key list, the
// account API, sign-up, and the operator's admin API.
//
// Inputs: HTTP requests from the public internet (untrusted).
// Outputs: HTML (sign-in page only), JSON, redirects to registered redirect URLs.
// Trust boundaries: browsers and apps (untrusted) -> this service; gateways only fetch /v1/keys.
// Security controls:
//   - OAuth 2.0 for native apps (RFC 8252): built-in clients may redirect only to 127.0.0.1 or [::1]
//     on any port; web clients only to one exact https URL. A bad client or redirect shows an error
//     page and never redirects (RFC 6749 4.1.2.1, CWE-601).
//   - PKCE S256 required for every client (RFC 7636, RFC 9700 2.1.1); codes 256-bit, single use,
//     60 seconds, bound to client, redirect and challenge (CWE-294). The issuer is returned with the
//     code (RFC 9207) against mix-up attacks.
//   - Sign-in form: CSRF double-submit cookie (HttpOnly, SameSite=Strict, Secure on HTTPS) plus an
//     Origin check (CWE-352, ASVS V4.2.2); html/template output encoding (CWE-79); strict CSP with
//     form-action limited to this service and the one validated redirect origin; no framing
//     (frame-ancestors 'none', CWE-1021).
//   - Every answer: Cache-Control no-store, nosniff, no referrer, HSTS on HTTPS (ASVS V14.4).
//   - Bodies capped at 16 KiB (CWE-400); per-IP rate limits on every credential route and on admin
//     failures (CWE-307, NIST AC-7); errors are short and never show internals (CWE-209).
//   - Passkey (WebAuthn) sign-in and the "Add a passkey" step: passkeys.go and webauthn.go. The page
//     loads one static script (script-src 'self', no inline script) and uses Referrer-Policy
//     same-origin, so a browser's form POST carries a real Origin for the check above.
//   - Admin API behind a 32+ character key from a 0600 file, compared as SHA-256 digests in
//     constant time (CWE-208, NIST AC-3, AC-6). Admin actions are audited with the client IP.
//
// Dependencies: Go standard library (net/http, html/template).
package accounts

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxBody = 16 << 10

// maxHubBody bounds the hub's audience list (CWE-400).
const maxHubBody = 64 << 10

// Server is the HTTP side of the service.
type Server struct {
	S        *Service
	adminSum [32]byte
	codes    *codeStore
	limits   *limiter
	signups  *limiter
	mux      *http.ServeMux
	// hubSum and hubOn: the hub API key digest (hub.go); off unless EnableHub was called.
	hubSum [32]byte
	hubOn  bool
	// feedKeys are the per-gateway revocation feed key digests (feed.go, PRC-B-39); nil = feed off.
	feedKeys []FeedKey
	// Passkeys (passkeys.go): sign-in challenges by CSRF cookie digest, pending additions by token digest.
	signInChallenges *ttlMap[[]byte]
	pendingAdds      *ttlMap[*pendingAdd]
}

// LoadAdminKey reads the admin key file (0600, at least 32 characters).
func LoadAdminKey(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	// SECURITY: an admin key others can read is refused (CWE-732; DACL on Windows, perms.go).
	if err := checkPrivateFile(f); err != nil {
		return "", err
	}
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	k := strings.TrimSpace(string(buf[:n]))
	if len(k) < 32 {
		return "", errors.New("the admin key must be at least 32 characters")
	}
	return k, nil
}

// NewServer builds the routes. adminKey is the operator key read by LoadAdminKey.
func NewServer(s *Service, adminKey string) *Server {
	h := &Server{S: s, adminSum: sha256.Sum256([]byte(adminKey)), codes: &codeStore{m: map[string]*authCode{}},
		limits: newLimiter(20, time.Minute), signups: newLimiter(5, time.Hour), mux: http.NewServeMux(),
		signInChallenges: newTTLMap[[]byte](), pendingAdds: newTTLMap[*pendingAdd]()}
	m := h.mux
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	m.HandleFunc("GET /.well-known/oauth-authorization-server", h.metadata)
	m.HandleFunc("GET /v1/keys", h.keys)
	m.HandleFunc("GET /static/style.css", h.style)
	m.HandleFunc("GET /authorize", h.authorizePage)
	m.HandleFunc("POST /authorize", h.authorizeSubmit)
	m.HandleFunc("GET /static/passkey.js", h.passkeyScript)
	m.HandleFunc("POST /authorize/passkey/options", h.passkeyOptions)
	m.HandleFunc("POST /authorize/passkey/register", h.passkeyRegister)
	m.HandleFunc("POST /authorize/passkey/skip", h.passkeySkip)
	m.HandleFunc("POST /token", h.token)
	m.HandleFunc("POST /revoke", h.revoke)
	m.HandleFunc("GET /v1/config", h.config)
	m.HandleFunc("POST /v1/register", h.register)
	m.HandleFunc("GET /v1/me", h.withAccount(h.me))
	m.HandleFunc("POST /v1/me/password", h.withAccount(h.password))
	m.HandleFunc("POST /v1/me/totp/setup", h.withAccount(h.totpSetup))
	m.HandleFunc("POST /v1/me/totp/enable", h.withAccount(h.totpEnable))
	m.HandleFunc("POST /v1/me/totp/disable", h.withAccount(h.totpDisable))
	m.HandleFunc("GET /v1/me/sessions", h.withAccount(h.sessions))
	m.HandleFunc("DELETE /v1/me/sessions/{id}", h.withAccount(h.endSession))
	m.HandleFunc("GET /v1/me/passkeys", h.withAccount(h.listPasskeys))
	m.HandleFunc("DELETE /v1/me/passkeys/{id}", h.withAccount(h.deletePasskey))
	// Email verification (email.go); answer 404 email_verify_off unless ACCOUNTS_EMAIL_VERIFY is on or require.
	m.HandleFunc("POST /v1/me/email/verify", h.withAccount(h.emailVerifySend))
	m.HandleFunc("GET /verify-email", h.verifyEmailPage)
	m.HandleFunc("POST /verify-email", h.verifyEmailSubmit)
	m.HandleFunc("POST /v1/admin/accounts/{id}/email-verified", h.withAdmin(h.adminEmailVerified(true)))
	m.HandleFunc("DELETE /v1/admin/accounts/{id}/email-verified", h.withAdmin(h.adminEmailVerified(false)))
	m.HandleFunc("GET /v1/admin/accounts", h.withAdmin(h.adminList))
	m.HandleFunc("POST /v1/admin/accounts", h.withAdmin(h.adminCreate))
	m.HandleFunc("POST /v1/admin/accounts/{id}/disable", h.withAdmin(h.adminDisable(true)))
	m.HandleFunc("POST /v1/admin/accounts/{id}/enable", h.withAdmin(h.adminDisable(false)))
	m.HandleFunc("DELETE /v1/admin/accounts/{id}", h.withAdmin(h.adminDelete))
	m.HandleFunc("GET /v1/admin/revocations", h.withAdmin(h.adminRevocations))
	return h
}

// ServeHTTP adds the security headers and the body cap, then routes.
func (h *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.TLS != nil {
		hd.Set("Strict-Transport-Security", "max-age=31536000")
	}
	limit := int64(maxBody)
	if r.URL.Path == "/v1/hub/audiences" {
		limit = maxHubBody // 256 gateway ids of up to 128 characters (hub.go)
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	h.mux.ServeHTTP(w, r)
}

func (h *Server) clientIP(r *http.Request) string {
	if h.S.Cfg.TrustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			parts := strings.Split(xf, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); err == nil && ip != nil {
		return ip.String()
	}
	return "unknown"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, e *Error) {
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	// OAuth-shaped body: {"error": code, "error_description": message}.
	writeJSON(w, e.Status, map[string]string{"error": e.Code, "error_description": e.Msg})
}

// limited answers 429 when ip is over its budget.
func (h *Server) limited(w http.ResponseWriter, l *limiter, ip string) bool {
	if sec := l.take(ip); sec > 0 {
		writeErr(w, &Error{Status: 429, Code: "slow_down", Msg: "too many requests; try again later", RetryAfter: sec})
		return true
	}
	return false
}

// readJSON decodes a JSON body strictly into v.
func readJSON(r *http.Request, v any) *Error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return errf(415, "invalid_request", "send application/json")
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errf(400, "invalid_request", "the body is not valid JSON for this route")
	}
	return nil
}

// ---- discovery ----

func (h *Server) metadata(w http.ResponseWriter, r *http.Request) {
	iss := h.S.Cfg.Issuer
	// RFC 8414 authorization server metadata.
	writeJSON(w, 200, map[string]any{
		"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
		"revocation_endpoint": iss + "/revoke", "jwks_uri": iss + "/v1/keys",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported": []string{"chat", "projects:read", "projects:write", "missions", "account"},
		"authorization_response_iss_parameter_supported": true, "access_token_lifetime": int(h.S.Cfg.AccessTTL.Seconds()),
	})
}

func (h *Server) keys(w http.ResponseWriter, r *http.Request) {
	pub := h.S.Keys.Signing.Public().(ed25519.PublicKey)
	writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "x": b64u.EncodeToString(pub), "kid": h.S.Keys.KeyID, "alg": "EdDSA", "use": "sig"}}})
}

func (h *Server) config(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"signup": map[bool]string{true: "open", false: "closed"}[h.S.Cfg.SignupOpen], "issuer": h.S.Cfg.Issuer,
		"email_verify": h.S.EmailVerifyMode()})
}

// ---- authorization request validation ----

type authReq struct {
	Client, Redirect, State, Challenge, Scope string
	scopes                                    []string
	redirectURL                               *url.URL
}

// parseAuthReq validates an authorization request. It returns a message for the error page when
// the client or redirect is bad (never redirect then), or an OAuth error code to send back.
func (h *Server) parseAuthReq(v url.Values) (*authReq, string) {
	a := &authReq{Client: v.Get("client_id"), Redirect: v.Get("redirect_uri"), State: v.Get("state"), Challenge: v.Get("code_challenge"), Scope: v.Get("scope")}
	u, ok := h.checkRedirect(a.Client, a.Redirect)
	if !ok {
		return nil, "This sign-in link is not valid: unknown app or return address."
	}
	a.redirectURL = u
	switch {
	case v.Get("response_type") != "code":
		return nil, "This sign-in link is not valid: only response_type=code is supported."
	case v.Get("code_challenge_method") != "S256" || !validVerifier(a.Challenge) || len(a.Challenge) != 43:
		return nil, "This sign-in link is not valid: PKCE with S256 is required."
	case len(a.State) > 256 || !printable(a.State):
		return nil, "This sign-in link is not valid: bad state value."
	}
	if a.Scope == "" {
		a.scopes = append(append([]string{}, DefaultScopes...), "account")
	} else {
		for _, sc := range strings.Fields(a.Scope) {
			if !knownScopes[sc] || contains(a.scopes, sc) {
				return nil, "This sign-in link asks for an unknown permission."
			}
			a.scopes = append(a.scopes, sc)
		}
	}
	return a, ""
}

// checkRedirect applies RFC 8252 7.3 to built-in clients and exact matching to web clients.
func (h *Server) checkRedirect(client, redirect string) (*url.URL, bool) {
	if len(redirect) > 512 {
		return nil, false
	}
	u, err := url.Parse(redirect)
	if err != nil || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" {
		return nil, false
	}
	if _, native := NativeClients[client]; native {
		// SECURITY: loopback IP literals only ("localhost" can be re-pointed, RFC 8252 8.3).
		host := u.Hostname()
		return u, u.Scheme == "http" && (host == "127.0.0.1" || host == "::1") && u.Port() != ""
	}
	want, ok := h.S.Cfg.WebClients[client]
	return u, ok && subtle.ConstantTimeCompare([]byte(want), []byte(redirect)) == 1
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// validVerifier checks the RFC 7636 character set (also used for challenges).
func validVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' || r == '~') {
			return false
		}
	}
	return true
}

// ---- the sign-in page ----

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · P2P-AI account</title><link rel="stylesheet" href="/static/style.css"></head>
<body><main>
<h1>Sign in to your P2P-AI account</h1>
{{if .Fatal}}<p class="err" role="alert">{{.Fatal}}</p>
{{else}}
<p class="app"><strong>{{.App}}</strong> wants to use your account.</p>
<p class="small">You are signing in on {{.Host}}. Never type this password on another site.</p>
{{if .Err}}<p class="err" role="alert">{{.Err}}</p>{{end}}
<p class="err" role="alert" id="pk-msg" hidden></p>
<button type="button" id="pk-signin" class="secondary" hidden>Sign in with a passkey</button>
<form method="post" action="/authorize" id="signin">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="passkey" value="">
{{range $k, $v := .Hidden}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<label>Email <input name="email" type="email" autocomplete="username" required maxlength="254" value="{{.Email}}"></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required maxlength="128"></label>
{{if .AskCode}}<label>6-digit code <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus></label>{{end}}
<label>Name this device (optional) <input name="device" maxlength="64" value="{{.Device}}"></label>
<label class="check" id="pk-offer" hidden><input type="checkbox" name="add_passkey" value="1"> Add a passkey on this device after signing in</label>
<button type="submit">Sign in</button>
</form>
<p class="small">Permissions: {{.Scopes}}</p>
{{end}}
</main><script src="/static/passkey.js"></script></body></html>`))

const css = `:root{color-scheme:light dark;--bg:#f7f7f8;--fg:#1b1b1f;--card:#fff;--line:#d0d0d7;--err:#b3261e;--accent:#2f5bd3}
@media (prefers-color-scheme:dark){:root{--bg:#141418;--fg:#ececf1;--card:#1e1e24;--line:#3a3a44;--err:#ff8a80;--accent:#8fb0ff}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
main{max-width:380px;margin:48px auto;padding:24px 16px;background:var(--card);border:1px solid var(--line);border-radius:12px}
h1{font-size:20px;margin:0 0 12px}label{display:block;margin:12px 0}input{display:block;width:100%;box-sizing:border-box;padding:8px;margin-top:4px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit}
button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;cursor:pointer}
.err{color:var(--err)}.small{font-size:13px;opacity:.8}
button.secondary{background:transparent;color:var(--accent);border:1px solid var(--accent)}
label.check{display:flex;gap:8px;align-items:center}label.check input{display:inline;width:auto;margin:0}`

func (h *Server) style(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write([]byte(css))
}

type pageData struct {
	Fatal, App, Host, Err, CSRF, Email, Device, Scopes string
	AskCode                                            bool
	Hidden                                             map[string]string
}

func (h *Server) renderPage(w http.ResponseWriter, r *http.Request, status int, d pageData, a *authReq) {
	// script-src/connect-src 'self': the passkey script (/static/passkey.js) and its one fetch to this service.
	csp := "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	if a != nil {
		// SECURITY: after a successful POST the browser follows a 303 to the app's return address;
		// form-action allows exactly that one validated origin and nothing else.
		csp += " " + a.redirectURL.Scheme + "://" + a.redirectURL.Host
		tok := randomToken("")
		http.SetCookie(w, &http.Cookie{Name: "p2pa_csrf", Value: tok, Path: "/authorize", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: 900})
		d.CSRF = tok
		d.App = clientName(a.Client)
		d.Scopes = strings.Join(a.scopes, ", ")
		d.Hidden = map[string]string{"client_id": a.Client, "redirect_uri": a.Redirect, "state": a.State, "code_challenge": a.Challenge,
			"code_challenge_method": "S256", "response_type": "code", "scope": strings.Join(a.scopes, " ")}
	}
	if u, err := url.Parse(h.S.Cfg.Issuer); err == nil {
		d.Host = u.Host
	}
	w.Header().Set("Content-Security-Policy", csp)
	// SECURITY: "same-origin" instead of "no-referrer" on this page only. With "no-referrer", browsers
	// send "Origin: null" on the form POST, which the Origin check (CWE-352) must refuse; with
	// "same-origin" the POST carries this service's origin, and the app (another origin) still gets no
	// Referer when the browser is sent back to it (CWE-200).
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = page.Execute(w, d)
}

func (h *Server) authorizePage(w http.ResponseWriter, r *http.Request) {
	a, fatal := h.parseAuthReq(r.URL.Query())
	if a == nil {
		h.renderPage(w, r, 400, pageData{Fatal: fatal}, nil)
		return
	}
	h.renderPage(w, r, 200, pageData{}, a)
}

func (h *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		// Older browsers omit Origin on same-origin POSTs; the SameSite=Strict CSRF cookie still applies.
		return true
	}
	return o == originOf(h.S.Cfg.Issuer)
}

func originOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

func (h *Server) authorizeSubmit(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if err := r.ParseForm(); err != nil {
		h.renderPage(w, r, 400, pageData{Fatal: "The form could not be read."}, nil)
		return
	}
	a, fatal := h.parseAuthReq(r.PostForm)
	if a == nil {
		h.renderPage(w, r, 400, pageData{Fatal: fatal}, nil)
		return
	}
	c, err := r.Cookie("p2pa_csrf")
	if err != nil || !h.sameOrigin(r) || subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostForm.Get("csrf"))) != 1 || c.Value == "" {
		h.S.audit("csrf_refused", "ip", ip)
		h.renderPage(w, r, 403, pageData{Err: "The form expired. Please try again."}, a)
		return
	}
	email, device := r.PostForm.Get("email"), r.PostForm.Get("device")
	if sec := h.limits.take(ip); sec > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(sec))
		h.renderPage(w, r, 429, pageData{Err: "Too many attempts. Wait a minute and try again.", Email: email, Device: device}, a)
		return
	}
	var acct *Account
	var aerr *Error
	usedPasskey := r.PostForm.Get("passkey") != ""
	if usedPasskey {
		// SECURITY: a passkey with user verification is multi-factor on its own (SP 800-63B), so no
		// password or TOTP is asked for (passkeys.go, webauthn.go).
		acct, aerr = h.passkeyFromForm(r, r.PostForm.Get("passkey"), ip)
	} else {
		acct, aerr = h.S.Authenticate(email, r.PostForm.Get("password"), r.PostForm.Get("code"), ip)
	}
	if aerr != nil {
		ask := aerr.Code == "totp_required" || aerr.Code == "invalid_code"
		h.renderPage(w, r, aerr.Status, pageData{Err: aerr.Msg, Email: email, Device: device, AskCode: ask}, a)
		return
	}
	if _, derr := cleanName(device); derr != nil {
		h.renderPage(w, r, 400, pageData{Err: derr.Msg, Email: email}, a)
		return
	}
	// SECURITY (NR-16 follow-up, P2P-AI brainstorm/21): the "operate" scope lists public gateways under this person's
	// name, so it is granted only to a multi-factor sign-in: a passkey with user verification, or password plus TOTP
	// (NIST SP 800-63B AAL2, IA-2(1)). A password-only sign-in is refused before any code is issued.
	if contains(a.scopes, OperateScope) && !usedPasskey && acct.TOTP == "" {
		h.S.audit("operate_needs_mfa", "account", acct.ID, "ip", ip)
		h.renderPage(w, r, 403, pageData{Err: "Running a public gateway needs a passkey or an authenticator code. Add one to your account, then sign in again.", Email: email, Device: device}, a)
		return
	}
	// SECURITY (PRC-B-31, docs/public-network.md section 5): "contribute" binds node keys to this account, and credits
	// and reputation follow the binding, so it needs the same multi-factor sign-in (SP 800-63B AAL2, IA-2(1)).
	// SECURITY (public-network design 5, "verified email"): with ACCOUNTS_EMAIL_VERIFY=require the scopes that act in
	// public under the person's name need a confirmed address too (email.go; NIST IA-12(4) style address check).
	if h.S.EmailVerifyMode() == "require" && !h.S.EmailVerified(acct.ID) {
		for _, sc := range a.scopes {
			if MFAOnlyScope(sc) {
				h.S.audit(sc+"_needs_verified_email", "account", acct.ID, "ip", ip)
				h.renderPage(w, r, 403, pageData{Err: "This permission needs a confirmed email address. Confirm it from your account page, then sign in again.", Email: email, Device: device}, a)
				return
			}
		}
	}
	if contains(a.scopes, ContributeScope) && !usedPasskey && acct.TOTP == "" {
		h.S.audit("contribute_needs_mfa", "account", acct.ID, "ip", ip)
		h.renderPage(w, r, 403, pageData{Err: "Contributing nodes needs a passkey or an authenticator code. Add one to your account, then sign in again.", Email: email, Device: device}, a)
		return
	}
	// Offer a passkey after a password sign-in when the person ticked the box (and has room for one).
	if !usedPasskey && r.PostForm.Get("add_passkey") == "1" && h.startAdd(w, r, a, acct, device) {
		return
	}
	dest, e := h.issueCode(a, acct.ID, device)
	if e != nil {
		h.renderPage(w, r, e.Status, pageData{Err: e.Msg}, a)
		return
	}
	// Clear the CSRF cookie: one form, one use.
	http.SetCookie(w, &http.Cookie{Name: "p2pa_csrf", Value: "", Path: "/authorize", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// issueCode makes a single-use 60-second authorization code for a signed-in account and returns
// the app's return address carrying it (with state and iss, RFC 9207).
func (h *Server) issueCode(a *authReq, accountID, device string) (string, *Error) {
	code := randomToken("p2pac_")
	if !h.codes.put(digest(code), &authCode{account: accountID, client: a.Client, redirect: a.Redirect, challenge: a.Challenge,
		scopes: a.scopes, device: device, expires: h.S.Now().Add(60 * time.Second)}, h.S.Now()) {
		return "", errf(503, "busy", "The service is busy. Try again in a minute.")
	}
	q := url.Values{"code": {code}, "iss": {h.S.Cfg.Issuer}}
	if a.State != "" {
		q.Set("state", a.State)
	}
	dest := *a.redirectURL
	dest.RawQuery = q.Encode()
	return dest.String(), nil
}

// ---- token endpoint ----

func (h *Server) token(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if h.limited(w, h.limits, ip) {
		return
	}
	if err := r.ParseForm(); err != nil {
		writeErr(w, errf(400, "invalid_request", "send application/x-www-form-urlencoded"))
		return
	}
	f := r.PostForm
	client := f.Get("client_id")
	if _, native := NativeClients[client]; !native {
		if _, web := h.S.Cfg.WebClients[client]; !web {
			writeErr(w, errf(401, "invalid_client", "unknown client"))
			return
		}
	}
	resource := f.Get("resource")
	switch f.Get("grant_type") {
	case "authorization_code":
		c := h.codes.take(digest(f.Get("code")), h.S.Now())
		verifier := f.Get("code_verifier")
		if c == nil || c.client != client || c.redirect != f.Get("redirect_uri") || !validVerifier(verifier) {
			writeErr(w, errf(400, "invalid_grant", "the sign-in code is wrong, used or expired"))
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		// SECURITY: PKCE proof, constant-time (RFC 7636 4.6, CWE-208).
		if subtle.ConstantTimeCompare([]byte(b64u.EncodeToString(sum[:])), []byte(c.challenge)) != 1 {
			h.S.audit("pkce_failed", "account", c.account, "ip", ip)
			writeErr(w, errf(400, "invalid_grant", "the sign-in code is wrong, used or expired"))
			return
		}
		h.S.Store.mu.Lock()
		acct := h.S.Store.accounts[c.account]
		disabled := acct == nil || acct.Disabled
		h.S.Store.mu.Unlock()
		if disabled {
			writeErr(w, errf(400, "invalid_grant", "the sign-in code is wrong, used or expired"))
			return
		}
		rt, x, err := h.S.NewSession(acct, client, c.device, c.scopes, ip)
		if err != nil {
			writeErr(w, err)
			return
		}
		out := map[string]any{"refresh_token": rt, "session_id": x.ID, "scope": strings.Join(x.Scopes, " "), "account_id": acct.ID}
		if acct.MustChange {
			out["password_change_required"] = true
		}
		if resource != "" {
			if acct.MustChange && resource != h.S.Cfg.Issuer {
				// The session exists; gateway tokens come after the password change.
				writeJSON(w, 200, out)
				return
			}
			if !h.addAccess(w, out, x, resource, nil) {
				return
			}
		}
		writeJSON(w, 200, out)
	case "refresh_token":
		if resource == "" {
			writeErr(w, errf(400, "invalid_target", "name the gateway in resource"))
			return
		}
		x, nrt, err := h.S.Refresh(f.Get("refresh_token"), client, ip, resource, strings.Fields(f.Get("scope")))
		if err != nil {
			writeErr(w, err)
			return
		}
		out := map[string]any{"refresh_token": nrt, "session_id": x.ID}
		if !h.addAccess(w, out, x, resource, strings.Fields(f.Get("scope"))) {
			return
		}
		writeJSON(w, 200, out)
	default:
		writeErr(w, errf(400, "unsupported_grant_type", "use authorization_code or refresh_token"))
	}
}

func (h *Server) addAccess(w http.ResponseWriter, out map[string]any, x *Session, resource string, scopes []string) bool {
	tok, granted, err := h.S.IssueAccess(x, resource, scopes)
	if err != nil {
		writeErr(w, err)
		return false
	}
	out["access_token"], out["token_type"], out["expires_in"], out["scope"], out["audience"] = tok, "Bearer", int(h.S.Cfg.AccessTTL.Seconds()), strings.Join(granted, " "), resource
	return true
}

func (h *Server) revoke(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if h.limited(w, h.limits, ip) {
		return
	}
	if err := r.ParseForm(); err != nil {
		writeErr(w, errf(400, "invalid_request", "send application/x-www-form-urlencoded"))
		return
	}
	h.S.RevokeRefresh(r.PostForm.Get("token"), r.PostForm.Get("client_id"), ip)
	w.WriteHeader(200) // RFC 7009 2.2: 200 even for unknown tokens
}

// ---- sign-up ----

func (h *Server) register(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if !h.S.Cfg.SignupOpen {
		writeErr(w, errf(403, "signup_closed", "sign-up is closed on this service"))
		return
	}
	if h.limited(w, h.signups, ip) {
		return
	}
	var in struct{ Email, Password, Name string }
	if e := readJSON(r, &in); e != nil {
		writeErr(w, e)
		return
	}
	a, err := h.S.Register(in.Email, in.Password, in.Name, ip)
	if err != nil {
		writeErr(w, err)
		return
	}
	if h.S.email != nil {
		// Best effort: a failed mail does not undo the sign-up; the person can ask again from the account page
		// (the failure is audited in SendEmailVerification).
		_ = h.S.SendEmailVerification(a.ID, ip)
	}
	writeJSON(w, 201, View(a))
}

// ---- account API (access token with audience = this service and scope "account") ----

type acctCtx struct {
	id, sid, ip string
}

func bearer(r *http.Request) string {
	v := r.Header.Get("Authorization")
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return ""
}

func (h *Server) withAccount(next func(http.ResponseWriter, *http.Request, acctCtx)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := h.clientIP(r)
		c, err := Verify(bearer(r), h.S.publicKeys(), h.S.Cfg.Issuer, h.S.Cfg.Issuer, h.S.Now())
		if err != nil || !c.HasScope("account") || c.Sid == "" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeErr(w, errf(401, "invalid_token", "sign in again"))
			return
		}
		// SECURITY: the session must still exist, so ending a session or disabling the account
		// stops its tokens here at once, not after 5 minutes (CWE-613).
		if x, _ := h.S.SessionFor(c.Sub, c.Sid); x == nil {
			writeErr(w, errf(401, "invalid_token", "sign in again"))
			return
		}
		next(w, r, acctCtx{id: c.Sub, sid: c.Sid, ip: ip})
	}
}

func (h *Server) me(w http.ResponseWriter, r *http.Request, c acctCtx) {
	a, ok := h.S.Account(c.id)
	if !ok {
		writeErr(w, errf(404, "not_found", "no such account"))
		return
	}
	writeJSON(w, 200, a)
}

func (h *Server) password(w http.ResponseWriter, r *http.Request, c acctCtx) {
	if h.limited(w, h.limits, c.ip) {
		return
	}
	var in struct{ Current, New string }
	if e := readJSON(r, &in); e != nil {
		writeErr(w, e)
		return
	}
	if e := h.S.ChangePassword(c.id, c.sid, in.Current, in.New, c.ip); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "other_sessions_ended": true})
}

func (h *Server) totpSetup(w http.ResponseWriter, r *http.Request, c acctCtx) {
	sec, uri, e := h.S.TOTPSetup(c.id)
	if e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]string{"secret": sec, "otpauth_uri": uri})
}

func (h *Server) totpEnable(w http.ResponseWriter, r *http.Request, c acctCtx) {
	if h.limited(w, h.limits, c.ip) {
		return
	}
	var in struct{ Code string }
	if e := readJSON(r, &in); e != nil {
		writeErr(w, e)
		return
	}
	if e := h.S.TOTPEnable(c.id, in.Code, c.ip); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"totp": true})
}

func (h *Server) totpDisable(w http.ResponseWriter, r *http.Request, c acctCtx) {
	if h.limited(w, h.limits, c.ip) {
		return
	}
	var in struct{ Password, Code string }
	if e := readJSON(r, &in); e != nil {
		writeErr(w, e)
		return
	}
	if e := h.S.TOTPDisable(c.id, in.Password, in.Code, c.ip); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"totp": false})
}

func (h *Server) sessions(w http.ResponseWriter, r *http.Request, c acctCtx) {
	list := h.S.Sessions(c.id)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		out = append(out, map[string]any{"id": x.ID, "client": x.Client, "device": x.Device, "created": x.Created, "last_used": x.LastUsed, "expires": x.Expires, "scopes": x.Scopes, "current": x.ID == c.sid})
	}
	writeJSON(w, 200, map[string]any{"sessions": out})
}

func (h *Server) endSession(w http.ResponseWriter, r *http.Request, c acctCtx) {
	if !h.S.EndSession(c.id, r.PathValue("id"), c.ip) {
		writeErr(w, errf(404, "not_found", "no such session"))
		return
	}
	writeJSON(w, 200, map[string]bool{"ended": true})
}

// ---- admin API ----

func (h *Server) withAdmin(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := h.clientIP(r)
		if h.limits.blocked(ip) {
			writeErr(w, &Error{Status: 429, Code: "slow_down", Msg: "too many requests; try again later", RetryAfter: 60})
			return
		}
		sum := sha256.Sum256([]byte(bearer(r)))
		if subtle.ConstantTimeCompare(sum[:], h.adminSum[:]) != 1 {
			h.limits.take(ip) // failures count against the IP (CWE-307)
			h.S.audit("admin_refused", "ip", ip, "route", r.Method+" "+r.URL.Path)
			writeErr(w, errf(401, "unauthorized", "admin key required"))
			return
		}
		next(w, r, ip)
	}
}

func (h *Server) adminList(w http.ResponseWriter, r *http.Request, ip string) {
	writeJSON(w, 200, map[string]any{"accounts": h.S.List()})
}

func (h *Server) adminCreate(w http.ResponseWriter, r *http.Request, ip string) {
	var in struct{ Email, Name string }
	if e := readJSON(r, &in); e != nil {
		writeErr(w, e)
		return
	}
	a, pw, err := h.S.AdminCreate(in.Email, in.Name, ip)
	if err != nil {
		writeErr(w, err)
		return
	}
	// The one-time password is shown once; the person changes it after signing in.
	writeJSON(w, 201, map[string]any{"account": View(a), "one_time_password": pw})
}

func (h *Server) adminDisable(disabled bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, ip string) {
		if e := h.S.SetDisabled(r.PathValue("id"), disabled, ip); e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, 200, map[string]bool{"disabled": disabled})
	}
}

func (h *Server) adminDelete(w http.ResponseWriter, r *http.Request, ip string) {
	if e := h.S.Delete(r.PathValue("id"), ip); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

func (h *Server) adminRevocations(w http.ResponseWriter, r *http.Request, ip string) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	writeJSON(w, 200, map[string]any{"revocations": h.S.Store.Revocations(since)})
}

// ---- helpers: codes and rate limits ----

type authCode struct {
	account, client, redirect, challenge, device string
	scopes                                       []string
	expires                                      time.Time
}

type codeStore struct {
	mu sync.Mutex
	m  map[string]*authCode
}

const maxCodes = 10000

func (c *codeStore) put(d string, a *authCode, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	if len(c.m) >= maxCodes {
		return false
	}
	c.m[d] = a
	return true
}

// take returns and removes a live code (single use).
func (c *codeStore) take(d string, now time.Time) *authCode {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.m[d]
	delete(c.m, d)
	if a == nil || now.After(a.expires) {
		return nil
	}
	return a
}

// limiter is a fixed-window counter per key with a bounded table (CWE-400).
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	m      map[string]*window
	now    func() time.Time
}

type window struct {
	start time.Time
	n     int
}

func newLimiter(max int, w time.Duration) *limiter {
	return &limiter{max: max, window: w, m: map[string]*window{}, now: time.Now}
}

// limiterMaxKeys bounds each limiter's table (CWE-770).
const limiterMaxKeys = 50000

// evictOldestWindows removes the n windows that started first (at least one). Caller holds l.mu.
// Security: ADR-053 -- only the stalest entries lose their count; recent clients keep theirs.
func evictOldestWindows(m map[string]*window, n int) {
	n = max(n, 1)
	starts := make([]int64, 0, len(m))
	for _, w := range m {
		starts = append(starts, w.start.UnixNano())
	}
	if len(starts) == 0 {
		return
	}
	slices.Sort(starts)
	cutoff, removed := starts[min(n, len(starts))-1], 0
	for k, w := range m {
		if removed < n && w.start.UnixNano() <= cutoff {
			delete(m, k)
			removed++
		}
	}
}

// rateKey is the key a per-address limit counts against: an IPv4 address unchanged, an IPv6 address's /64 prefix,
// anything else (not an address) unchanged. Same rule as the gateway's rateKey (bounded_state.go, ADR-053 rule 2).
func rateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	if p, err := a.Prefix(64); err == nil {
		return p.String()
	}
	return ip
}

// take counts one use and returns 0, or the seconds to wait when over the limit.
func (l *limiter) take(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	key = rateKey(key) // SECURITY: an IPv6 /64 is one source (ADR-053 rule 2, CWE-770)
	if _, known := l.m[key]; !known && len(l.m) >= limiterMaxKeys {
		// SECURITY (ADR-053, CWE-770, CWE-307): bounded, but never cleared. Ended windows go first, then the oldest
		// eighth; a reset would let one client spraying fresh addresses wipe every sign-in and sign-up budget.
		for k, w := range l.m {
			if now.Sub(w.start) >= l.window {
				delete(l.m, k)
			}
		}
		if len(l.m) >= limiterMaxKeys {
			evictOldestWindows(l.m, limiterMaxKeys/8)
		}
	}
	w := l.m[key]
	if w == nil || now.Sub(w.start) >= l.window {
		w = &window{start: now}
		l.m[key] = w
	}
	w.n++
	if w.n > l.max {
		return int((l.window - now.Sub(w.start)).Seconds()) + 1
	}
	return 0
}

// blocked reports whether key is over the limit without counting a use.
func (l *limiter) blocked(key string) bool {
	key = rateKey(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.m[key]
	return w != nil && l.now().Sub(w.start) < l.window && w.n >= l.max
}
