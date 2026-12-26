// Package accounts is the universal account service of ADR-030 (phase A1,
// docs/features/universal-accounts-design.md and docs/features/account-service.md): one account
// that every participating gateway, the IDE and TandemForge accept. It runs as its own program
// (cmd/p2p-accounts) beside a federation hub.
//
// This file: the service's settings, read from ACCOUNTS_* environment variables.
//
// Inputs: environment variables set by the operator (trusted, but validated so that a typo fails
// start-up instead of weakening a control).
// Outputs: a validated Config.
// Security controls:
//   - HTTPS only unless ACCOUNTS_ALLOW_INSECURE_HTTP=on AND the listener is a loopback address
//     (INSECURE — DEV ONLY), so passwords never cross a network in clear text (NIST SC-8, CWE-319).
//   - TLS 1.2 minimum (set where the server is built), issuer must be an https URL in production.
//   - Sign-up closed by default; total accounts capped (OWASP API6:2023, CWE-400).
//   - Every number is range-checked (CWE-20).
//
// Dependencies: Go standard library only.
package accounts

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config holds every setting of the account service.
type Config struct {
	// Listen is the host:port of the HTTP(S) listener (ACCOUNTS_LISTEN, default 127.0.0.1:8095).
	Listen string
	// Issuer is the public https URL of this service (ACCOUNTS_ISSUER); it is the "iss" of every
	// token and the audience of tokens for the service's own account API.
	Issuer string
	// DataDir holds the owner-only state files (ACCOUNTS_DATA_DIR, required).
	DataDir string
	// TLSCert and TLSKey are PEM files (ACCOUNTS_TLS_CERT, ACCOUNTS_TLS_KEY).
	TLSCert, TLSKey string
	// AllowInsecureHTTP permits plain HTTP on loopback only (ACCOUNTS_ALLOW_INSECURE_HTTP=on).
	AllowInsecureHTTP bool
	// AdminKeyFile holds the operator's admin key, at least 32 characters (ACCOUNTS_ADMIN_KEY_FILE).
	AdminKeyFile string
	// SignupOpen lets anyone register (ACCOUNTS_SIGNUP=open); default closed.
	SignupOpen bool
	// MaxAccounts caps the total (ACCOUNTS_MAX, default 1000, 1-1000000).
	MaxAccounts int
	// SessionDays is the refresh-token lifetime (ACCOUNTS_SESSION_DAYS, default 30, 1-365).
	SessionDays int
	// AccessTTL is the access-token lifetime (fixed at 5 minutes by ADR-030 U3).
	AccessTTL time.Duration
	// WebClients maps a web app client id to its one exact redirect URL (ACCOUNTS_WEB_CLIENTS,
	// "id=https://host/path,id2=..."). Native clients (the IDE, TandemForge, the desktop app) are
	// built in and may only redirect to a loopback address (RFC 8252 7.3).
	WebClients map[string]string
	// TrustProxy makes the client IP come from X-Forwarded-For's last hop (ACCOUNTS_TRUST_PROXY=on),
	// only for a deployment behind one reverse proxy.
	TrustProxy bool
	// HubKeyFile holds the key the federation hub uses for the hub API (ACCOUNTS_HUB_KEY_FILE,
	// 0600, 32+ characters, not the admin key). Empty = hub API off (hub.go, phase A2b).
	HubKeyFile string
	// AudiencesHub (ACCOUNTS_AUDIENCES=hub) issues gateway tokens only for the gateways the hub
	// listed; "any" (default) issues them for any valid gateway id. hub needs ACCOUNTS_HUB_KEY_FILE.
	AudiencesHub bool
	// FeedKeysFile (ACCOUNTS_GATEWAY_FEED_KEYS_FILE, owner-only) lists "<gateway id> <sha256 of its feed key>" for
	// gateways that pin this service without a hub and poll GET /v1/revocations (feed.go, PRC-B-39). Empty = off.
	FeedKeysFile string
	// EmailVerify (ACCOUNTS_EMAIL_VERIFY=off|on|require, default off) turns on email verification (email.go): on =
	// links are mailed at sign-up and on request; require = also the operate and contribute scopes need a confirmed
	// address. on/require need exactly one transport: MailDir (ACCOUNTS_MAIL_DIR, owner-only folder of .eml files)
	// or SMTPAddr (ACCOUNTS_SMTP_ADDR host:port, STARTTLS or implicit TLS on 465; ACCOUNTS_SMTP_USER and
	// ACCOUNTS_SMTP_PASSWORD_FILE go together), and MailFrom (ACCOUNTS_MAIL_FROM, one address).
	EmailVerify                 string
	MailDir, SMTPAddr, SMTPUser string
	SMTPPasswordFile, MailFrom  string
}

// NativeClients are the built-in public clients. They use PKCE and loopback redirects only.
var NativeClients = map[string]string{
	"p2p-ai-ide":  "P2P-AI IDE",
	"tandemforge": "TandemForge",
	"p2p-desktop": "P2P-AI desktop app",
	"p2pai-cli":   "p2pai command line",
	"9router":     "9Router", // NSR-8: the 9Router gateway signs in instead of holding a pasted key
}

// ConfigFromEnv reads and validates the settings.
//
// Parameters: getenv returns an environment variable ("" when unset).
// Returns the Config or the first problem found.
// Security: fails closed on any invalid value (CWE-636).
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		Listen:           def(getenv("ACCOUNTS_LISTEN"), "127.0.0.1:8095"),
		Issuer:           strings.TrimRight(getenv("ACCOUNTS_ISSUER"), "/"),
		DataDir:          getenv("ACCOUNTS_DATA_DIR"),
		TLSCert:          getenv("ACCOUNTS_TLS_CERT"),
		TLSKey:           getenv("ACCOUNTS_TLS_KEY"),
		AdminKeyFile:     getenv("ACCOUNTS_ADMIN_KEY_FILE"),
		HubKeyFile:       getenv("ACCOUNTS_HUB_KEY_FILE"),
		FeedKeysFile:     getenv("ACCOUNTS_GATEWAY_FEED_KEYS_FILE"),
		EmailVerify:      def(getenv("ACCOUNTS_EMAIL_VERIFY"), "off"),
		MailDir:          getenv("ACCOUNTS_MAIL_DIR"),
		SMTPAddr:         getenv("ACCOUNTS_SMTP_ADDR"),
		SMTPUser:         getenv("ACCOUNTS_SMTP_USER"),
		MailFrom:         getenv("ACCOUNTS_MAIL_FROM"),
		SMTPPasswordFile: getenv("ACCOUNTS_SMTP_PASSWORD_FILE"),
		AccessTTL:        5 * time.Minute,
		WebClients:       map[string]string{},
	}
	var err error
	if c.AllowInsecureHTTP, err = onOff(getenv, "ACCOUNTS_ALLOW_INSECURE_HTTP"); err != nil {
		return c, err
	}
	if c.TrustProxy, err = onOff(getenv, "ACCOUNTS_TRUST_PROXY"); err != nil {
		return c, err
	}
	switch v := def(getenv("ACCOUNTS_SIGNUP"), "closed"); v {
	case "closed":
	case "open":
		c.SignupOpen = true
	default:
		return c, fmt.Errorf("ACCOUNTS_SIGNUP must be open or closed, not %q", v)
	}
	switch v := def(getenv("ACCOUNTS_AUDIENCES"), "any"); v {
	case "any":
	case "hub":
		c.AudiencesHub = true
	default:
		return c, fmt.Errorf("ACCOUNTS_AUDIENCES must be any or hub, not %q", v)
	}
	if c.MaxAccounts, err = intIn(getenv, "ACCOUNTS_MAX", 1000, 1, 1_000_000); err != nil {
		return c, err
	}
	if c.SessionDays, err = intIn(getenv, "ACCOUNTS_SESSION_DAYS", 30, 1, 365); err != nil {
		return c, err
	}
	if v := getenv("ACCOUNTS_WEB_CLIENTS"); v != "" {
		for _, part := range strings.Split(v, ",") {
			id, redirect, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || !validClientID(id) {
				return c, fmt.Errorf("ACCOUNTS_WEB_CLIENTS: %q is not id=https-url", part)
			}
			if _, native := NativeClients[id]; native {
				return c, fmt.Errorf("ACCOUNTS_WEB_CLIENTS: %q is a built-in client id", id)
			}
			u, perr := url.Parse(redirect)
			// SECURITY: web redirects are exact https URLs without fragments or user info, so a
			// code can never be sent to an attacker's page (open redirect, CWE-601; RFC 9700 4.1).
			// SECURITY-WARNING: plain http is allowed only for a loopback IP literal with a port (a web
			// app on this machine, such as the volunteer setup's website; INSECURE — DEV ONLY): the
			// code then never crosses a network (RFC 8252 7.3 and 8.3: no "localhost" name) (CWE-319).
			loopback := u != nil && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") && u.Port() != ""
			if perr != nil || (u.Scheme != "https" && !loopback) || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
				return c, fmt.Errorf("ACCOUNTS_WEB_CLIENTS: redirect for %q must be an https URL (or http on 127.0.0.1 or [::1] with a port) without query, fragment or user info", id)
			}
			c.WebClients[id] = redirect
		}
	}
	return c, c.Validate()
}

// Validate checks the rules that do not depend on the environment parser.
func (c *Config) Validate() error {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("ACCOUNTS_LISTEN %q is not host:port", c.Listen)
	}
	if c.DataDir == "" {
		return errors.New("ACCOUNTS_DATA_DIR is required")
	}
	if c.AdminKeyFile == "" {
		return errors.New("ACCOUNTS_ADMIN_KEY_FILE is required")
	}
	// SECURITY: "hub" without the hub API would refuse every gateway token forever; say so at start-up.
	if c.AudiencesHub && c.HubKeyFile == "" {
		return errors.New("ACCOUNTS_AUDIENCES=hub needs ACCOUNTS_HUB_KEY_FILE (the hub pushes the list of gateways)")
	}
	if err := c.validateEmail(); err != nil {
		return err
	}
	u, err := url.Parse(c.Issuer)
	if err != nil || c.Issuer == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("ACCOUNTS_ISSUER must be the service's public URL, for example https://accounts.example.org")
	}
	tls := c.TLSCert != "" || c.TLSKey != ""
	if tls && (c.TLSCert == "" || c.TLSKey == "") {
		return errors.New("ACCOUNTS_TLS_CERT and ACCOUNTS_TLS_KEY go together")
	}
	if !tls {
		// SECURITY-WARNING: plain HTTP is a development aid only. It is refused unless the
		// listener is loopback, so it cannot be exposed by accident (NIST SC-8, CWE-319).
		ip := net.ParseIP(host)
		if !c.AllowInsecureHTTP || ip == nil || !ip.IsLoopback() {
			return errors.New("ACCOUNTS_TLS_CERT and ACCOUNTS_TLS_KEY are required (plain HTTP only with ACCOUNTS_ALLOW_INSECURE_HTTP=on on a loopback address, INSECURE — DEV ONLY)")
		}
	} else if u.Scheme != "https" {
		return errors.New("ACCOUNTS_ISSUER must start with https:// when TLS is on")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("ACCOUNTS_ISSUER must be an http(s) URL")
	}
	return nil
}

func def(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func onOff(getenv func(string) string, name string) (bool, error) {
	switch v := def(getenv(name), "off"); v {
	case "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be on or off, not %q", name, v)
	}
}

func intIn(getenv func(string) string, name string, d, lo, hi int) (int, error) {
	v := getenv(name)
	if v == "" {
		return d, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", name, lo, hi)
	}
	return n, nil
}

// validClientID allows 3-64 characters of a-z, 0-9 and '-' (CWE-20).
func validClientID(s string) bool {
	if len(s) < 3 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// validateEmail checks the email verification settings (email.go). Fails closed: a half-configured mail setup stops
// start-up instead of silently sending nothing (CWE-636).
func (c *Config) validateEmail() error {
	switch c.EmailVerify {
	case "", "off":
		c.EmailVerify = "off"
		if c.MailDir != "" || c.SMTPAddr != "" || c.SMTPUser != "" || c.SMTPPasswordFile != "" || c.MailFrom != "" {
			return errors.New("ACCOUNTS_MAIL_* and ACCOUNTS_SMTP_* settings need ACCOUNTS_EMAIL_VERIFY=on or require")
		}
		return nil
	case "on", "require":
	default:
		return fmt.Errorf("ACCOUNTS_EMAIL_VERIFY must be off, on or require, not %q", c.EmailVerify)
	}
	if (c.MailDir == "") == (c.SMTPAddr == "") {
		return errors.New("ACCOUNTS_EMAIL_VERIFY needs exactly one of ACCOUNTS_MAIL_DIR or ACCOUNTS_SMTP_ADDR")
	}
	// SECURITY: one plain address, no display name or line breaks, so it cannot inject headers (CWE-93).
	if a, err := mail.ParseAddress(c.MailFrom); err != nil || a.Address != c.MailFrom || strings.ContainsAny(c.MailFrom, "\r\n") {
		return errors.New("ACCOUNTS_MAIL_FROM must be one plain email address, for example accounts@example.org")
	}
	if c.SMTPAddr != "" {
		host, port, err := net.SplitHostPort(c.SMTPAddr)
		if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return errors.New("ACCOUNTS_SMTP_ADDR must be host:port, for example smtp.example.org:587")
		}
	} else if c.SMTPUser != "" || c.SMTPPasswordFile != "" {
		return errors.New("ACCOUNTS_SMTP_USER and ACCOUNTS_SMTP_PASSWORD_FILE need ACCOUNTS_SMTP_ADDR")
	}
	if (c.SMTPUser == "") != (c.SMTPPasswordFile == "") {
		return errors.New("ACCOUNTS_SMTP_USER and ACCOUNTS_SMTP_PASSWORD_FILE go together")
	}
	return nil
}
