// File: service.go — what the account service does, independent of HTTP: register, sign in,
// sessions with rotating refresh tokens, access tokens per audience, password and TOTP changes,
// operator actions, and the audit trail.
//
// Inputs: values from the HTTP layer (already size-limited) and the Store.
// Outputs: accounts, tokens, *Error values with a user-safe message.
// Security controls:
//   - Same answer for an unknown email, a wrong password and a disabled account, with a dummy hash
//     for unknown emails (CWE-204, CWE-208).
//   - 5 failures in 15 minutes lock that account for 15 minutes (CWE-307, NIST AC-7). An address without an account
//     is counted and locked by the same rule, so the lock answer does not tell which addresses exist (CWE-204).
//   - Refresh tokens rotate on every use; presenting an already-rotated token ends the whole
//     session, because only a thief can hold it (OAuth 2.0 Security BCP, RFC 9700 4.14; CWE-294).
//   - Sessions capped per account; all ended on password change, disable and delete, and a
//     revocation is recorded for gateways (CWE-613, ASVS V3.3, NIST AC-12).
//   - Accounts are never operators: nothing here grants admin rights (CWE-269).
//   - Audit records carry the account id, session id, client and IP, never the email, password,
//     code or token (NIST AU-2, AU-3, AU-8; CWE-532, CWE-117: values are fixed-format ids).
//
// Dependencies: Go standard library (log/slog for structured audit records).
package accounts

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Error is a failure with an HTTP status and a message that is safe to show.
type Error struct {
	Status     int
	Code       string
	Msg        string
	RetryAfter int
}

func (e *Error) Error() string { return e.Msg }

func errf(status int, code, msg string) *Error { return &Error{Status: status, Code: code, Msg: msg} }

var errBadLogin = errf(401, "invalid_credentials", "wrong email or password")

const (
	maxFailures     = 5
	failWindow      = 15 * time.Minute
	lockFor         = 15 * time.Minute
	maxSessionsEach = 20
)

// Service ties the store, keys and settings together.
type Service struct {
	Cfg   Config
	Store *Store
	Keys  *Keys
	Now   func() time.Time
	Audit *slog.Logger

	fmu   sync.Mutex
	fails map[string][]time.Time // account id, or unknownKey of an address without one -> recent failures
	locks map[string]time.Time   // the same keys -> locked until

	// unknownSecret keys unknownKey; random per process and never stored.
	unknownSecret [32]byte

	// hubAud is the audience list the federation hub pushed (hub.go, phase A2b).
	hubAud hubAudiences

	// email is email verification (email.go); nil = off.
	email *emailState
}

// NewService builds a Service.
func NewService(cfg Config, st *Store, k *Keys, audit *slog.Logger) *Service {
	s := &Service{Cfg: cfg, Store: st, Keys: k, Now: time.Now, Audit: audit, fails: map[string][]time.Time{}, locks: map[string]time.Time{}}
	// SECURITY: crypto/rand.Read never fails on supported systems (it stops the program instead), so the secret is
	// never left at zero (CWE-330).
	_, _ = rand.Read(s.unknownSecret[:])
	warmDummyHash() // SECURITY: the first sign-in for an unknown address must not take longer than later ones (CWE-208)
	return s
}

// unknownPrefix starts every unknownKey; account ids start with "acct_", so the two never meet.
const unknownPrefix = "unknown:"

// unknownKey is the failure counter of a normalized address e that has no account.
//
// SECURITY: without it only real accounts would ever answer "locked", which told a stranger which addresses exist
// (CWE-204). The address is reduced to one of 65,536 counters, so a flood of made-up addresses cannot grow the maps
// (CWE-770) or push another address's count out. Two addresses may share a counter, which only makes an address
// without an account lock earlier; the keyed hash keeps a stranger from choosing such pairs (CWE-407).
func (s *Service) unknownKey(e string) string {
	m := hmac.New(sha256.New, s.unknownSecret[:])
	m.Write([]byte(e))
	return unknownPrefix + hex.EncodeToString(m.Sum(nil)[:2])
}

// auditID is the account id written to the audit trail for a failure counter: never a counter name.
func auditID(key string) string {
	if strings.HasPrefix(key, unknownPrefix) {
		return "unknown"
	}
	return key
}

func (s *Service) audit(event string, attrs ...any) {
	s.Audit.Info("account_event", append([]any{"event", event}, attrs...)...)
}

// cleanName keeps a display name of at most 64 printable characters.
func cleanName(n string) (string, *Error) {
	n = strings.TrimSpace(n)
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > 64 {
		return "", errf(400, "invalid_name", "the name must be at most 64 characters")
	}
	for _, r := range n {
		if r < ' ' || r == 0x7f {
			return "", errf(400, "invalid_name", "the name has control characters")
		}
	}
	return n, nil
}

func (s *Service) publicKeys() map[string]ed25519.PublicKey { return s.Keys.PublicKeys() }

// Register creates an account when sign-up is open.
func (s *Service) Register(email, password, name, ip string) (*Account, *Error) {
	if !s.Cfg.SignupOpen {
		return nil, errf(403, "signup_closed", "sign-up is closed on this service")
	}
	return s.create(email, password, name, false, ip)
}

// AdminCreate creates an account with a one-time password that the person must change.
func (s *Service) AdminCreate(email, name, ip string) (*Account, string, *Error) {
	pw := randomToken("")[:20]
	a, err := s.create(email, pw, name, true, ip)
	return a, pw, err
}

func (s *Service) create(email, password, name string, mustChange bool, ip string) (*Account, *Error) {
	e := NormalizeEmail(email)
	if e == "" {
		return nil, errf(400, "invalid_email", "enter a valid email address")
	}
	n, nerr := cleanName(name)
	if nerr != nil {
		return nil, nerr
	}
	if why := CheckPassword(password, e); why != "" {
		return nil, errf(400, "weak_password", why)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, errf(500, "internal", "could not create the account")
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if len(s.Store.accounts) >= s.Cfg.MaxAccounts {
		return nil, errf(403, "full", "this service has no room for new accounts")
	}
	if s.Store.byEmail[e] != nil {
		// SECURITY-WARNING: telling a registrant the email is taken reveals that it exists. Accepted
		// because sign-up is closed by default and per-IP limited; the sign-in path never reveals it.
		return nil, errf(409, "exists", "an account with that email already exists")
	}
	now := s.Now().Unix()
	a := &Account{ID: randomID("acct_", 26), Email: e, Name: n, Hash: hash, Created: now, MustChange: mustChange}
	s.Store.accounts[a.ID] = a
	s.Store.byEmail[e] = a
	if err := s.Store.saveLocked(); err != nil {
		delete(s.Store.accounts, a.ID)
		delete(s.Store.byEmail, e)
		return nil, errf(500, "internal", "could not save the account")
	}
	s.audit("account_created", "account", a.ID, "by_operator", mustChange, "ip", ip)
	return a, nil
}

// locked reports whether an account id (or unknownKey) is locked and for how many seconds.
func (s *Service) locked(id string) int {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if until, ok := s.locks[id]; ok {
		if d := until.Sub(s.Now()); d > 0 {
			return int(d.Seconds()) + 1
		}
		delete(s.locks, id)
	}
	return 0
}

// fail counts one failed sign-in for an account id (or unknownKey) and locks it at maxFailures.
func (s *Service) fail(id, ip string) {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	now := s.Now()
	keep := []time.Time{}
	for _, t := range s.fails[id] {
		if now.Sub(t) < failWindow {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	s.fails[id] = keep
	if len(keep) >= maxFailures {
		s.locks[id] = now.Add(lockFor)
		delete(s.fails, id)
		s.audit("account_locked", "account", auditID(id), "ip", ip)
	}
}

// Authenticate checks email, password and (when enabled) the TOTP code.
//
// SECURITY: an address without an account takes the same path as one with an account (counter, lock, one password
// hash), so status, text, Retry-After and time are the same for both (CWE-204, CWE-208, ASVS V2.2).
func (s *Service) Authenticate(email, password, code, ip string) (*Account, *Error) {
	e := NormalizeEmail(email)
	s.Store.mu.Lock()
	a := s.Store.byEmail[e]
	var hash string
	var disabled bool
	if a != nil {
		hash, disabled = a.Hash, a.Disabled // copied under the lock (no data race)
	}
	s.Store.mu.Unlock()
	key := s.unknownKey(e) // computed for every address, so that it adds no time difference
	if a != nil {
		key = a.ID
	}
	if sec := s.locked(key); sec > 0 {
		// Still run a hash so a locked account answers in the same time (CWE-208).
		VerifyPassword(password, "")
		s.audit("sign_in_refused", "account", auditID(key), "reason", "locked", "ip", ip)
		return nil, &Error{Status: 429, Code: "locked", Msg: "too many failed sign-ins; try again later", RetryAfter: sec}
	}
	ok := VerifyPassword(password, hash) // hash "" runs the dummy hash
	if a == nil || !ok || disabled {
		s.fail(key, ip)
		s.audit("sign_in_failed", "account", auditID(key), "ip", ip)
		return nil, errBadLogin
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if a.TOTP != "" {
		if code == "" {
			return nil, errf(401, "totp_required", "enter the 6-digit code from your authenticator app")
		}
		step := CheckTOTP(a.TOTP, code, a.TOTPLastStep, s.Now())
		if step == 0 {
			s.fail(a.ID, ip) // fmu, not Store.mu: no lock-order problem
			s.audit("sign_in_failed", "account", a.ID, "reason", "totp", "ip", ip)
			return nil, errf(401, "invalid_code", "that code is wrong or was already used")
		}
		a.TOTPLastStep = step
	}
	a.LastLogin = s.Now().Unix()
	_ = s.Store.saveLocked()
	s.audit("sign_in", "account", a.ID, "totp", a.TOTP != "", "ip", ip)
	return a, nil
}

// NewSession signs an app install in and returns its first refresh token.
func (s *Service) NewSession(a *Account, client, device string, scopes []string, ip string) (string, *Session, *Error) {
	dev, derr := cleanName(device)
	if derr != nil {
		return "", nil, derr
	}
	if dev == "" {
		dev = clientName(client)
	}
	rt := randomToken("p2prt_")
	now := s.Now()
	x := &Session{ID: randomID("ses_", 16), AccountID: a.ID, Client: client, Device: dev, Created: now.Unix(), LastUsed: now.Unix(),
		Expires: now.Add(time.Duration(s.Cfg.SessionDays) * 24 * time.Hour).Unix(), Digest: digest(rt), Scopes: scopes}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	s.Store.pruneLocked(now)
	// SECURITY: at most maxSessionsEach per account; the least recently used goes (CWE-400).
	mine := []*Session{}
	for _, o := range s.Store.sessions {
		if o.AccountID == a.ID {
			mine = append(mine, o)
		}
	}
	if len(mine) >= maxSessionsEach {
		sort.Slice(mine, func(i, j int) bool { return mine[i].LastUsed < mine[j].LastUsed })
		for _, o := range mine[:len(mine)-maxSessionsEach+1] {
			s.Store.endSessionLocked(o, now) // PRC-B-39: its gateway tokens are revoked too
		}
	}
	s.Store.addSessionLocked(x)
	if err := s.Store.saveLocked(); err != nil {
		s.Store.dropSessionLocked(x)
		return "", nil, errf(500, "internal", "could not save the session")
	}
	s.audit("session_created", "account", a.ID, "session", x.ID, "client", client, "ip", ip)
	return rt, x, nil
}

func clientName(id string) string {
	if n, ok := NativeClients[id]; ok {
		return n
	}
	return id
}

// Refresh rotates a refresh token. It returns the session and the new refresh token.
// The audience and scopes the caller will ask for are checked first, so a bad request never
// rotates (and so never loses) the app's refresh token.
func (s *Service) Refresh(rt, client, ip, audience string, scopes []string) (*Session, string, *Error) {
	bad := errf(400, "invalid_grant", "the sign-in has ended; sign in again")
	if !strings.HasPrefix(rt, "p2prt_") || len(rt) > 100 {
		return nil, "", bad
	}
	d := digest(rt)
	now := s.Now()
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	x := s.Store.byDigest[d]
	if x == nil {
		return nil, "", bad
	}
	if x.Digest != d {
		// SECURITY: an old, already rotated token came back: someone copied it. End the session for
		// both the thief and the real app (RFC 9700 4.14.2).
		s.Store.endSessionLocked(x, now) // PRC-B-39: the thief's live gateway tokens are revoked too
		_ = s.Store.saveLocked()
		s.audit("refresh_reuse_detected", "account", x.AccountID, "session", x.ID, "ip", ip)
		return nil, "", bad
	}
	a := s.Store.accounts[x.AccountID]
	if x.Client != client || x.Expires <= now.Unix() || a == nil || a.Disabled {
		return nil, "", bad
	}
	if e := s.checkGrant(x, audience, scopes); e != nil {
		return nil, "", e
	}
	// SECURITY: an operator-made one-time password only opens the account API until the person
	// picks their own; no gateway token before that (NIST IA-5(1)(f)).
	if a.MustChange && audience != s.Cfg.Issuer {
		return nil, "", errf(403, "password_change_required", "choose your own password first")
	}
	nrt := randomToken("p2prt_")
	x.Retired = append(x.Retired, x.Digest)
	if len(x.Retired) > maxRetired {
		delete(s.Store.byDigest, x.Retired[0])
		x.Retired = x.Retired[1:]
	}
	x.Digest = digest(nrt)
	x.LastUsed = now.Unix()
	s.Store.byDigest[x.Digest] = x
	if err := s.Store.saveLocked(); err != nil {
		return nil, "", errf(500, "internal", "could not save the session")
	}
	return x, nrt, nil
}

// RevokeRefresh ends the session that holds rt (RFC 7009: unknown tokens are not an error).
func (s *Service) RevokeRefresh(rt, client, ip string) {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if x := s.Store.byDigest[digest(rt)]; x != nil && x.Client == client {
		s.Store.endSessionLocked(x, s.Now()) // PRC-B-39: sign-out also revokes the session's gateway tokens
		_ = s.Store.saveLocked()
		s.audit("session_ended", "account", x.AccountID, "session", x.ID, "ip", ip)
	}
}

// checkGrant checks that a session may get a token for audience with scopes.
func (s *Service) checkGrant(x *Session, audience string, scopes []string) *Error {
	if !ValidAudience(audience, s.Cfg.Issuer) {
		return errf(400, "invalid_target", "the resource must be a gateway id")
	}
	// SECURITY: with ACCOUNTS_AUDIENCES=hub, tokens only for gateways the hub lists (NIST AC-3,
	// ADR-030 A2b); checked before a refresh token rotates, so a refusal never costs the app its session.
	if audience != s.Cfg.Issuer && !s.hubAudienceAllowed(audience) {
		return errf(400, "invalid_target", "this account service only issues tokens for gateways its hub lists")
	}
	for _, sc := range s.scopesFor(x, audience, scopes) {
		// SECURITY: a token never carries more than the session was granted (least privilege, NIST AC-6).
		if !contains(x.Scopes, sc) {
			return errf(400, "invalid_scope", "the sign-in was not granted "+sc)
		}
		// "account" works only against this service, never at a gateway.
		if sc == "account" && audience != s.Cfg.Issuer {
			return errf(400, "invalid_scope", "account scope is only for this service")
		}
		// SECURITY (NR-16): "operate" names a directory audience; asking for it at this service itself is refused.
		if sc == OperateScope && audience == s.Cfg.Issuer {
			return errf(400, "invalid_scope", "operate scope is only for a directory")
		}
		// SECURITY (PRC-B-31): "contribute" binds node keys at a gateway; asking for it at this service is refused.
		if sc == ContributeScope && audience == s.Cfg.Issuer {
			return errf(400, "invalid_scope", "contribute scope is only for a gateway")
		}
	}
	return nil
}

// scopesFor is the scope list a token gets: the requested ones, or else the session's own
// (without "account" for a gateway).
func (s *Service) scopesFor(x *Session, audience string, want []string) []string {
	if len(want) > 0 {
		return want
	}
	out := []string{}
	for _, sc := range x.Scopes {
		// SECURITY (NR-16): "operate" is never added by default, only when the caller names it, so a gateway token
		// asked for without scopes does not carry it (older gateways refuse unknown scopes; least privilege, AC-6).
		// SECURITY (PRC-B-31): the same for "contribute": only in a token that names it.
		if MFAOnlyScope(sc) {
			continue
		}
		if sc != "account" || audience == s.Cfg.Issuer {
			out = append(out, sc)
		}
	}
	return out
}

// IssueAccess makes an access token for one audience with scopes that the session holds.
func (s *Service) IssueAccess(x *Session, audience string, want []string) (string, []string, *Error) {
	if e := s.checkGrant(x, audience, want); e != nil {
		return "", nil, e
	}
	scopes := s.scopesFor(x, audience, want)
	sub := s.Keys.PairwiseSubject(x.AccountID, audience)
	// PRC-B-39: gateway tokens carry the pairwise session id, so ending this session revokes them (CWE-613).
	sid := s.Keys.PairwiseSession(x.ID, audience)
	if audience == s.Cfg.Issuer {
		sub, sid = x.AccountID, x.ID
	}
	now := s.Now()
	tok, err := s.Keys.Sign(Claims{Iss: s.Cfg.Issuer, Sub: sub, Aud: audience, Iat: now.Unix(), Exp: now.Add(s.Cfg.AccessTTL).Unix(),
		Jti: randomID("", 16), Scope: strings.Join(scopes, " "), ClientID: x.Client, Sid: sid})
	if err != nil {
		return "", nil, errf(500, "internal", "could not sign the token")
	}
	return tok, scopes, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// SessionFor returns a live session by id for an account.
func (s *Service) SessionFor(accountID, sid string) (*Session, *Account) {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	x := s.Store.sessions[sid]
	a := s.Store.accounts[accountID]
	if x == nil || a == nil || x.AccountID != accountID || a.Disabled || x.Expires <= s.Now().Unix() {
		return nil, nil
	}
	return x, a
}

// Sessions lists an account's sessions, newest use first.
func (s *Service) Sessions(accountID string) []Session {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	out := []Session{}
	for _, x := range s.Store.sessions {
		if x.AccountID == accountID {
			c := *x
			c.Digest, c.Retired = "", nil
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastUsed > out[j].LastUsed })
	return out
}

// EndSession ends one of an account's sessions by id.
func (s *Service) EndSession(accountID, sid, ip string) bool {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	x := s.Store.sessions[sid]
	if x == nil || x.AccountID != accountID {
		return false
	}
	s.Store.endSessionLocked(x, s.Now()) // PRC-B-39
	_ = s.Store.saveLocked()
	s.audit("session_ended", "account", accountID, "session", sid, "ip", ip)
	return true
}

// ChangePassword checks the current password, sets the new one and ends every other session.
func (s *Service) ChangePassword(accountID, keepSession, current, next, ip string) *Error {
	s.Store.mu.Lock()
	a := s.Store.accounts[accountID]
	var hash0, email string
	if a != nil {
		hash0, email = a.Hash, a.Email // copied under the lock (no data race)
	}
	s.Store.mu.Unlock()
	if a == nil || !VerifyPassword(current, hash0) {
		if a != nil {
			s.fail(a.ID, ip)
		}
		return errf(403, "invalid_credentials", "the current password is wrong")
	}
	if why := CheckPassword(next, email); why != "" {
		return errf(400, "weak_password", why)
	}
	if current == next {
		return errf(400, "weak_password", "choose a password you have not used here")
	}
	hash, err := HashPassword(next)
	if err != nil {
		return errf(500, "internal", "could not change the password")
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a.Hash = hash
	a.MustChange = false
	keep := s.Store.sessions[keepSession]
	s.Store.revokeAccountLocked(a.ID, s.Now())
	if keep != nil && keep.AccountID == a.ID {
		s.Store.addSessionLocked(keep)
	}
	if err := s.Store.saveLocked(); err != nil {
		return errf(500, "internal", "could not save the change")
	}
	s.audit("password_changed", "account", a.ID, "kept_session", keepSession, "ip", ip)
	return nil
}

// TOTPSetup starts two-step sign-in and returns the secret and its otpauth URI.
func (s *Service) TOTPSetup(accountID string) (string, string, *Error) {
	sec, err := NewTOTPSecret()
	if err != nil {
		return "", "", errf(500, "internal", "could not create a secret")
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[accountID]
	if a == nil {
		return "", "", errf(404, "not_found", "no such account")
	}
	if a.TOTP != "" {
		return "", "", errf(409, "totp_on", "two-step sign-in is already on")
	}
	a.TOTPPending = sec
	if err := s.Store.saveLocked(); err != nil {
		return "", "", errf(500, "internal", "could not save")
	}
	host := strings.TrimPrefix(strings.TrimPrefix(s.Cfg.Issuer, "https://"), "http://")
	return sec, TOTPURI("P2P-AI ("+host+")", a.Email, sec), nil
}

// TOTPEnable turns two-step sign-in on after one correct code.
func (s *Service) TOTPEnable(accountID, code, ip string) *Error {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[accountID]
	if a == nil || a.TOTPPending == "" {
		return errf(409, "no_setup", "start the setup first")
	}
	step := CheckTOTP(a.TOTPPending, code, 0, s.Now())
	if step == 0 {
		return errf(400, "invalid_code", "that code is wrong")
	}
	a.TOTP, a.TOTPPending, a.TOTPLastStep = a.TOTPPending, "", step
	if err := s.Store.saveLocked(); err != nil {
		return errf(500, "internal", "could not save")
	}
	s.audit("totp_enabled", "account", a.ID, "ip", ip)
	return nil
}

// TOTPDisable turns two-step sign-in off; it needs the password and a current code.
func (s *Service) TOTPDisable(accountID, password, code, ip string) *Error {
	s.Store.mu.Lock()
	a := s.Store.accounts[accountID]
	var on bool
	var hash0 string
	if a != nil {
		on, hash0 = a.TOTP != "", a.Hash
	}
	s.Store.mu.Unlock()
	if a == nil || !on {
		return errf(409, "totp_off", "two-step sign-in is off")
	}
	if !VerifyPassword(password, hash0) {
		s.fail(a.ID, ip)
		return errf(403, "invalid_credentials", "the password is wrong")
	}
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	if a.TOTP == "" {
		return errf(409, "totp_off", "two-step sign-in is off")
	}
	step := CheckTOTP(a.TOTP, code, a.TOTPLastStep, s.Now())
	if step == 0 {
		return errf(400, "invalid_code", "that code is wrong or was already used")
	}
	a.TOTP, a.TOTPLastStep = "", 0
	if err := s.Store.saveLocked(); err != nil {
		return errf(500, "internal", "could not save")
	}
	s.audit("totp_disabled", "account", a.ID, "ip", ip)
	return nil
}

// PublicAccount is what the account API and the admin list show.
type PublicAccount struct {
	ID         string `json:"id"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	Created    int64  `json:"created"`
	LastLogin  int64  `json:"last_login"`
	Disabled   bool   `json:"disabled"`
	TOTP       bool   `json:"totp"`
	MustChange bool   `json:"must_change"`
	Passkeys   int    `json:"passkeys"`
	// EmailVerified reports a confirmed address (email.go).
	EmailVerified bool `json:"email_verified"`
}

// View returns the public view of an account.
func View(a *Account) PublicAccount {
	return PublicAccount{ID: a.ID, Email: a.Email, Name: a.Name, Created: a.Created, LastLogin: a.LastLogin, Disabled: a.Disabled, TOTP: a.TOTP != "", MustChange: a.MustChange, Passkeys: len(a.Passkeys), EmailVerified: a.EmailVerified != 0}
}

// Account returns a copy of an account's public view.
func (s *Service) Account(id string) (PublicAccount, bool) {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[id]
	if a == nil {
		return PublicAccount{}, false
	}
	return View(a), true
}

// List returns every account's public view, oldest first.
func (s *Service) List() []PublicAccount {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	out := []PublicAccount{}
	for _, a := range s.Store.accounts {
		out = append(out, View(a))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created < out[j].Created || out[i].Created == out[j].Created && out[i].ID < out[j].ID
	})
	return out
}

// SetDisabled disables or enables an account; disabling ends every session.
func (s *Service) SetDisabled(id string, disabled bool, ip string) *Error {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[id]
	if a == nil {
		return errf(404, "not_found", "no such account")
	}
	a.Disabled = disabled
	if disabled {
		s.Store.revokeAccountLocked(id, s.Now())
	}
	if err := s.Store.saveLocked(); err != nil {
		return errf(500, "internal", "could not save")
	}
	s.audit(map[bool]string{true: "account_disabled", false: "account_enabled"}[disabled], "account", id, "ip", ip)
	return nil
}

// Delete removes an account and every session.
func (s *Service) Delete(id, ip string) *Error {
	s.Store.mu.Lock()
	defer s.Store.mu.Unlock()
	a := s.Store.accounts[id]
	if a == nil {
		return errf(404, "not_found", "no such account")
	}
	s.Store.revokeAccountLocked(id, s.Now())
	delete(s.Store.accounts, id)
	delete(s.Store.byEmail, a.Email)
	for _, pk := range a.Passkeys {
		delete(s.Store.byCred, pk.ID)
	}
	if err := s.Store.saveLocked(); err != nil {
		return errf(500, "internal", "could not save")
	}
	s.audit("account_deleted", "account", id, "ip", ip)
	return nil
}

// String is never used to print secrets; it exists so a Service in a log shows nothing sensitive.
func (s *Service) String() string { return fmt.Sprintf("accounts.Service{issuer=%s}", s.Cfg.Issuer) }
