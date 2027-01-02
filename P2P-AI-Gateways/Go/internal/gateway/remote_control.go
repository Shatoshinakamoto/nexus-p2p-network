// remote_control.go — SHP-N9 first slice: a phone or browser paired with a key follows that key's agent runs and
// answers their held approvals (docs/features/remote-control.md; docs/roadmap/SHEPRD-CONCEPTS-PLAN.md).
// GATEWAY_REMOTE_CONTROL, off by default.
//
// Two sides:
//
//	host (the key holder, Authorization: Bearer)          phone (no API key, a cookie after pairing)
//	POST   /v1/remote/pairings            -> code          GET  /remote, /remote/remote.js, /remote/remote.css
//	GET    /v1/remote/pairings                             POST /remote/api/claim   {code, device_name}
//	POST   /v1/remote/pairings/{id}/confirm                POST /remote/api/confirm
//	DELETE /v1/remote/pairings/{id}                        GET  /remote/api/state
//	GET    /v1/remote/devices                              POST /remote/api/decide
//	DELETE /v1/remote/devices/{id}                         POST /remote/api/forget
//
// Pairing (dual approval): the host asks for a one-time code; the phone enters it and is shown a 6-digit number;
// the person presses "pair" on the phone AND types that number into the host's confirm call. Only then does the
// phone see anything. The host API never returns the number, so the host cannot confirm a phone it is not looking at
// (for example a stranger who saw the code and entered it first).
//
// Inputs / trust boundaries: everything under /remote is reachable without an API key, so the code, device name,
// cookie, headers and bodies are hostile input. The tool arguments shown on the phone come from a model (untrusted;
// the page writes them with textContent only).
//
// SECURITY controls:
//   - Off by default; when off every route answers 404 (NIST CM-7, CWE-1188).
//   - Deny by default: a phone may approve only write tools of the project workspace; exec, internet, connector,
//     tool-share and unknown tools (everything that could push code or open a pull request) need the host's
//     allow_publish at confirm time. Rejecting is always allowed (NIST AC-3, AC-6, OWASP LLM06).
//   - A phone acts only for the key that paired it: only that key's own runs, and the key is looked up again on every
//     request, so deleting the key ends the phone's access (CWE-639, CWE-613). It gets no other API.
//   - Codes: 8 random characters (about 39 bits), 5 minutes, one use; wrong codes count toward the address lock-out
//     and a per-address and a gateway-wide window (CWE-307, NIST AC-7). Three wrong check numbers drop the pairing.
//   - Sessions: 32 random bytes in a __Host- cookie (HttpOnly, Secure, SameSite=Strict), only its SHA-256 kept;
//     30 days at most, 7 days unused; revocable by the host and by the phone (CWE-384, CWE-522).
//   - CSRF: every phone POST needs a same-origin Origin header, a JSON body and (once paired) the session's CSRF token
//     (CWE-352). No CORS headers are sent.
//   - Transport: the phone routes refuse plain HTTP from anything but this machine or a trusted proxy that says it
//     received HTTPS (CWE-319).
//   - Strict CSP, no inline script, no third-party origin (CWE-79, CWE-1021).
//   - Bounded memory (CWE-770). Nothing is written to disk: a restart unpairs every phone (fail closed).
//   - Audit lines for pairing, revoking and decisions, without codes, tokens or arguments (NIST AU-2, CWE-532).
//
// Not here: push notifications (none are sent) and free-text questions (agent runs have no ask-the-person tool).
// Dependencies: Go standard library only.
package gateway

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

//go:embed assets/remote.html assets/remote.js assets/remote.css
var remoteAssets embed.FS

const (
	remoteHostPrefix = "/v1/remote/"
	remoteCookie     = "__Host-p2p_remote"
	remoteCSRFHeader = "X-P2P-Remote"
	// remoteAlphabet has no 0/O, 1/I/L or U, so a code read aloud or typed on a phone is not mistaken.
	remoteAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
	remoteCodeLen  = 8

	remoteMaxPendingPerKey = 3
	remoteMaxPending       = 100
	remoteMaxDevicesPerKey = 10
	remoteMaxDevices       = 500
	remoteMaxCheckTries    = 3
	remoteMaxWrongPerAddr  = 5
	remoteMaxWrongTotal    = 50
	remoteMaxBody          = 4 << 10
	remoteMaxRuns          = 20

	// remoteCSP: own scripts, styles and fetch only; no inline code, no framing, no form posts.
	remoteCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

// Lifetimes. Variables so tests can shorten them.
var (
	remotePairingTTL  = 5 * time.Minute
	remoteDeviceTTL   = 30 * 24 * time.Hour
	remoteDeviceIdle  = 7 * 24 * time.Hour
	remoteWrongWindow = 10 * time.Minute
)

// remoteDevice is one phone, pending until both sides confirmed. Only digests of secrets are kept.
type remoteDevice struct {
	ID, KeyID, Name  string
	codeSHA          string // set until a phone claims the code
	tokenSHA         string // set once a phone claimed it
	csrf, check      string
	hostOK, phoneOK  bool
	allowPublish     bool
	checkTries       int
	Created, Expires time.Time // Expires: end of the pairing window, then of the session
	LastSeen         time.Time
}

func (d *remoteDevice) active() bool { return d.hostOK && d.phoneOK }

// remoteStore holds pairings and devices in memory. The zero value is not usable; see newRemoteStore.
type remoteStore struct {
	mu      sync.Mutex
	devices map[string]*remoteDevice // by id
	wrong   []remoteWrong            // wrong codes inside the window
	now     func() time.Time
}

type remoteWrong struct {
	addr string
	at   time.Time
}

func newRemoteStore() *remoteStore {
	return &remoteStore{devices: map[string]*remoteDevice{}, now: time.Now}
}

// pruneLocked drops expired pairings and sessions. Caller holds s.mu.
func (s *remoteStore) pruneLocked() {
	now := s.now()
	for id, d := range s.devices {
		if !now.Before(d.Expires) || (d.active() && now.Sub(d.LastSeen) > remoteDeviceIdle) {
			delete(s.devices, id)
		}
	}
	keep := s.wrong[:0]
	for _, w := range s.wrong {
		if now.Sub(w.at) < remoteWrongWindow {
			keep = append(keep, w)
		}
	}
	s.wrong = keep
}

// count returns how many pending and active records key has, and the totals. Caller holds s.mu.
func (s *remoteStore) countLocked(key string) (pendingKey, pending, activeKey, active int) {
	for _, d := range s.devices {
		mine := d.KeyID == key
		if d.active() {
			active++
			if mine {
				activeKey++
			}
		} else {
			pending++
			if mine {
				pendingKey++
			}
		}
	}
	return
}

// remoteCode draws a code without modulo bias from the system CSPRNG (NIST SC-13, CWE-338).
func remoteCode() (string, error) {
	var b strings.Builder
	for i := 0; i < remoteCodeLen; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(remoteAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(remoteAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// normalizeRemoteCode upper-cases a typed code and drops spaces and dashes; "" when it cannot be a code.
func normalizeRemoteCode(s string) string {
	if len(s) > 32 {
		return ""
	}
	s = strings.NewReplacer(" ", "", "-", "").Replace(strings.ToUpper(s))
	if len(s) != remoteCodeLen || strings.Trim(s, remoteAlphabet) != "" {
		return ""
	}
	return s
}

// isRemotePath reports whether p belongs to this file.
func isRemotePath(p string) bool {
	return p == "/remote" || strings.HasPrefix(p, "/remote/") || strings.HasPrefix(p, remoteHostPrefix)
}

// handleRemote routes the host API and the phone page.
func (g *Gateway) handleRemote(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	// SECURITY: off means the routes do not exist (NIST CM-7).
	if g.remote == nil || g.agents == nil || g.projects == nil {
		return newErr(404, "not found", "not_found")
	}
	if strings.HasPrefix(r.URL.Path, remoteHostPrefix) {
		return g.remoteHost(w, r, ip)
	}
	return g.remotePhone(w, r, ip)
}

// ------------------------------------------------------------------ host side

// remoteHost serves /v1/remote/*.
//
// SECURITY: an API key in a header (never the cookie, so no CSRF); user and admin keys only; each key sees and
// removes only its own pairings and devices (CWE-639).
func (g *Gateway) remoteHost(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	// SECURITY: the phone's access is re-checked by looking the key up by id, so a credential that has no such record
	// (a universal account token) cannot pair (fail closed).
	if (k.Role != "user" && k.Role != "admin") || g.Keys.lookup(k.ID) == nil {
		return newErr(403, "only a gateway API key (role user or admin) can pair a phone", "forbidden")
	}
	s := g.remote
	rest := strings.TrimPrefix(r.URL.Path, remoteHostPrefix)
	kind, tail, _ := strings.Cut(rest, "/")
	id, action, _ := strings.Cut(tail, "/")
	switch {
	case kind == "pairings" && id == "" && r.Method == http.MethodPost:
		if e := g.enforce(k); e != nil {
			return e
		}
		return s.startPairing(w, k)
	case (kind == "pairings" || kind == "devices") && tail == "" && r.Method == http.MethodGet:
		return ok(w, Map{"object": "list", "data": s.list(k.ID, kind == "devices")})
	case (kind == "pairings" || kind == "devices") && id != "" && action == "" && r.Method == http.MethodDelete:
		if !s.remove(k.ID, id) {
			return newErr(404, "no such pairing or device", "not_found")
		}
		log.Printf("remote control: key %s revoked device %s", k.ID, id)
		return ok(w, Map{"id": id, "deleted": true})
	case kind == "pairings" && id != "" && action == "confirm" && r.Method == http.MethodPost:
		if e := g.enforce(k); e != nil {
			return e
		}
		body, e := g.readBodyLimit(w, r, remoteMaxBody)
		if e != nil {
			return e
		}
		return s.hostConfirm(w, k.ID, id, body)
	}
	return newErr(404, "not found", "not_found")
}

func (s *remoteStore) startPairing(w http.ResponseWriter, k *APIKey) *apiErr {
	code, err := remoteCode()
	if err != nil {
		return newErr(500, "internal error", "internal") // fail closed: no code without randomness
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	pk, p, ak, a := s.countLocked(k.ID)
	if pk >= remoteMaxPendingPerKey || p >= remoteMaxPending {
		return newErr(429, "too many open pairings; confirm or delete one", "too_many_pairings")
	}
	if ak >= remoteMaxDevicesPerKey || a >= remoteMaxDevices {
		return newErr(409, "too many paired devices; revoke one", "too_many_devices")
	}
	now := s.now()
	d := &remoteDevice{ID: "rdv_" + randHex(16), KeyID: k.ID, codeSHA: sha256Hex([]byte(code)),
		Created: now, Expires: now.Add(remotePairingTTL)}
	s.devices[d.ID] = d
	log.Printf("remote control: key %s opened pairing %s", k.ID, d.ID)
	send(w, 201, Map{"pairing_id": d.ID, "code": code[:4] + "-" + code[4:], "expires_at": d.Expires.Unix(),
		"page": "/remote"}, nil)
	return nil
}

// list returns key's pending pairings or paired devices, oldest first. No code, check number or token digest.
func (s *remoteStore) list(key string, active bool) []Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	var ds []*remoteDevice
	for _, d := range s.devices {
		if d.KeyID == key && d.active() == active {
			ds = append(ds, d)
		}
	}
	sort.Slice(ds, func(i, j int) bool {
		if !ds[i].Created.Equal(ds[j].Created) {
			return ds[i].Created.Before(ds[j].Created)
		}
		return ds[i].ID < ds[j].ID
	})
	out := []Map{}
	for _, d := range ds {
		m := Map{"id": d.ID, "device_name": d.Name, "created_at": d.Created.Unix(), "expires_at": d.Expires.Unix()}
		if active {
			m["allow_publish"], m["last_seen_at"] = d.allowPublish, d.LastSeen.Unix()
		} else {
			m["state"] = "waiting_for_phone"
			if d.tokenSHA != "" {
				m["state"] = "waiting_for_confirmation"
				m["host_confirmed"], m["phone_confirmed"] = d.hostOK, d.phoneOK
			}
		}
		out = append(out, m)
	}
	return out
}

func (s *remoteStore) remove(key, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil || d.KeyID != key {
		return false
	}
	delete(s.devices, id)
	return true
}

// activateLocked turns a doubly confirmed pairing into a session. Caller holds s.mu.
func (s *remoteStore) activateLocked(d *remoteDevice) {
	if !d.active() {
		return
	}
	now := s.now()
	d.Expires, d.LastSeen, d.check = now.Add(remoteDeviceTTL), now, ""
	log.Printf("remote control: key %s paired device %s (allow_publish=%t)", d.KeyID, d.ID, d.allowPublish)
}

// hostConfirm is the host's half of the dual approval: {check, allow_publish?}.
func (s *remoteStore) hostConfirm(w http.ResponseWriter, key, id string, body Map) *apiErr {
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for f := range body {
		if f != "check" && f != "allow_publish" {
			return bad("unknown field " + safeField(f))
		}
	}
	check, isStr := body["check"].(string)
	if !isStr || len(check) > 16 {
		return bad("check is the 6-digit number shown on the phone")
	}
	publish, isBool := body["allow_publish"].(bool)
	if _, present := body["allow_publish"]; present && !isBool {
		return bad("allow_publish must be true or false")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	d := s.devices[id]
	if d == nil || d.KeyID != key || d.active() {
		return newErr(404, "no such open pairing", "not_found")
	}
	if d.tokenSHA == "" {
		return newErr(409, "no phone has entered the code yet", "not_claimed")
	}
	if subtle.ConstantTimeCompare([]byte(strings.ReplaceAll(check, " ", "")), []byte(d.check)) != 1 {
		d.checkTries++
		if d.checkTries >= remoteMaxCheckTries {
			delete(s.devices, id)
			log.Printf("remote control: key %s pairing %s dropped after wrong check numbers", key, id)
			return newErr(409, "wrong number three times; the pairing is cancelled, start again", "pairing_cancelled")
		}
		return newErr(409, "that is not the number the phone shows", "check_mismatch")
	}
	d.hostOK, d.allowPublish = true, publish
	s.activateLocked(d)
	return ok(w, Map{"id": d.ID, "device_name": d.Name, "paired": d.active(), "allow_publish": d.allowPublish})
}

// ------------------------------------------------------------------ phone side

// remoteSecure reports whether the browser's connection is protected: TLS here, this machine itself, or a trusted
// proxy that says it got HTTPS. SECURITY: a header from anyone else is ignored (CWE-348, CWE-319).
func (g *Gateway) remoteSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	if len(g.Cfg.TrustedProxies) > 0 && trusted(g.Cfg.TrustedProxies, a) {
		return r.Header.Get("X-Forwarded-Proto") == "https"
	}
	return a.Unmap().IsLoopback()
}

// sameOrigin requires an Origin header naming this host. SECURITY: browsers set Origin on every POST and a page
// cannot forge it (CWE-352); "null" and a missing header are refused.
func sameOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func remoteHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", remoteCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
}

var remoteFiles = map[string][2]string{
	"/remote":            {"assets/remote.html", "text/html; charset=utf-8"},
	"/remote/remote.js":  {"assets/remote.js", "text/javascript; charset=utf-8"},
	"/remote/remote.css": {"assets/remote.css", "text/css; charset=utf-8"},
}

// remotePhone serves the page and its API.
func (g *Gateway) remotePhone(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	remoteHeaders(w) // on every answer, errors included
	if !g.remoteSecure(r) {
		return newErr(403, "open this page over HTTPS", "https_required")
	}
	if f, isFile := remoteFiles[r.URL.Path]; isFile {
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		b, err := remoteAssets.ReadFile(f[0])
		if err != nil {
			return newErr(500, "internal error", "internal")
		}
		send(w, 200, b, map[string]string{"Content-Type": f[1]})
		return nil
	}
	action := strings.TrimPrefix(r.URL.Path, "/remote/api/")
	post := action == "claim" || action == "confirm" || action == "decide" || action == "forget"
	switch {
	case action == "state" && r.Method == http.MethodGet:
	case post && r.Method == http.MethodPost:
		// SECURITY: same origin, JSON only and the custom header, before anything is read (CWE-352).
		if !sameOrigin(r) || r.Header.Get(remoteCSRFHeader) == "" ||
			!strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			return newErr(403, "cross-site request refused", "csrf")
		}
	case post || action == "state":
		return newErr(405, "method not allowed", "method_not_allowed")
	default:
		return newErr(404, "not found", "not_found")
	}
	var body Map
	if post {
		var e *apiErr
		if body, e = g.readBodyLimit(w, r, remoteMaxBody); e != nil {
			return e
		}
	}
	if action == "claim" {
		return g.remoteClaim(w, ip, body)
	}
	d, e := g.remoteSession(r)
	if e != nil {
		return e
	}
	if post && subtle.ConstantTimeCompare([]byte(r.Header.Get(remoteCSRFHeader)), []byte(d.csrf)) != 1 {
		return newErr(403, "cross-site request refused", "csrf")
	}
	switch action {
	case "confirm":
		return g.remote.phoneConfirm(w, d.ID)
	case "forget":
		g.remote.remove(d.KeyID, d.ID)
		log.Printf("remote control: device %s of key %s unpaired itself", d.ID, d.KeyID)
		http.SetCookie(w, &http.Cookie{Name: remoteCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return ok(w, Map{"paired": false})
	}
	// SECURITY: from here on only a doubly confirmed device (deny by default).
	if action == "decide" {
		if !d.active() {
			return newErr(403, "pairing is not confirmed yet", "not_paired")
		}
		return g.remoteDecide(w, d, body)
	}
	return g.remoteState(w, d)
}

// remoteSession returns a copy of the device the cookie names, if it and its key are still good.
func (g *Gateway) remoteSession(r *http.Request) (remoteDevice, *apiErr) {
	denied := newErr(401, "this browser is not paired", "not_paired")
	c, err := r.Cookie(remoteCookie)
	if err != nil || len(c.Value) != 64 {
		return remoteDevice{}, denied
	}
	sum := sha256Hex([]byte(c.Value))
	s := g.remote
	s.mu.Lock()
	s.pruneLocked()
	var d remoteDevice
	for _, x := range s.devices {
		if x.tokenSHA != "" && subtle.ConstantTimeCompare([]byte(x.tokenSHA), []byte(sum)) == 1 {
			x.LastSeen = s.now()
			d = *x
		}
	}
	s.mu.Unlock()
	if d.ID == "" {
		return remoteDevice{}, denied
	}
	// SECURITY: the key is looked up again on every request; a deleted key (or an unreachable shared store) ends the
	// phone's access (CWE-613, CWE-636).
	k := g.Keys.lookup(d.KeyID)
	if k == nil || (k.Role != "user" && k.Role != "admin") {
		return remoteDevice{}, denied
	}
	return d, nil
}

// remoteClaim is the phone entering a code: {code, device_name?}.
//
// SECURITY: unauthenticated by design. Wrong codes count toward the address lock-out, a per-address window and a
// gateway-wide window (CWE-307); the answer never says whether a code existed, expired or was used.
func (g *Gateway) remoteClaim(w http.ResponseWriter, ip string, body Map) *apiErr {
	for f := range body {
		if f != "code" && f != "device_name" {
			return newErr(400, "unknown field "+safeField(f), "invalid_request")
		}
	}
	typed, _ := body["code"].(string)
	name, _ := body["device_name"].(string)
	if name == "" {
		name = "phone"
	}
	if !nameRe.MatchString(name) {
		return newErr(400, "device_name: 1 to 64 letters, digits, spaces, . @ _ -", "invalid_request")
	}
	code := normalizeRemoteCode(typed)
	token, csrf := randHex(32), randHex(32)
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return newErr(500, "internal error", "internal")
	}
	check := n.String()
	check = strings.Repeat("0", 6-len(check)) + check

	s := g.remote
	addr := rateKey(ip) // an IPv6 /64 is one source
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	fromAddr := 0
	for _, x := range s.wrong {
		if x.addr == addr {
			fromAddr++
		}
	}
	if fromAddr >= remoteMaxWrongPerAddr || len(s.wrong) >= remoteMaxWrongTotal {
		e := newErr(429, "too many wrong codes; wait and try again", "rate_limit_exceeded")
		e.retry = remoteWrongWindow.Seconds()
		return e
	}
	var d *remoteDevice
	if code != "" {
		sum := sha256Hex([]byte(code))
		for _, x := range s.devices {
			if x.codeSHA != "" && subtle.ConstantTimeCompare([]byte(x.codeSHA), []byte(sum)) == 1 {
				d = x
			}
		}
	}
	if d == nil {
		s.wrong = append(s.wrong, remoteWrong{addr, s.now()})
		g.fails.Failure(ip)
		g.metrics.observeAuthFailure()
		return newErr(401, "wrong or expired code", "bad_code")
	}
	// SECURITY: one use. A second phone with the same code is refused; the host sees the number of the first one only
	// if the person types it, which a stranger's phone cannot make them do.
	d.codeSHA, d.tokenSHA, d.csrf, d.check, d.Name = "", sha256Hex([]byte(token)), csrf, check, name
	log.Printf("remote control: a browser entered the code of pairing %s (key %s)", d.ID, d.KeyID)
	http.SetCookie(w, &http.Cookie{Name: remoteCookie, Value: token, Path: "/", MaxAge: int(remoteDeviceTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return ok(w, Map{"paired": false, "check": check, "csrf": csrf})
}

// phoneConfirm is the phone's half of the dual approval.
func (s *remoteStore) phoneConfirm(w http.ResponseWriter, id string) *apiErr {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil {
		return newErr(401, "this browser is not paired", "not_paired")
	}
	if !d.active() {
		d.phoneOK = true
		s.activateLocked(d)
	}
	return ok(w, Map{"paired": d.active()})
}

// remoteMayApprove reports whether device d may approve the pending call a.
//
// SECURITY: allow-list. Without the host's allow_publish only a known built-in tool that writes the project's files
// and neither executes nor reaches out may be approved from a phone; a connector, tool-share or unknown name never
// matches (NIST AC-6, CWE-863).
func remoteMayApprove(d remoteDevice, a *agentApproval) bool {
	if d.allowPublish {
		return true
	}
	t, known := workspaceTools[a.Tool]
	return known && a.Connector == "" && t.Kind != toolKindConnector && t.Kind != toolKindPeer &&
		t.Write && !t.Exec && !t.Net
}

// remoteState is what the page shows: the pairing step, or the key's newest runs with their pending approval.
func (g *Gateway) remoteState(w http.ResponseWriter, d remoteDevice) *apiErr {
	if !d.active() {
		return ok(w, Map{"paired": false, "check": d.check, "csrf": d.csrf, "phone_confirmed": d.phoneOK})
	}
	k := g.Keys.lookup(d.KeyID)
	if k == nil {
		return newErr(401, "this browser is not paired", "not_paired")
	}
	runs := []Map{}
	for _, run := range g.agents.list(k, remoteMaxRuns) {
		m := Map{"id": run.ID, "state": run.State, "model": run.Model, "steps": run.Steps, "max_steps": run.MaxSteps,
			"tool_calls": run.ToolCalls, "created_at": run.CreatedAt}
		if a := g.agents.pendingApproval(run.ID); a != nil {
			v := approvalView(run.ID, a)
			v["may_approve"] = remoteMayApprove(d, a)
			m["approval"] = v
		}
		runs = append(runs, m)
	}
	return ok(w, Map{"paired": true, "csrf": d.csrf, "allow_publish": d.allowPublish, "device_name": d.Name, "runs": runs})
}

// remoteDecide records an answer from the phone: {run_id, approval_id, decision, arguments_sha256}.
//
// SECURITY: the run must belong to the pairing key itself (CWE-639); the same one-decision, expiry and
// arguments-digest checks as the API apply (agent_runs_approvals.go); approving outside the phone's scope is refused.
func (g *Gateway) remoteDecide(w http.ResponseWriter, d remoteDevice, body Map) *apiErr {
	runID, _ := body["run_id"].(string)
	delete(body, "run_id")
	id, decision, digest, unknownKey, errMsg := agent.ParseApprovalDecision(body, agentApprovalIDRe, agentDigestRe)
	if unknownKey != "" {
		return newErr(400, "unknown field "+safeField(unknownKey), "invalid_request")
	}
	if errMsg != "" {
		return newErr(400, errMsg, "invalid_request")
	}
	k := g.Keys.lookup(d.KeyID)
	if k == nil {
		return newErr(401, "this browser is not paired", "not_paired")
	}
	run, err := g.agents.get(k, runID)
	if err != nil || run.KeyID != k.ID {
		return newErr(404, "no such agent run", "not_found")
	}
	if e := g.enforce(k); e != nil {
		return e
	}
	// A run has one pending call at a time and its tool never changes under an id, so checking before decide is safe:
	// decide refuses any other id.
	if decision == approvalApproved {
		p := g.agents.pendingApproval(run.ID)
		if p == nil || p.ID != id {
			return newErr(409, "no such pending approval (decided, expired, or the run has finished)", "approval_not_pending")
		}
		if !remoteMayApprove(d, p) {
			log.Printf("remote control: device %s refused approval of %s in %s (outside its scope)", d.ID, p.Tool, run.ID)
			return newErr(403, "this device may not approve this kind of call; decide it on the host", "outside_scope")
		}
	}
	a, err := g.agents.decide(run.ID, id, decision, digest)
	switch {
	case errors.Is(err, errApprovalMismatch):
		return newErr(409, "the arguments differ from the ones shown; reload", "arguments_mismatch")
	case err != nil:
		return newErr(409, "no such pending approval (decided, expired, or the run has finished)", "approval_not_pending")
	}
	log.Printf("remote control: device %s of key %s %s call %d (%s) of %s", d.ID, k.ID, decision, a.Call, a.Tool, run.ID)
	return ok(w, Map{"state": decision, "run_id": run.ID, "approval_id": a.ID})
}
