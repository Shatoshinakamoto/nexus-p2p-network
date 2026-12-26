package gateway

// spaces_preview.go -- the web preview of a space: a page that a program in the space serves, seen in the caller's own
// browser (docs/features/peer-spaces.md; roadmap PSB-4).
//
// How it works: POST /v1/spaces/{id}/preview answers with an address on the preview listener. Every previewed port of
// every space has a host name of its own, <space>-<port>.<domain>, so a browser keeps the pages of two spaces, and a
// space and the gateway, apart. The address carries a ticket that works once and for a minute; the preview listener
// trades it for a cookie of that host. Each request then travels as a signed http operation to the provider's broker,
// which asks the program in the space. The provider opens no port and the caller never learns its address.
//
// Inputs / trust boundaries: the listener is reachable by any browser; the pages are a stranger's (the caller's own
// project, or code a model wrote). Both sides are untrusted.
//
// SECURITY controls:
//   - A listener of its own that serves previews and nothing else, on an origin that holds no gateway page, key or
//     cookie: a page in a preview cannot act on the gateway's API (CWE-79, CWE-1021, OWASP ASVS V14).
//   - Tickets and cookies are 256 random bits, kept as SHA-256, bound to one space and port and gone with the space or
//     the key (CWE-330, CWE-613, NIST AC-12). The ticket travels in a URL, so it works once (CWE-598).
//   - The cookie is HttpOnly and host-only and never reaches the space (CWE-200); a page's own cookies lose their
//     Domain, so no preview can write into another (CWE-565).
//   - Requests that another site, or another preview, makes a browser send are refused (CWE-352); SameSite alone would
//     let previews through, because they share a registrable domain.
//   - Bounded: 1 MiB per request, 8 MiB per answer, headers, requests per space (CWE-770).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	spaceTicketLife  = time.Minute
	spaceCookieLife  = 12 * time.Hour
	spaceMaxTickets  = 4096
	spacePreviewBody = 1 << 20
	spaceEnterPath   = "/.p2p-space/enter"
	// spaceMaxPorts bounds the previewed ports of one space.
	spaceMaxPorts = 16
)

var (
	spaceHostRe      = regexp.MustCompile(`^([0-9a-f]{32})-([1-9][0-9]{0,4})$`)
	spaceDomainRe    = regexp.MustCompile(`^(localhost|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$`)
	spaceHeaderRe    = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,128}$`)
	spaceLocalOrigin = regexp.MustCompile(`^https?://(localhost|127\.0\.0\.1|0\.0\.0\.0)(:([0-9]{1,5}))?(/.*)?$`)
)

// spacePass is one ticket or one cookie.
type spacePass struct {
	space string
	port  string
	until time.Time
}

// spacePreviews holds the tickets and cookies, by the SHA-256 of their value.
type spacePreviews struct {
	mu      sync.Mutex
	tickets map[string]spacePass
	cookies map[string]spacePass
	srv     *http.Server
}

func newSpacePreviews() *spacePreviews {
	return &spacePreviews{tickets: map[string]spacePass{}, cookies: map[string]spacePass{}}
}

func passHash(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }

// issue makes a pass in m and returns its value, or "" when there are too many (CWE-770). Caller holds the lock.
func issuePass(m map[string]spacePass, p spacePass) string {
	if len(m) >= spaceMaxTickets {
		return ""
	}
	v := randHex(32)
	m[passHash(v)] = p
	return v
}

// drop ends every pass of a space.
func (p *spacePreviews) drop(space string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range []map[string]spacePass{p.tickets, p.cookies} {
		for k, v := range m {
			if v.space == space {
				delete(m, k)
			}
		}
	}
}

// prune forgets the passes whose time is up.
func (p *spacePreviews) prune(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range []map[string]spacePass{p.tickets, p.cookies} {
		for k, v := range m {
			if now.After(v.until) {
				delete(m, k)
			}
		}
	}
}

// validSpacePreviewConfig checks the two preview settings and keeps the parsed origin (fail closed, CWE-636).
func validSpacePreviewConfig(c *Config) error {
	if c.SpacesPreviewListen == "" && c.SpacesPreviewOrigin == "" {
		return nil
	}
	if c.SpacesPreviewListen == "" || c.SpacesPreviewOrigin == "" {
		return errors.New("GATEWAY_SPACES_PREVIEW_LISTEN and GATEWAY_SPACES_PREVIEW_ORIGIN are set together or not at all")
	}
	if _, _, err := net.SplitHostPort(c.SpacesPreviewListen); err != nil || c.SpacesPreviewListen == c.Listen || c.SpacesPreviewListen == c.NodeListen {
		return errors.New("GATEWAY_SPACES_PREVIEW_LISTEN must be a host:port of its own")
	}
	u, err := url.Parse(c.SpacesPreviewOrigin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" ||
		u.Fragment != "" || !spaceDomainRe.MatchString(u.Hostname()) || net.ParseIP(u.Hostname()) != nil {
		return errors.New("GATEWAY_SPACES_PREVIEW_ORIGIN must be scheme://domain[:port], for example https://spaces.example.net")
	}
	// SECURITY: the cookie would travel in clear text (CWE-319).
	if u.Scheme == "http" && u.Hostname() != "localhost" && !c.AllowInsecureHTTP {
		return errors.New("GATEWAY_SPACES_PREVIEW_ORIGIN must be https unless its domain is localhost")
	}
	return nil
}

// spacePreviewURL returns the origin of one previewed port and the cookie name used there.
func (g *Gateway) spacePreviewURL(id, port string) (origin, cookie string) {
	u, _ := url.Parse(g.Cfg.SpacesPreviewOrigin)
	cookie = "p2p_space"
	if u.Scheme == "https" {
		cookie = "__Host-p2p_space" // the browser then insists on Secure, Path=/ and no Domain
	}
	return u.Scheme + "://" + strings.TrimPrefix(id, "sp_") + "-" + port + "." + u.Host, cookie
}

// startPreview serves POST /v1/spaces/{id}/preview {"port": 3000, "service": "web"}.
func (s *spaceStore) startPreview(w http.ResponseWriter, r *http.Request, rec *spaceRec) *apiErr {
	if s.g.Cfg.SpacesPreviewListen == "" {
		return newErr(409, "this gateway has no preview address (GATEWAY_SPACES_PREVIEW_LISTEN)", "preview_off")
	}
	b, e := s.g.readBodyLimit(w, r, 1<<10)
	if e != nil {
		return e
	}
	n, isNum := b["port"].(float64)
	if !isNum || n != float64(int(n)) || n < 1 || n > 65535 {
		return badSpaceArg("port must be the port that the program in the space listens on")
	}
	svc, isStr := b["service"].(string)
	if b["service"] != nil && (!isStr || !composeNameRe.MatchString(svc)) {
		return badSpaceArg("service must be a service of the space")
	}
	port := strconv.Itoa(int(n))
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.State != "open" {
		return newErr(409, "the space is not open", "space_"+rec.State)
	}
	if rec.Ports == nil {
		rec.Ports = map[string]string{}
	}
	if _, known := rec.Ports[port]; !known && len(rec.Ports) >= spaceMaxPorts {
		return newErr(409, "a space has at most 16 previewed ports", "preview_limit")
	}
	s.prev.mu.Lock()
	t := issuePass(s.prev.tickets, spacePass{rec.ID, port, time.Now().Add(spaceTicketLife)})
	s.prev.mu.Unlock()
	if t == "" {
		return newErr(503, "too many previews are being opened; try again shortly", "busy")
	}
	rec.Ports[port] = svc
	s.saveLocked()
	origin, _ := s.g.spacePreviewURL(rec.ID, port)
	return ok(w, Map{"object": "space.preview", "port": n, "service": svc, "origin": origin,
		"url": origin + spaceEnterPath + "?t=" + t, "url_expires_at": time.Now().Add(spaceTicketLife).Unix()})
}

// ServeSpacePreviews runs the preview listener on ln, with the transport rule of the other listeners (CWE-319).
func (g *Gateway) ServeSpacePreviews(ln net.Listener) error {
	if g.spaces == nil || g.Cfg.SpacesPreviewListen == "" {
		_ = ln.Close()
		return errors.New("space previews are not configured (GATEWAY_SPACES_PREVIEW_LISTEN)")
	}
	// Previews at http://*.localhost are plain HTTP also where the API has a certificate, so a person needs no extra
	// certificate for a page on their own computer. SECURITY: browsers send a *.localhost address to their own machine
	// only, so tickets and cookies of such previews never cross a network, and without them the listener shows nothing
	// (CWE-319). Publish the port on 127.0.0.1 (deploy/volunteer/compose.spaces.yml does).
	u, err := url.Parse(g.Cfg.SpacesPreviewOrigin)
	local := err == nil && u.Scheme == "http" && u.Hostname() == "localhost"
	if g.Cfg.TLSCert == "" && !local && !g.Cfg.AllowInsecureHTTP && !isLoopbackListen(ln.Addr().String()) {
		_ = ln.Close()
		return errors.New("refusing public non-loopback preview listener without TLS or GATEWAY_ALLOW_INSECURE_HTTP")
	}
	srv := &http.Server{Handler: http.HandlerFunc(g.spaces.servePreview), ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout: 3 * time.Minute, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
	g.spaces.prev.mu.Lock()
	g.spaces.prev.srv = srv
	g.spaces.prev.mu.Unlock()
	log.Printf("space previews listening on %s", ln.Addr())
	if g.Cfg.TLSCert != "" && !local {
		tc, err := g.serverTLSConfig()
		if err != nil {
			_ = ln.Close()
			return err
		}
		srv.TLSConfig = tc
		return srv.ServeTLS(ln, "", "")
	}
	return srv.Serve(ln)
}

// closePreviews stops the preview listener (nil-safe).
func (g *Gateway) closePreviews() {
	if g.spaces == nil {
		return
	}
	g.spaces.prev.mu.Lock()
	srv := g.spaces.prev.srv
	g.spaces.prev.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// previewPage answers with a short page of the gateway's own.
func previewPage(w http.ResponseWriter, status int, text string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// SECURITY: text is always one of this file's or spaces.go's fixed sentences (CWE-79).
	_, _ = fmt.Fprintf(w, "<!doctype html><title>Preview</title><p>%s</p>\n", text)
}

// servePreview answers one request of the preview listener.
func (s *spaceStore) servePreview(w http.ResponseWriter, r *http.Request) {
	base, _ := url.Parse(s.g.Cfg.SpacesPreviewOrigin)
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	label, found := strings.CutSuffix(strings.ToLower(host), "."+base.Hostname())
	m := spaceHostRe.FindStringSubmatch(label)
	if !found || m == nil {
		previewPage(w, 404, "There is no preview at this address.")
		return
	}
	id, port := "sp_"+m[1], m[2]
	origin, cookie := s.g.spacePreviewURL(id, port)
	if r.URL.Path == spaceEnterPath {
		s.enterPreview(w, r, id, port, cookie, base.Scheme == "https")
		return
	}
	now := time.Now()
	allowed := false
	s.prev.mu.Lock()
	for _, c := range r.Cookies() {
		// Every cookie of the name is tried: another preview's page may have planted one next to the real one.
		if p, has := s.prev.cookies[passHash(c.Value)]; c.Name == cookie && has && p.space == id && p.port == port && now.Before(p.until) {
			allowed = true
		}
	}
	s.prev.mu.Unlock()
	if !allowed {
		previewPage(w, 403, "Open the preview from the space's page: this address works only after that.")
		return
	}
	if !samePreviewOrigin(r, origin) {
		previewPage(w, 403, "Another site asked for this page, so it was refused.")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		previewPage(w, 501, "A preview carries no WebSockets yet.")
		return
	}
	s.mu.Lock()
	rec := s.Recs[id]
	svc, open := "", false
	if rec != nil {
		svc, open = rec.Ports[port]
	}
	s.mu.Unlock()
	// SECURITY: the key may have been deleted since the cookie was given (NIST AC-2).
	if !open || !rec.Account && s.g.Keys.lookup(rec.Owner) == nil {
		s.prev.drop(id)
		previewPage(w, 410, "The space of this preview has ended.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, spacePreviewBody))
	if err != nil {
		previewPage(w, 413, "A preview takes at most 1 MB per request.")
		return
	}
	args := Map{"port": portNumber(port), "method": r.Method, "path": r.URL.RequestURI(), "headers": previewRequestHeaders(r, cookie, origin, port)}
	if svc != "" {
		args["service"] = svc
	}
	if len(body) > 0 {
		args["body_b64"] = base64.StdEncoding.EncodeToString(body)
	}
	res, e := s.op(r.Context(), rec, "http", args, 100*time.Second)
	if e != nil {
		status := e.status
		if status == 503 || status < 400 {
			status = 502
		}
		if e.retry > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(e.retry)))
		}
		previewPage(w, status, "The preview is not available: "+e.msg+".")
		return
	}
	s.writePreview(w, r, res, origin, port, cookie)
}

func portNumber(p string) float64 { n, _ := strconv.Atoi(p); return float64(n) }

// enterPreview trades a ticket for the cookie of this host and goes to the first page.
func (s *spaceStore) enterPreview(w http.ResponseWriter, r *http.Request, id, port, cookie string, secure bool) {
	t := passHash(r.URL.Query().Get("t"))
	s.prev.mu.Lock()
	p, has := s.prev.tickets[t]
	// SECURITY: a link preview or prefetch must not use the ticket up, so only GET does (HEAD is what those send).
	good := r.Method == http.MethodGet && has && p.space == id && p.port == port && time.Now().Before(p.until)
	v := ""
	if good {
		delete(s.prev.tickets, t)
		v = issuePass(s.prev.cookies, spacePass{id, port, time.Now().Add(spaceCookieLife)})
	}
	s.prev.mu.Unlock()
	if v == "" {
		previewPage(w, 403, "This link was used already or is older than a minute. Open the preview again from the space's page.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: v, Path: "/", HttpOnly: true, Secure: secure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(spaceCookieLife / time.Second)})
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
}

// samePreviewOrigin reports whether the request comes from the preview's own pages or from a person who opens it.
// SECURITY: CWE-352. Sec-Fetch-Site is set by the browser and out of a page's reach; Origin covers older browsers.
func samePreviewOrigin(r *http.Request, origin string) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		// Another site may link to the preview, and no more: not frame it, load it as a script or post to it.
		return r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
	}
	o := r.Header.Get("Origin")
	return o == "" || o == origin
}

// previewDrop are headers that do not travel to the space: hop-by-hop ones, and what would tell it about the network
// between the caller and the gateway (CWE-200).
var previewDrop = map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Host": true, "Content-Length": true, "Proxy-Connection": true,
	"Cookie": true, "Forwarded": true, "X-Real-Ip": true, "Cf-Connecting-Ip": true, "True-Client-Ip": true, "Via": true}

// previewRequestHeaders returns the headers for the space as [name, value] pairs.
func previewRequestHeaders(r *http.Request, cookie, origin, port string) []any {
	out := []any{}
	for k, vs := range r.Header {
		if previewDrop[k] || strings.HasPrefix(k, "X-Forwarded-") || !spaceHeaderRe.MatchString(k) {
			continue
		}
		for _, v := range vs {
			// The program sees itself at localhost, so its own origin checks agree with the Host it gets.
			if k == "Origin" || k == "Referer" {
				v = strings.Replace(v, origin, "http://localhost:"+port, 1)
			}
			if len(out) < 60 && len(v) <= 16<<10 {
				out = append(out, []any{k, strings.ToValidUTF8(v, "")})
			}
		}
	}
	var own []string
	for _, c := range r.Cookies() {
		if c.Name != cookie { // SECURITY: the preview's own cookie stays here (CWE-200)
			own = append(own, c.Name+"="+c.Value)
		}
	}
	if len(own) > 0 {
		out = append(out, []any{"Cookie", strings.Join(own, "; ")})
	}
	return out
}

// previewAnswerDrop are headers of a space's answer that would outlive the preview or reach past it.
var previewAnswerDrop = map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true, "Content-Length": true, "Strict-Transport-Security": true, "Alt-Svc": true,
	"Report-To": true, "Reporting-Endpoints": true, "Nel": true, "Public-Key-Pins": true, "Proxy-Connection": true}

// writePreview sends the space's answer.
// SECURITY: node and space data (CWE-20, CWE-113): status in range, header names on an allow-list of characters, no
// line breaks in values, body from base64.
func (s *spaceStore) writePreview(w http.ResponseWriter, r *http.Request, res Map, origin, port, cookie string) {
	status, _ := res["status"].(float64)
	b64, _ := res["body_b64"].(string)
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || status != float64(int(status)) || status < 200 || status > 599 {
		previewPage(w, 502, "The provider gave an answer that is not valid.")
		return
	}
	h := w.Header()
	l, _ := res["headers"].([]any)
	for i, x := range l {
		pair, _ := x.([]any)
		if len(pair) != 2 || i >= 64 {
			continue
		}
		k, _ := pair[0].(string)
		v, _ := pair[1].(string)
		k = http.CanonicalHeaderKey(k)
		if !spaceHeaderRe.MatchString(k) || strings.ContainsAny(v, "\r\n\x00") || previewAnswerDrop[k] {
			continue
		}
		switch k {
		case "Set-Cookie":
			if v = hostOnlyCookie(v, cookie); v == "" {
				continue
			}
		case "Location":
			// A program that thinks it is at localhost:port sends the browser there; the preview is where it means.
			if m := spaceLocalOrigin.FindStringSubmatch(v); m != nil && (m[3] == port || m[3] == "") {
				if v = m[4]; v == "" {
					v = "/"
				}
				if strings.HasPrefix(v, "//") {
					v = "/." + v // SECURITY: "//host" would leave the preview (CWE-601)
				}
			}
		case "Access-Control-Allow-Origin":
			v = strings.Replace(v, "http://localhost:"+port, origin, 1)
		}
		h.Add(k, v)
	}
	h.Set("X-Robots-Tag", "noindex")
	if status != 204 && status != 304 && r.Method != http.MethodHead {
		h.Set("Content-Length", strconv.Itoa(len(data)))
	}
	w.WriteHeader(int(status))
	if r.Method != http.MethodHead && status != 204 && status != 304 {
		_, _ = io.Copy(w, bytes.NewReader(data))
	}
}

// hostOnlyCookie takes the Domain out of a Set-Cookie value; "" when it would replace the preview's own cookie.
func hostOnlyCookie(v, own string) string {
	parts := strings.Split(v, ";")
	name, _, _ := strings.Cut(parts[0], "=")
	if strings.EqualFold(strings.TrimSpace(name), own) {
		return ""
	}
	out := parts[:1]
	for _, p := range parts[1:] {
		k, _, _ := strings.Cut(p, "=")
		if !strings.EqualFold(strings.TrimSpace(k), "domain") {
			out = append(out, p)
		}
	}
	return strings.Join(out, ";")
}
