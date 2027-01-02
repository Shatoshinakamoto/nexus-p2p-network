package webrunner

// server.go -- the web runner's HTTP API on a Unix socket shared with the node container.
//
//	GET  /v1/web/info    -> {version, network, tools, limits[, browser]}
//	POST /v1/web/fetch   {"envelope": SignedEnvelope of a web_fetch} -> {ok, result | error}
//	POST /v1/web/browse  {"envelope": SignedEnvelope of a web_browse} -> {ok, result | error}
//	                     (only when the runner has a browser: image target "browser", browse.go)
//
// The signed command (the gateway builds and signs it; the node forwards it unchanged):
//
//	{"type": "web_fetch", "command_id": "...",
//	 "web_fetch": {"request_id": "wf_<16-64 hex>", "url": "https://...", "links": false, "origin": "..."}}
//	{"type": "web_browse", "command_id": "...",
//	 "web_browse": {"request_id": "wb_<16-64 hex>", "url": "https://...", "steps": [...], "origin": "..."}}
//
// Inputs / trust boundaries:
//   - Only the node container can reach the socket (a tmpfs volume shared by the two containers,
//     mode 0660). The node is still not trusted to choose what is fetched: the runner verifies
//     the gateway's Ed25519 envelope itself (the same rules as the sandbox runner, its own replay
//     cache), so a compromised node, or anything else that reaches the socket, cannot fetch an
//     address the gateway did not sign (CWE-345, CWE-294).
//   - The URL inside the command is written by a model: validated in fetch.go, judged again by
//     the egress proxy.
//
// Security controls: request body bounded before parsing (CWE-770); a fixed number of fetches at
// a time (429 when busy; CWE-400); errors are fixed codes and sentences that never echo input
// (CWE-209, CWE-117); the log line names the host only, never the path or query, which may hold
// project text (CWE-532).
//
// Dependencies: Go standard library; internal/node for the envelope verifier shared with the node.

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// Tools are the tools every runner serves, listed in info; a runner with a browser adds
// "web_browse" (Server.tools).
var Tools = []string{"web_fetch"}

// requestIDRe is the shape of web_fetch.request_id; it only labels the log line.
var requestIDRe = regexp.MustCompile(`^wf_[0-9a-f]{16,64}$`)

// maxRequestBytes bounds a fetch request: one envelope with a URL of at most 2048 bytes.
const maxRequestBytes = 32 << 10

// Server serves the web API for one Fetcher. Create it with NewServer.
type Server struct {
	Fetcher  *Fetcher
	Verifier *node.EnvelopeVerifier
	// Network is "internal" when the runner checked at start that it has no route of its own to
	// the outside, or "direct" when P2P_WEB_ALLOW_DIRECT=1 let it start anyway (INSECURE, DEV
	// ONLY). SECURITY: reported as it is, so nodes and gateways can refuse a runner that is not
	// confined to the proxy; an empty value is reported as "direct" (fail closed).
	Network string
	Now     func() time.Time
	Logf    func(format string, args ...any)
	sem     chan struct{}
	// Browser serves web_browse when set (SetBrowser); nil = the route answers 404 and info
	// does not list the tool.
	Browser *Browser
	bsem    chan struct{}
}

// SetBrowser lets the server run web_browse jobs with b, at most maxConcurrent (1 to 4) at a time.
// SECURITY: each job is a whole Chromium; the bound keeps a busy gateway from exhausting the
// volunteer's memory (CWE-400, CWE-770).
func (s *Server) SetBrowser(b *Browser, maxConcurrent int) {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if maxConcurrent > 4 {
		maxConcurrent = 4
	}
	s.Browser, s.bsem = b, make(chan struct{}, maxConcurrent)
}

// tools lists the tools this server serves.
func (s *Server) tools() []string {
	if s.Browser != nil {
		return append(append([]string{}, Tools...), "web_browse")
	}
	return append([]string{}, Tools...)
}

// NewServer returns a Server that runs at most maxConcurrent fetches at a time (1 to 16).
func NewServer(f *Fetcher, v *node.EnvelopeVerifier, network string, maxConcurrent int) *Server {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if maxConcurrent > 16 {
		maxConcurrent = 16
	}
	return &Server{Fetcher: f, Verifier: v, Network: network, Logf: log.Printf, sem: make(chan struct{}, maxConcurrent)}
}

// Info is the body of GET /v1/web/info.
func (s *Server) Info() map[string]any {
	network := s.Network
	// "unconfined": the built-in web runner without its sandbox (ADR-057 NB7, P2P_WEB_NATIVE=unsandboxed);
	// nodes use it only with web_allow_unconfined.
	if network != "internal" && network != "unconfined" {
		network = "direct"
	}
	l := s.Fetcher.Limits
	info := map[string]any{"version": Version, "network": network, "tools": s.tools(),
		"limits": map[string]any{"max_url_bytes": MaxURLBytes, "max_body_bytes": l.MaxBodyBytes,
			"max_text_bytes": l.MaxTextBytes, "max_links": l.MaxLinks, "max_redirects": l.MaxRedirects,
			"timeout_s": int(l.Timeout / time.Second), "max_concurrent": cap(s.sem)}}
	if b := s.Browser; b != nil {
		info["browser"] = map[string]any{"engine": "playwright-mcp", "engine_version": b.MCPVersion,
			"max_steps": BrowseMaxSteps, "max_text_bytes": b.Limits.MaxTextBytes,
			"timeout_s": int(b.Limits.Timeout / time.Second), "max_concurrent": cap(s.bsem)}
	}
	return info
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	// The answer is JSON for the node, never part of an HTML page: "<" stays one byte, so page
	// text does not grow sixfold on its way.
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, status int, e *Error) {
	writeJSON(w, status, map[string]any{"ok": false, "error": e})
}

// ServeHTTP implements the two routes; anything else is 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/web/info":
		writeJSON(w, 200, s.Info())
	case r.Method == http.MethodPost && r.URL.Path == "/v1/web/fetch":
		s.fetch(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/web/browse" && s.Browser != nil:
		s.browse(w, r)
	default:
		fail(w, 404, &Error{Code: "not_found", Message: "not found"})
	}
}

// fetch verifies the envelope, runs one fetch and answers with its result.
//
// SECURITY: the runner trusts only the gateway's signature, not the node (CWE-345), and the
// verifier's replay cache allows each envelope once (CWE-294). The body is bounded before it is
// decoded (CWE-770).
func (s *Server) fetch(w http.ResponseWriter, r *http.Request) {
	now := s.clock()
	body := s.verified(w, r, "web_fetch")
	if body == nil {
		return
	}
	id, _ := body["request_id"].(string)
	raw, isString := body["url"].(string)
	if !requestIDRe.MatchString(id) || !isString {
		fail(w, 400, &Error{Code: "invalid_argument", Message: "web_fetch needs request_id and url"})
		return
	}
	// Unknown or wrong options are left out: an older gateway sends none, a newer one reads "format" in the answer.
	opt := Options{Markdown: body["format"] == "markdown"}
	opt.Links, _ = body["links"].(bool)
	if n, isNum := body["max_links"].(float64); isNum && n >= 1 && n <= MaxLinksAsked {
		opt.MaxLinks = int(n)
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		fail(w, 429, &Error{Code: "resource_exhausted", Message: "web runner busy"})
		return
	}
	start := now()
	// The fetch ends with the node's request: when the node gives up, so does the runner.
	res, ferr := s.Fetcher.FetchAs(r.Context(), raw, opt)
	ms := now().Sub(start).Milliseconds()
	// SECURITY: the log names the host only. A URL can carry project text in its path or query,
	// and a refused URL is not logged at all (CWE-532, CWE-117).
	host := "-"
	if u, uerr := CheckURL(raw); uerr == nil {
		host = u.Hostname()
	}
	if ferr != nil {
		s.Logf("web: fetch %s host=%s outcome=%s reason=%s ms=%d", id, host, ferr.Code, orDash(ferr.Reason), ms)
		status := 502
		if ferr.Code == CodeInvalidURL {
			status = 400
		} else if ferr.Code == CodeRefused {
			status = 403
		}
		fail(w, status, ferr)
		return
	}
	s.Logf("web: fetch %s host=%s outcome=ok status=%d bytes=%d ms=%d", id, host, res.Status, res.Bytes, ms)
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
}

// clock returns the server's time source.
func (s *Server) clock() func() time.Time {
	if s.Now != nil {
		return s.Now
	}
	return time.Now
}

// verified reads the request's envelope, verifies it and returns the body of a command of type
// kind, or answers with an error and returns nil.
//
// SECURITY: the runner trusts only the gateway's signature, not the node (CWE-345), and the
// verifier's replay cache allows each envelope once (CWE-294). The body is bounded before it is
// decoded (CWE-770). A command of another type is refused, so a signed web_fetch cannot be
// replayed as a browser job (CWE-345).
func (s *Server) verified(w http.ResponseWriter, r *http.Request, kind string) map[string]any {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	var req struct {
		Envelope *node.Envelope `json:"envelope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Envelope == nil {
		fail(w, 400, &Error{Code: "invalid_argument", Message: "body must be {\"envelope\": SignedEnvelope}"})
		return nil
	}
	cmd, err := s.Verifier.Verify(req.Envelope, s.clock()().Unix())
	if err != nil {
		code := "unauthenticated"
		var ee *node.EnvelopeError
		if errors.As(err, &ee) {
			if c := map[string]string{"untrusted_gateway": "permission_denied", "expired": "expired", "replay": "replay"}[ee.Code]; c != "" {
				code = c
			}
		}
		fail(w, 403, &Error{Code: code, Message: "envelope refused"})
		return nil
	}
	if t, _ := cmd["type"].(string); t != kind {
		fail(w, 400, &Error{Code: "invalid_argument", Message: "only " + kind + " commands are accepted here"})
		return nil
	}
	body, _ := cmd[kind].(map[string]any)
	if body == nil {
		body = map[string]any{}
	}
	return body
}

// browse verifies the envelope, runs one browser job and answers with its result.
func (s *Server) browse(w http.ResponseWriter, r *http.Request) {
	now := s.clock()
	body := s.verified(w, r, "web_browse")
	if body == nil {
		return
	}
	id, _ := body["request_id"].(string)
	raw, isString := body["url"].(string)
	if !browseIDRe.MatchString(id) || !isString {
		fail(w, 400, &Error{Code: "invalid_argument", Message: "web_browse needs request_id and url"})
		return
	}
	steps, serr := ParseSteps(body["steps"])
	if serr != nil {
		fail(w, 400, serr)
		return
	}
	select {
	case s.bsem <- struct{}{}:
		defer func() { <-s.bsem }()
	default:
		fail(w, 429, &Error{Code: "resource_exhausted", Message: "browser busy"})
		return
	}
	start := now()
	res, berr := s.Browser.Browse(r.Context(), raw, steps)
	ms := now().Sub(start).Milliseconds()
	// SECURITY: host and step count only; never the path, the query or typed text (CWE-532).
	host := "-"
	if u, uerr := CheckURL(raw); uerr == nil {
		host = u.Hostname()
	}
	if berr != nil {
		s.Logf("web: browse %s host=%s steps=%d outcome=%s ms=%d", id, host, len(steps), berr.Code, ms)
		status := 502
		switch berr.Code {
		case CodeInvalidURL, "invalid_argument":
			status = 400
		case CodeRefused:
			status = 403
		}
		fail(w, status, berr)
		return
	}
	outcome := "ok"
	if res.LeftSite {
		outcome = "left_site"
	}
	s.Logf("web: browse %s host=%s steps=%d outcome=%s bytes=%d ms=%d", id, host, len(steps), outcome, len(res.Text), ms)
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
