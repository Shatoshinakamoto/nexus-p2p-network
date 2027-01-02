package composebroker

// server.go -- the compose broker's HTTP API on a Unix socket shared with the node container
// (docs/commands/p2pcompose.md).
//
//	GET  /v1/compose/info  -> {version, network, tools, engine, limits, registries}
//	POST /v1/compose/test  {"envelope": SignedEnvelope of a compose_up_test} -> {ok, result | error}
//	POST /v1/spaces        {"envelope": SignedEnvelope of a space_open or space_op} -> {ok, result | error}
//	                       (space.go, space_ops.go; only when the provider allows spaces)
//
// The signed command (the gateway builds and signs it; the node forwards it unchanged):
//
//	{"type": "compose_up_test", "command_id": "...",
//	 "compose_up_test": {"request_id": "ct_<16-64 hex>", "compose": {...the sanitized document...},
//	                     "check": {"service": "app", "command": ["sh", "-c", "wget -qO- http://api:8080/health"]},
//	                     "timeout_s": 300, "origin": "..."}}
//
// Inputs / trust boundaries:
//   - Only the node container reaches the socket (a tmpfs volume shared by the two containers, mode 0660). The node
//     is still not trusted to choose what runs: the broker verifies the gateway's Ed25519 envelope itself, with its
//     own replay cache, so nothing else that reaches the socket can start a container (CWE-345, CWE-294).
//   - The compose document and the check are written by a model or a stranger: plan.go checks them again.
//
// Security controls: request body bounded before parsing (CWE-770); one test at a time by default (429 when busy;
// CWE-400); errors are fixed codes and sentences that never echo input (CWE-209, CWE-117); the log line has the
// request id, counts, outcome and duration only, never the document, images or logs (CWE-532).
//
// Dependencies: Go standard library; internal/node for the envelope verifier shared with the node.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// Version is the broker's version, reported in info.
const Version = "0.2.0"

// maxRequestBytes bounds a test request: one envelope with a compose document of at most about 300 KB.
const maxRequestBytes = 512 << 10

// maxSpaceRequestBytes bounds a space request: an envelope around at most 1 MiB of a file in base64 (twice: once in
// the command, once in the envelope), plus room for the other fields.
const maxSpaceRequestBytes = 3 << 20

var (
	requestIDRe = regexp.MustCompile(`^ct_([0-9a-f]{16,64})$`)
	serviceRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
)

// Server serves the broker API for one Runner. Create it with NewServer.
type Server struct {
	Runner   *Runner
	Verifier *node.EnvelopeVerifier
	// Spaces runs spaces; nil or a maximum of 0 means the provider does not offer them.
	Spaces *Spaces
	// Network is "none" when cmd/p2pcompose checked at start that the broker has no network interface but
	// loopback. SECURITY: reported as it is; the node offers compose tests only for "none" (fail closed).
	Network string
	Now     func() time.Time
	Logf    func(format string, args ...any)
	sem     chan struct{}

	engMu    sync.Mutex
	engAt    time.Time
	engOK    bool
	engCheck func(context.Context) error // Negotiate, replaceable in tests
}

// NewServer returns a Server that runs at most maxConcurrent tests at a time (1 or 2).
func NewServer(r *Runner, v *node.EnvelopeVerifier, network string, maxConcurrent int) *Server {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if maxConcurrent > 2 {
		maxConcurrent = 2
	}
	s := &Server{Runner: r, Verifier: v, Network: network, Logf: log.Printf, sem: make(chan struct{}, maxConcurrent)}
	s.engCheck = r.Eng.Negotiate
	return s
}

// engineOK asks the engine again at most every 10 s (Negotiate is two small requests).
func (s *Server) engineOK() bool {
	s.engMu.Lock()
	defer s.engMu.Unlock()
	if time.Since(s.engAt) < 10*time.Second {
		return s.engOK
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s.engOK = s.engCheck(ctx) == nil && s.Runner.EngineOK()
	s.engAt = time.Now()
	return s.engOK
}

// Info is the body of GET /v1/compose/info.
func (s *Server) Info() map[string]any {
	network := s.Network
	if network != "none" {
		network = "attached"
	}
	l := s.Runner.Lim
	eng := s.Runner.Eng
	ok := s.engineOK()
	out := map[string]any{"version": Version, "network": network, "tools": []string{"compose_up_test"},
		"engine": map[string]any{"ok": ok, "version": eng.Server, "api_version": eng.APIVersion(), "min_version": itoa(MinEngine) + ".0"},
		"limits": map[string]any{"max_services": l.MaxServices, "max_timeout_s": int(l.MaxTimeout / time.Second),
			"memory_budget_bytes": l.MemoryBudget, "cpu_budget": l.CPUBudget, "disk_budget_bytes": l.DiskBudget,
			"image_budget_bytes": l.ImageBudget, "volume_bytes": l.TmpfsBytes, "max_volumes": l.MaxVolumes,
			"log_bytes": l.LogBytes, "output_bytes": l.OutputBytes, "max_concurrent": cap(s.sem),
			"keep_images": l.KeepImages},
		"registries": l.Registries}
	if sp := s.Spaces.Info(); sp != nil && ok {
		out["spaces"] = sp
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, status int, e *Error) {
	writeJSON(w, status, map[string]any{"ok": false, "error": e})
}

// ServeHTTP implements the routes; anything else is 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/compose/info":
		writeJSON(w, 200, s.Info())
	case r.Method == http.MethodPost && r.URL.Path == "/v1/compose/test":
		s.test(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/spaces":
		s.space(w, r)
	default:
		fail(w, 404, &Error{Code: "not_found", Message: "not found"})
	}
}

func (s *Server) clock() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// verified reads the request's envelope (at most limit bytes), verifies it and returns the command's type and body
// when the type is one of types.
//
// SECURITY: the broker trusts only the gateway's signature, not the node (CWE-345); the replay cache allows each
// envelope once (CWE-294); a command of another type is refused, so no other signed command can start a stack.
func (s *Server) verified(w http.ResponseWriter, r *http.Request, limit int64, types ...string) (string, map[string]any) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	var req struct {
		Envelope *node.Envelope `json:"envelope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Envelope == nil {
		fail(w, 400, &Error{Code: "invalid_argument", Message: "body must be {\"envelope\": SignedEnvelope}"})
		return "", nil
	}
	cmd, err := s.Verifier.Verify(req.Envelope, s.clock().Unix())
	if err != nil {
		code := "unauthenticated"
		var ee *node.EnvelopeError
		if errors.As(err, &ee) {
			if c := map[string]string{"untrusted_gateway": "permission_denied", "expired": "expired", "replay": "replay"}[ee.Code]; c != "" {
				code = c
			}
		}
		fail(w, 403, &Error{Code: code, Message: "envelope refused"})
		return "", nil
	}
	typ, _ := cmd["type"].(string)
	if !contains(types, typ) {
		fail(w, 400, &Error{Code: "invalid_argument", Message: "a command of this type is not accepted here"})
		return "", nil
	}
	body, _ := cmd[typ].(map[string]any)
	if body == nil {
		body = map[string]any{}
	}
	return typ, body
}

// ParseRequest reads the body of a compose_up_test command into a Request (the defaults of lim apply).
func ParseRequest(body map[string]any, lim Limits) (Request, *Error) {
	bad := func(msg string) (Request, *Error) { return Request{}, &Error{Code: "invalid_argument", Message: msg} }
	id, _ := body["request_id"].(string)
	m := requestIDRe.FindStringSubmatch(id)
	if m == nil {
		return bad("compose_up_test needs request_id ct_<16-64 hex>")
	}
	doc, _ := body["compose"].(map[string]any)
	if doc == nil {
		return bad("compose_up_test needs compose: the sanitized document from compose_check")
	}
	req := Request{ID: m[1], Doc: doc, Timeout: 300 * time.Second}
	if req.Timeout > lim.MaxTimeout {
		req.Timeout = lim.MaxTimeout
	}
	if v, has := body["timeout_s"]; has {
		n, isNum := v.(float64)
		if !isNum || n != float64(int(n)) || n < 30 || time.Duration(n)*time.Second > lim.MaxTimeout {
			return bad("timeout_s must be a whole number from 30 to this volunteer's limit")
		}
		req.Timeout = time.Duration(n) * time.Second
	}
	if v, has := body["check"]; has && v != nil {
		c, isMap := v.(map[string]any)
		if !isMap {
			return bad("check must be {service, command}")
		}
		svc, _ := c["service"].(string)
		if !serviceRe.MatchString(svc) {
			return bad("check.service must be a service name of the test")
		}
		req.Check = &Check{Service: svc}
		switch cmd := c["command"].(type) {
		case nil:
		case string:
			args, ok := SplitArgs(cmd)
			if !ok || len(cmd) > composeMaxString {
				return bad("check.command has an unbalanced quote or is too long")
			}
			req.Check.Command = args
		case []any:
			if len(cmd) > composeMaxList {
				return bad("check.command has too many arguments")
			}
			for _, a := range cmd {
				s, ok := composeString(a)
				if !ok {
					return bad("check.command must be a list of strings")
				}
				req.Check.Command = append(req.Check.Command, s)
			}
		default:
			return bad("check.command must be a string or a list of strings")
		}
	}
	return req, nil
}

// statusOf maps an error code to an HTTP status.
func statusOf(code string) int {
	switch code {
	case "invalid_argument":
		return 400
	case "refused":
		return 403
	case "resource_exhausted":
		return 429
	case "unavailable":
		return 503
	case "timeout":
		return 504
	case "not_found":
		return 404
	}
	return 502
}

// test verifies the envelope, runs one compose test and answers with its result.
func (s *Server) test(w http.ResponseWriter, r *http.Request) {
	_, body := s.verified(w, r, maxRequestBytes, "compose_up_test")
	if body == nil {
		return
	}
	req, perr := ParseRequest(body, s.Runner.Lim)
	if perr != nil {
		fail(w, 400, perr)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		fail(w, 429, &Error{Code: "resource_exhausted", Message: "the compose broker is running another test"})
		return
	}
	start := time.Now()
	// The test does not end with the node's request: clean-up always runs to the end (run.go), and the test's own
	// time limit bounds it. A request that is gone only means nobody reads the answer.
	res, err := s.Runner.Run(context.WithoutCancel(r.Context()), req)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		s.Logf("compose: test ct_%s outcome=%s reason=%s ms=%d", req.ID, err.Code, orDash(err.Reason), ms)
		fail(w, statusOf(err.Code), err)
		return
	}
	s.Logf("compose: test %s services=%d outcome=%s cleanup=%s ms=%d", res.RequestID, len(res.Services), res.Outcome, res.Cleanup, ms)
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
}

// space verifies the envelope and opens a space or runs one operation on it.
//
// SECURITY: opening does not end with the node's request (a node that restarts must not leave a half-made space), and
// an operation does, so a command nobody waits for is ended (CWE-404). The log line has the space's id, the operation
// and the outcome only (CWE-532).
func (s *Server) space(w http.ResponseWriter, r *http.Request) {
	typ, body := s.verified(w, r, maxSpaceRequestBytes, "space_open", "space_op")
	if body == nil {
		return
	}
	if s.Spaces.Info() == nil || !s.engineOK() {
		fail(w, 503, &Error{Code: "unavailable", Message: "this provider offers no spaces right now"})
		return
	}
	start := time.Now()
	var res map[string]any
	var e *Error
	id, op := "-", "open"
	if typ == "space_open" {
		var req OpenRequest
		if req, e = ParseOpen(body, s.Spaces.Cfg); e == nil {
			id = "sp_" + req.ID
			res, e = s.Spaces.Open(context.WithoutCancel(r.Context()), req)
		}
	} else {
		if m := spaceIDRe.FindString(strOf(body, "space_id")); m != "" {
			id = m
		}
		if op = strOf(body, "op"); opFields[op] == nil {
			op = "unknown"
		}
		res, e = s.Spaces.Op(r.Context(), body)
	}
	ms := time.Since(start).Milliseconds()
	if e != nil {
		s.Logf("spaces: %s %s outcome=%s reason=%s ms=%d", id, op, e.Code, orDash(e.Reason), ms)
		fail(w, statusOf(e.Code), e)
		return
	}
	if op != "http" { // a page is many requests; they would hide everything else
		s.Logf("spaces: %s %s outcome=ok ms=%d", id, op, ms)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
