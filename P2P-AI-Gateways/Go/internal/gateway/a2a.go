// a2a.go serves the Agent2Agent (A2A) protocol 1.0 as an opt-in door to agent runs (agent_runs*.go).
// Guide: docs/features/a2a-server.md. Evaluation and owner decisions (D1-D8): docs/features/a2a-protocol-support.md.
//
//	GET  /.well-known/agent-card.json   the gateway's signed Agent Card (public, like any A2A agent)
//	GET  /a2a/jwks.json                 the card's public key as a JWK Set (the card's jku)
//	POST /a2a/v1                        JSON-RPC 2.0 binding (SendMessage, SendStreamingMessage, GetTask,
//	                                    ListTasks, CancelTask, SubscribeToTask; the rest answer their A2A error)
//	*    /a2a/rest/...                  HTTP+JSON binding of the same operations (a2a_rest.go)
//
// An A2A task is an agent run: the task id is the run id, the context id is the run id too, a run waiting for a
// write approval is TASK_STATE_INPUT_REQUIRED, and the client answers it with a data part
// {"decision":"approve"|"reject","approvalId":..., "argumentsSha256":...}. NEXUS's own /v1/agents/runs routes stay
// the default and keep working unchanged; this file only translates.
//
// Inputs / trust boundaries: every request body, header and query value is untrusted client input. Only the card
// and its key set are served without a credential; every operation needs the same API key or universal account
// token as /v1/agents/runs, and a task is visible only to the key that started it (and admin keys).
//
// SECURITY controls:
//   - Off by default (GATEWAY_A2A); refused at start-up without agent runs, an https public URL and its own card
//     key, and on a gateway whose nodes may be strangers' (GATEWAY_NODE_TRUST=public, owner decision D6)
//     (CISA Secure by Design, NIST CM-7, CWE-1188).
//   - Authentication on every operation (CWE-306, NIST IA-2); object-level access through agentStore.get, so another
//     key's task answers TaskNotFound like an unknown id (CWE-639, OWASP API1).
//   - Strict allow-listed request fields, types and sizes; only text and data parts; url and raw parts are refused,
//     so the gateway never fetches a client-supplied URL (CWE-20, CWE-918, OWASP API7, API8).
//   - Push notifications are off unless GATEWAY_A2A_PUSH is on; then only to operator-listed hosts at public
//     addresses (a2a_push.go; CWE-918).
//   - Every write still waits for the run owner's approval, bound to the SHA-256 of the arguments; A2A cannot skip
//     or widen it (NIST AC-3, AC-6).
//   - Protocol version pinned to 1.0 via A2A-Version; anything else is VersionNotSupported (CWE-1287 type confusion).
//   - The Agent Card URL comes from configuration, never from the Host header (CWE-644); it is signed with JWS
//     EdDSA over its RFC 8785 canonical form so clients can pin the key (CWE-345, NIST SC-8, SC-13).
//   - Rate limits and stream caps of agent runs apply (enforce, openStream; CWE-400, CWE-770); fixed error texts
//     (CWE-209); logs carry key and task ids only, never prompts or answers (NIST AU-3, CWE-532).
//
// Dependencies: Go standard library only (crypto/ed25519 for the card signature).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// a2aVersion is the only A2A protocol version (Major.Minor) this facade speaks (owner decision D4).
	a2aVersion = "1.0"
	// a2aJSONRPCPath and a2aRESTPrefix are the two bindings the card names (owner decision D3: no gRPC).
	a2aJSONRPCPath = "/a2a/v1"
	a2aRESTPrefix  = "/a2a/rest"
	a2aCardPath    = "/.well-known/agent-card.json"
	a2aJWKSPath    = "/a2a/jwks.json"
	// a2aMaxParts bounds the parts of one message; text is also bounded by agentMaxInputBytes.
	a2aMaxParts = 32
	// a2aMaxPageSize bounds ListTasks (the spec default is 50).
	a2aMaxPageSize = 100
)

// A2A error codes of the JSON-RPC binding (spec section 5.4) and the JSON-RPC 2.0 ones used here.
const (
	a2aErrParse             = -32700
	a2aErrInvalidRequest    = -32600
	a2aErrMethodNotFound    = -32601
	a2aErrInvalidParams     = -32602
	a2aErrInternal          = -32603
	a2aErrTaskNotFound      = -32001
	a2aErrTaskNotCancelable = -32002
	a2aErrPushNotSupported  = -32003
	a2aErrUnsupportedOp     = -32004
	a2aErrContentType       = -32005
	a2aErrExtendedCard      = -32007
	a2aErrVersion           = -32009
)

// a2aIDRe allows message and context ids a client chooses: printable, no spaces, at most 128 bytes.
var a2aIDRe = regexp.MustCompile(`^[A-Za-z0-9._:@/+=-]{1,128}$`)

// a2aErr is an A2A error, rendered by each binding in its own form.
type a2aErr struct {
	code int     // JSON-RPC code
	msg  string  // fixed text, never internal detail (CWE-209)
	api  *apiErr // set: answer with the gateway's own HTTP error instead (a rate limit: 429 with Retry-After)
}

func (e *a2aErr) Error() string { return e.msg }

func newA2AErr(code int, msg string) *a2aErr { return &a2aErr{code: code, msg: msg} }

// a2aHTTP is the HTTP status, gRPC status name and ErrorInfo reason of a code (spec sections 5.4 and 11.6).
func a2aHTTP(code int) (int, string, string) {
	switch code {
	case a2aErrTaskNotFound:
		return 404, "NOT_FOUND", "TASK_NOT_FOUND"
	case a2aErrTaskNotCancelable:
		return 409, "FAILED_PRECONDITION", "TASK_NOT_CANCELABLE"
	case a2aErrPushNotSupported:
		return 400, "UNIMPLEMENTED", "PUSH_NOTIFICATION_NOT_SUPPORTED"
	case a2aErrUnsupportedOp:
		return 400, "UNIMPLEMENTED", "UNSUPPORTED_OPERATION"
	case a2aErrContentType:
		return 415, "INVALID_ARGUMENT", "CONTENT_TYPE_NOT_SUPPORTED"
	case a2aErrExtendedCard:
		return 400, "FAILED_PRECONDITION", "EXTENDED_AGENT_CARD_NOT_CONFIGURED"
	case a2aErrVersion:
		return 400, "UNIMPLEMENTED", "VERSION_NOT_SUPPORTED"
	case a2aErrInternal:
		return 500, "INTERNAL", ""
	}
	return 400, "INVALID_ARGUMENT", ""
}

// fromAPIErr maps an agent-run error to an A2A error: client faults are invalid params with the run API's fixed
// text; anything else is internal.
func fromAPIErr(e *apiErr) *a2aErr {
	if e.status >= 500 {
		return newA2AErr(a2aErrInternal, "internal error")
	}
	return newA2AErr(a2aErrInvalidParams, e.msg)
}

// ---------------------------------------------------------------- configuration and the card

// validA2AConfig is the start-up check of the GATEWAY_A2A* settings (config.go chain). It fails closed.
func validA2AConfig(c *Config) error {
	if c.A2ABlockS < 1 || c.A2ABlockS > 600 {
		return errors.New("GATEWAY_A2A_BLOCK_S must be 1-600 seconds")
	}
	if !c.A2A {
		return nil
	}
	if !c.AgentRuns {
		return errors.New("GATEWAY_A2A needs GATEWAY_AGENT_RUNS")
	}
	// SECURITY: owner decision D6: A2A tasks run on this gateway's nodes, so a gateway that strangers' nodes may
	// join does not offer it (NIST AC-4).
	if strings.EqualFold(strings.TrimSpace(c.NodeTrust), "public") {
		return errors.New("GATEWAY_A2A is not offered when GATEWAY_NODE_TRUST=public")
	}
	if _, err := a2aBaseURL(c.A2APublicURL); err != nil {
		return err
	}
	if c.A2AKeyFile == "" {
		return errors.New("GATEWAY_A2A needs GATEWAY_A2A_KEY_FILE")
	}
	// SECURITY: key separation by path as well as by value (NIST SP 800-57).
	for _, other := range []string{c.NodeKeyFile, c.PlanKeyFile, c.FederationKeyFile, c.PayQuoteKeyFile, c.DiscoveryKeyFile} {
		if other != "" && filepath.Clean(other) == filepath.Clean(c.A2AKeyFile) {
			return errors.New("GATEWAY_A2A_KEY_FILE must be its own file (not another gateway key)")
		}
	}
	if n := c.A2AName; n == "" || utf8.RuneCountInString(n) > 80 || !printableText(n) {
		return errors.New("GATEWAY_A2A_NAME must be 1-80 printable characters")
	}
	if c.A2ADefaultModel != "" && !modelNameRe.MatchString(c.A2ADefaultModel) {
		return errors.New("GATEWAY_A2A_DEFAULT_MODEL must be a model name")
	}
	if c.A2ADefaultProject != "" && !a2aIDRe.MatchString(c.A2ADefaultProject) {
		return errors.New("GATEWAY_A2A_DEFAULT_PROJECT must be a project id")
	}
	return nil
}

// printableText reports whether s has no control or invisible format characters (hidden text in a card is a
// known poisoning trick, CWE-74).
func printableText(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return false
		}
	}
	return true
}

// a2aBaseURL checks GATEWAY_A2A_PUBLIC_URL: https, a host, no user info, query or fragment; the path is kept
// without a trailing slash.
func a2aBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	// SECURITY: the card tells clients where to send prompts and credentials; https only (CWE-319).
	if raw == "" || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("GATEWAY_A2A_PUBLIC_URL must be an https URL with a host and no user info, query or fragment")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// a2aServer holds the signed card. It is built once at start-up and never changes while the gateway runs.
type a2aServer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	kid   string
	card  []byte // the served card JSON, signatures included
	etag  string
	jwks  []byte
	cfg   Config
	base  string
	block time.Duration
}

// newA2AServer loads (or creates, 0600) the card key and signs the card. otherPubs are the other signing keys in
// use; the same key value is refused (NIST SP 800-57 key separation).
func newA2AServer(cfg Config, otherPubs ...ed25519.PublicKey) (*a2aServer, error) {
	base, err := a2aBaseURL(cfg.A2APublicURL)
	if err != nil {
		return nil, err
	}
	priv, err := loadOrCreateSeedKey(cfg.A2AKeyFile, "a2a key file")
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	for _, o := range otherPubs {
		if o != nil && bytes.Equal(pub, o) {
			return nil, errors.New("GATEWAY_A2A_KEY_FILE must hold its own key")
		}
	}
	sum := sha256.Sum256(pub)
	s := &a2aServer{priv: priv, pub: pub, kid: "a2a-" + hex.EncodeToString(sum[:8]), cfg: cfg, base: base,
		block: time.Duration(cfg.A2ABlockS) * time.Second}
	card := s.unsignedCard()
	sig, err := signA2ACard(card, priv, s.kid, base+a2aJWKSPath)
	if err != nil {
		return nil, err
	}
	card["signatures"] = []any{sig}
	if s.card, err = json.Marshal(card); err != nil {
		return nil, err
	}
	cs := sha256.Sum256(s.card)
	s.etag = `"` + hex.EncodeToString(cs[:16]) + `"`
	s.jwks, _ = json.Marshal(Map{"keys": []any{Map{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": s.kid,
		"x": base64.RawURLEncoding.EncodeToString(pub)}}})
	return s, nil
}

// unsignedCard is the Agent Card (spec section 4.4.1) without signatures. Only fields with non-default values are
// set, so the JSON served is the same object that was canonicalized and signed (spec section 8.4.1).
func (s *a2aServer) unsignedCard() Map {
	skills := []any{Map{
		"id": "agent-run", "name": "Project agent run",
		"description": "Works on a NEXUS P2P project with the gateway's read tools; every write waits for the caller's approval as an input-required step.",
		"tags":        []any{"coding", "files", "agent"},
		"examples":    []any{"Summarize the README of my project.", "Find where the config file is read."},
	}}
	return Map{
		"name":        s.cfg.A2AName,
		"description": "A NEXUS P2P gateway. Each A2A task is a durable agent run on one of the caller's projects.",
		"supportedInterfaces": []any{
			Map{"url": s.base + a2aJSONRPCPath, "protocolBinding": "JSONRPC", "protocolVersion": a2aVersion},
			Map{"url": s.base + a2aRESTPrefix, "protocolBinding": "HTTP+JSON", "protocolVersion": a2aVersion},
		},
		"version":              Version,
		"capabilities":         Map{"streaming": true, "pushNotifications": s.cfg.A2APush, "extendedAgentCard": false},
		"securitySchemes":      Map{"gatewayKey": Map{"httpAuthSecurityScheme": Map{"scheme": "Bearer", "description": "A gateway API key or a universal account token"}}},
		"securityRequirements": []any{Map{"schemes": Map{"gatewayKey": Map{}}}},
		"defaultInputModes":    []any{"text/plain", "application/json"},
		"defaultOutputModes":   []any{"text/plain", "application/json"},
		"skills":               skills,
	}
}

// signA2ACard returns the AgentCardSignature of card (spec section 8.4.2): JWS with a detached payload, the RFC 8785
// canonical card without "signatures", alg EdDSA (RFC 8037).
func signA2ACard(card Map, priv ed25519.PrivateKey, kid, jku string) (Map, error) {
	payload, err := a2aCardPayload(card)
	if err != nil {
		return nil, err
	}
	hdr, err := canonicalJSON(Map{"alg": "EdDSA", "typ": "JOSE", "kid": kid, "jku": jku})
	if err != nil {
		return nil, err
	}
	protected := base64.RawURLEncoding.EncodeToString(hdr)
	input := protected + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(input))
	return Map{"protected": protected, "signature": base64.RawURLEncoding.EncodeToString(sig)}, nil
}

// a2aCardPayload is the canonical JWS payload of a card: every field but "signatures", RFC 8785.
func a2aCardPayload(card Map) ([]byte, error) {
	c := Map{}
	for k, v := range card {
		if k != "signatures" {
			c[k] = v
		}
	}
	return canonicalJSON(c)
}

// verifyA2ACard checks one EdDSA signature of a card against pub. It is what a client with a pinned key does (and
// what the tests do); it refuses any other alg (CWE-347, no "alg":"none").
func verifyA2ACard(cardJSON []byte, pub ed25519.PublicKey) error {
	var card Map
	if err := json.Unmarshal(cardJSON, &card); err != nil {
		return errors.New("card is not a JSON object")
	}
	sigs, _ := card["signatures"].([]any)
	if len(sigs) == 0 {
		return errors.New("card is not signed")
	}
	payload, err := a2aCardPayload(card)
	if err != nil {
		return err
	}
	for _, s := range sigs {
		m, _ := s.(map[string]any)
		prot, _ := m["protected"].(string)
		sigB64, _ := m["signature"].(string)
		hdrRaw, err1 := base64.RawURLEncoding.DecodeString(prot)
		sig, err2 := base64.RawURLEncoding.DecodeString(sigB64)
		var hdr Map
		if err1 != nil || err2 != nil || json.Unmarshal(hdrRaw, &hdr) != nil || hdr["alg"] != "EdDSA" {
			continue
		}
		if ed25519.Verify(pub, []byte(prot+"."+base64.RawURLEncoding.EncodeToString(payload)), sig) {
			return nil
		}
	}
	return errors.New("no valid signature for the pinned key")
}

// canonicalJSON encodes v per RFC 8785 (JCS) for the value kinds a card holds: objects, arrays, strings, booleans,
// null and integers. Object keys are sorted by UTF-16 code units; strings escape only what JCS escapes. Non-integer
// numbers are refused rather than risk a form a verifier would not reproduce.
func canonicalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := jcsWrite(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func jcsWrite(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		jcsString(b, x)
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		if x != float64(int64(x)) || x > 1<<53 || x < -(1<<53) {
			return errors.New("canonical JSON: only integers are supported")
		}
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := jcsWrite(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		l := make([]any, len(x))
		for i, s := range x {
			l[i] = s
		}
		return jcsWrite(b, l)
	case map[string]any: // Map is an alias of this type
		return jcsObject(b, x)
	default:
		return fmt.Errorf("canonical JSON: unsupported type %T", v)
	}
	return nil
}

func jcsObject(b *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// RFC 8785 section 3.2.3: sort by UTF-16 code units.
	sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		jcsString(b, k)
		b.WriteByte(':')
		if err := jcsWrite(b, m[k]); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

func utf16Less(a, b string) bool {
	ua, ub := utf16Units(a), utf16Units(b)
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func utf16Units(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for _, r := range s {
		if r >= 0x10000 {
			r -= 0x10000
			out = append(out, uint16(0xd800+(r>>10)), uint16(0xdc00+(r&0x3ff)))
		} else {
			out = append(out, uint16(r))
		}
	}
	return out
}

// jcsString writes s as ECMAScript JSON.stringify does (RFC 8785 section 3.2.2.2).
func jcsString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ---------------------------------------------------------------- routing

// isA2ARoute reports whether p belongs to the A2A facade.
func isA2ARoute(p string) bool {
	return p == a2aCardPath || p == a2aJWKSPath || p == a2aJSONRPCPath || p == a2aDirectoryPath || p == a2aRESTPrefix || strings.HasPrefix(p, a2aRESTPrefix+"/")
}

// handleA2A routes the A2A paths. With the facade off every path is a plain 404, so a gateway that did not opt in
// reveals nothing (CWE-200).
func (g *Gateway) handleA2A(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.a2a == nil || g.agents == nil || g.projects == nil {
		return newErr(404, "not found", "not_found")
	}
	switch p := r.URL.Path; {
	case p == a2aCardPath || p == a2aJWKSPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		body, etag := g.a2a.card, g.a2a.etag
		if p == a2aJWKSPath {
			body, etag = g.a2a.jwks, ""
		}
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("X-Content-Type-Options", "nosniff")
		// The card changes only with a restart; one hour of caching is the spec's SHOULD (section 8.6.1).
		h.Set("Cache-Control", "public, max-age=3600")
		if etag != "" {
			h.Set("ETag", etag)
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return nil
			}
		}
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			// A failed write means the client went away; nothing more to do.
			_, _ = w.Write(body)
		}
		return nil
	case p == a2aJSONRPCPath:
		return g.a2aJSONRPC(w, r, ip)
	case p == a2aDirectoryPath:
		return g.a2aDirectory(w, r, ip) // A2A-4a hub card directory (a2a_directory.go)
	default:
		return g.a2aREST(w, r, ip)
	}
}

// a2aCheckVersion reads A2A-Version (header, else query parameter). Only 1.0 is spoken (owner decision D4); an
// empty value means 0.3 by the spec and is refused too.
func a2aCheckVersion(r *http.Request) *a2aErr {
	v := strings.TrimSpace(r.Header.Get("A2A-Version"))
	if v == "" {
		v = strings.TrimSpace(r.URL.Query().Get("A2A-Version"))
	}
	// Major.Minor; a patch number, if sent, is ignored (spec section 3.2.6).
	if parts := strings.Split(v, "."); len(parts) >= 2 && parts[0]+"."+parts[1] == a2aVersion && len(parts) <= 3 {
		return nil
	}
	return newA2AErr(a2aErrVersion, "this agent speaks A2A version 1.0 only; send the header A2A-Version: 1.0")
}

// ---------------------------------------------------------------- operations (shared by both bindings)

// a2aSendParams is a validated SendMessageRequest.
type a2aSendParams struct {
	text            string // the user's text parts, joined
	decision        Map    // a data part answering an input-required task
	taskID          string // set: continue that task
	projectID       string
	model           string
	bundle          string
	tools           []any // tool names for the run; parseRunTools checks them like /v1/agents/runs does
	returnImmediate bool
	historyLength   int
	push            *a2aPushConfig // configuration.taskPushNotificationConfig (push on only)
}

// parseSendParams validates a SendMessageRequest (proto lf.a2a.v1) against an allow-list.
func (g *Gateway) parseSendParams(p Map) (*a2aSendParams, *a2aErr) {
	bad := func(msg string) *a2aErr { return newA2AErr(a2aErrInvalidParams, msg) }
	for k := range p {
		switch k {
		case "tenant", "message", "configuration", "metadata":
		default:
			return nil, bad("unknown field " + safeField(k))
		}
	}
	if t, present := p["tenant"]; present && t != nil && t != "" {
		return nil, bad("this agent has no tenants; leave tenant empty")
	}
	out := &a2aSendParams{}
	if c, present := p["configuration"]; present && c != nil {
		cm, ok := c.(map[string]any)
		if !ok {
			return nil, bad("configuration must be an object")
		}
		for k, v := range cm {
			switch k {
			case "acceptedOutputModes":
				l, ok := v.([]any)
				if !ok || len(l) > 32 {
					return nil, bad("acceptedOutputModes must be a list of media types")
				}
				if len(l) > 0 && !acceptsOurOutput(l) {
					return nil, newA2AErr(a2aErrContentType, "this agent answers in text/plain and application/json only")
				}
			case "taskPushNotificationConfig":
				if v == nil {
					break
				}
				if g.a2aPush == nil {
					return nil, newA2AErr(a2aErrPushNotSupported, "push notifications are not supported")
				}
				pm, ok := v.(map[string]any)
				if !ok {
					return nil, bad("taskPushNotificationConfig must be an object")
				}
				// A config may only come with a new task; taskId is checked once the message is read.
				pc, ae := g.a2aPush.parseA2APushConfig(pm, "")
				if ae != nil {
					return nil, ae
				}
				out.push = pc
			case "historyLength":
				n, ok := v.(float64)
				if !ok || n < 0 || n > 1000 || n != float64(int(n)) {
					return nil, bad("historyLength must be a whole number from 0 to 1000")
				}
				out.historyLength = int(n)
			case "returnImmediately":
				b, ok := v.(bool)
				if !ok {
					return nil, bad("returnImmediately must be a boolean")
				}
				out.returnImmediate = b
			default:
				return nil, bad("unknown configuration field " + safeField(k))
			}
		}
	}
	if md, present := p["metadata"]; present && md != nil {
		mm, ok := md.(map[string]any)
		if !ok {
			return nil, bad("metadata must be an object")
		}
		// Only the "nexus" key means anything here: {"nexus":{"projectId","model","bundle"}}; other keys are the
		// client's own and are ignored, as metadata is meant to be. "tools" is a list of tool names.
		if nx, present := mm["nexus"]; present {
			nm, ok := nx.(map[string]any)
			if !ok {
				return nil, bad("metadata.nexus must be an object")
			}
			for k, v := range nm {
				if k == "tools" {
					l, ok := v.([]any)
					if !ok || len(l) > agentMaxRunTools {
						return nil, bad(fmt.Sprintf("metadata.nexus.tools must be a list of at most %d tool names", agentMaxRunTools))
					}
					out.tools = l
					continue
				}
				s, ok := v.(string)
				if !ok {
					return nil, bad("metadata.nexus values must be strings")
				}
				switch k {
				case "projectId":
					out.projectID = s
				case "model":
					out.model = s
				case "bundle":
					out.bundle = s
				default:
					return nil, bad("unknown metadata.nexus field " + safeField(k))
				}
			}
		}
	}
	msg, ok := p["message"].(map[string]any)
	if !ok {
		return nil, bad("message is required")
	}
	for k := range msg {
		switch k {
		case "messageId", "contextId", "taskId", "role", "parts", "metadata", "extensions", "referenceTaskIds":
		default:
			return nil, bad("unknown message field " + safeField(k))
		}
	}
	if id, _ := msg["messageId"].(string); !a2aIDRe.MatchString(id) {
		return nil, bad("message.messageId must be 1-128 printable characters without spaces")
	}
	if msg["role"] != "ROLE_USER" {
		return nil, bad(`message.role must be "ROLE_USER"`)
	}
	if l, present := msg["referenceTaskIds"]; present && l != nil {
		if rl, ok := l.([]any); !ok || len(rl) > 0 {
			return nil, newA2AErr(a2aErrUnsupportedOp, "referenceTaskIds are not supported")
		}
	}
	if tid, present := msg["taskId"]; present && tid != nil && tid != "" {
		s, _ := tid.(string)
		if !agentRunIDRe.MatchString(s) {
			return nil, newA2AErr(a2aErrTaskNotFound, "task not found")
		}
		out.taskID = s
	}
	if cid, present := msg["contextId"]; present && cid != nil && cid != "" {
		s, _ := cid.(string)
		// The context of a task is the task itself; a new task's context is chosen by this agent (spec 3.4.1).
		if !a2aIDRe.MatchString(s) || (out.taskID != "" && s != out.taskID) {
			return nil, bad("message.contextId must be the task id of the task it continues")
		}
	}
	parts, ok := msg["parts"].([]any)
	if !ok || len(parts) == 0 || len(parts) > a2aMaxParts {
		return nil, bad(fmt.Sprintf("message.parts must hold 1 to %d parts", a2aMaxParts))
	}
	var text strings.Builder
	for _, raw := range parts {
		part, ok := raw.(map[string]any)
		if !ok {
			return nil, bad("each part must be an object")
		}
		kinds := 0
		for k, v := range part {
			switch k {
			case "text":
				s, ok := v.(string)
				if !ok {
					return nil, bad("part.text must be a string")
				}
				kinds++
				if text.Len() > 0 {
					text.WriteString("\n\n")
				}
				text.WriteString(s)
			case "data":
				d, ok := v.(map[string]any)
				if !ok {
					return nil, bad("part.data must be an object")
				}
				kinds++
				if out.decision != nil {
					return nil, bad("at most one data part")
				}
				out.decision = d
			case "url", "raw":
				// SECURITY: the gateway never fetches a client-chosen URL and does not take files over A2A (CWE-918).
				return nil, newA2AErr(a2aErrContentType, "url and raw parts are not accepted; send text or data parts")
			case "mediaType", "filename":
				if _, ok := v.(string); !ok {
					return nil, bad("part." + k + " must be a string")
				}
			case "metadata":
			default:
				return nil, bad("unknown part field " + safeField(k))
			}
		}
		if kinds != 1 {
			return nil, bad("each part must hold exactly one of text or data")
		}
	}
	if text.Len() > agentMaxInputBytes {
		return nil, bad("the message text is too large")
	}
	out.text = text.String()
	if out.push != nil && out.taskID != "" {
		// An existing task takes CreateTaskPushNotificationConfig instead (one path, one set of checks).
		return nil, bad("taskPushNotificationConfig comes with a new task only; use CreateTaskPushNotificationConfig")
	}
	if out.taskID == "" {
		if out.decision != nil {
			return nil, newA2AErr(a2aErrContentType, "a new task takes text parts only")
		}
		if strings.TrimSpace(out.text) == "" {
			return nil, bad("a new task needs a text part")
		}
		if out.projectID == "" {
			out.projectID = g.Cfg.A2ADefaultProject
		}
		if out.model == "" {
			out.model = g.Cfg.A2ADefaultModel
		}
		if out.projectID == "" || out.model == "" {
			return nil, bad("name the project and model in metadata.nexus.projectId and metadata.nexus.model (this gateway has no default)")
		}
	}
	return out, nil
}

// acceptsOurOutput reports whether a client's accepted output modes include text/plain or application/json.
func acceptsOurOutput(l []any) bool {
	for _, v := range l {
		s, _ := v.(string)
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "text/plain", "application/json", "*/*", "text/*", "application/*":
			return true
		}
	}
	return false
}

// a2aSend runs SendMessage: it starts a run, or answers the approval a run waits for, and returns the run.
func (g *Gateway) a2aSend(r *http.Request, k *APIKey, sp *a2aSendParams) (*agentRun, *a2aErr) {
	if e := g.enforce(k); e != nil {
		return nil, &a2aErr{api: e} // answered by the binding as the gateway's own 429
	}
	if sp.taskID == "" {
		if sp.push != nil {
			// Checked before the run starts, so a full table does not leave a run the client did not expect.
			if ae := g.a2aPush.room(""); ae != nil {
				return nil, ae
			}
		}
		body := Map{"project_id": sp.projectID, "model": sp.model, "messages": []any{Map{"role": "user", "content": sp.text}}}
		if sp.bundle != "" {
			body["bundle"] = sp.bundle
		}
		if len(sp.tools) > 0 {
			// SECURITY: the same checks as /v1/agents/runs: write tools need the editor role and every write call
			// an approval; A2A cannot name a tool the run API would refuse (NIST AC-3, AC-6).
			body["tools"] = sp.tools
		}
		run, e := g.startRunFromBody(r, k, body)
		if e != nil {
			return nil, fromAPIErr(e)
		}
		log.Printf("a2a: key %s started task %s", k.ID, run.ID)
		if sp.push != nil {
			if _, ae := g.a2aPushAdd(k, run, sp.push); ae != nil {
				// Only a race with other clients filling the table gets here; the task runs, without a webhook.
				log.Printf("a2a: key %s task %s push config not stored (table full)", k.ID, run.ID)
			}
		}
		return run, nil
	}
	run, err := g.agents.get(k, sp.taskID)
	if err != nil || run.KeyID != k.ID {
		// SECURITY: another key's task is "not found", like an unknown id (CWE-639); admins read but do not decide.
		return nil, newA2AErr(a2aErrTaskNotFound, "task not found")
	}
	if run.terminal() {
		return nil, newA2AErr(a2aErrUnsupportedOp, "the task has finished; start a new task")
	}
	a := g.agents.pendingApproval(run.ID)
	if a == nil {
		return nil, newA2AErr(a2aErrUnsupportedOp, "the task is not waiting for input")
	}
	d := sp.decision
	if d == nil {
		return nil, newA2AErr(a2aErrInvalidParams, `answer with a data part {"decision":"approve"|"reject","approvalId":...,"argumentsSha256":...}`)
	}
	for key := range d {
		switch key {
		case "decision", "approvalId", "argumentsSha256":
		default:
			return nil, newA2AErr(a2aErrInvalidParams, "unknown decision field "+safeField(key))
		}
	}
	id, _ := d["approvalId"].(string)
	digest, _ := d["argumentsSha256"].(string)
	var decision string
	switch d["decision"] {
	case "approve":
		decision = approvalApproved
		// SECURITY: approval is bound to the exact arguments the caller was shown (CWE-367 TOCTOU).
		if !agentDigestRe.MatchString(digest) {
			return nil, newA2AErr(a2aErrInvalidParams, "argumentsSha256 (64 lowercase hex digits) is required to approve")
		}
	case "reject":
		decision = approvalRejected
	default:
		return nil, newA2AErr(a2aErrInvalidParams, `decision must be "approve" or "reject"`)
	}
	if !agentApprovalIDRe.MatchString(id) {
		return nil, newA2AErr(a2aErrInvalidParams, "approvalId must be the approval id from the task status")
	}
	if _, err := g.agents.decide(run.ID, id, decision, digest); err != nil {
		if errors.Is(err, errApprovalMismatch) {
			return nil, newA2AErr(a2aErrInvalidParams, "the arguments differ from the ones shown; read the task again")
		}
		return nil, newA2AErr(a2aErrUnsupportedOp, "no such pending approval (decided, expired, or the task has finished)")
	}
	// SECURITY: an audit record of every decision, without the arguments (NIST AU-2, AU-3).
	log.Printf("a2a: key %s %s call %d (%s) of task %s", k.ID, decision, a.Call, a.Tool, run.ID)
	return run, nil
}

// a2aWait blocks until the task is terminal or waits for input, the configured bound passes or the client leaves.
func (g *Gateway) a2aWait(r *http.Request, id string) {
	end := time.NewTimer(g.a2a.block)
	defer end.Stop()
	for {
		_, terminal, changed := g.agents.watch(id)
		if terminal || g.agents.pendingApproval(id) != nil {
			return
		}
		select {
		case <-changed:
		case <-end.C:
			return
		case <-r.Context().Done():
			return
		case <-g.stop:
			return
		}
	}
}

// a2aState maps a run to an A2A task state.
func (g *Gateway) a2aState(run *agentRun) string {
	switch run.State {
	case agentQueued:
		return "TASK_STATE_SUBMITTED"
	case agentRunning:
		if g.agents.pendingApproval(run.ID) != nil {
			return "TASK_STATE_INPUT_REQUIRED"
		}
		return "TASK_STATE_WORKING"
	case agentCompleted:
		return "TASK_STATE_COMPLETED"
	case agentFailed:
		return "TASK_STATE_FAILED"
	case agentCancelled:
		return "TASK_STATE_CANCELED"
	}
	return "TASK_STATE_UNSPECIFIED"
}

func a2aTerminalState(s string) bool {
	switch s {
	case "TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED":
		return true
	}
	return false
}

// a2aTimestamp is the time of the run's latest change, ISO 8601 UTC with milliseconds (spec section 5.6.1).
func a2aTimestamp(run *agentRun) string {
	t := run.CreatedAt
	if run.StartedAt > t {
		t = run.StartedAt
	}
	if run.FinishedAt > t {
		t = run.FinishedAt
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02T15:04:05.000Z")
}

// a2aStatus is the TaskStatus of a run: an input-required status carries the pending call (the caller's own data,
// so the caller can decide), a failed one the fixed error code.
func (g *Gateway) a2aStatus(run *agentRun) Map {
	st := Map{"state": g.a2aState(run), "timestamp": a2aTimestamp(run)}
	agentMsg := func(parts ...any) Map {
		return Map{"messageId": "status-" + run.ID + "-" + strconv.Itoa(run.Events), "contextId": run.ID, "taskId": run.ID,
			"role": "ROLE_AGENT", "parts": parts}
	}
	switch st["state"] {
	case "TASK_STATE_INPUT_REQUIRED":
		if a := g.agents.pendingApproval(run.ID); a != nil {
			v := approvalView(run.ID, a)
			st["message"] = agentMsg(
				Map{"text": "The run wants to call " + a.Tool + ". Approve or reject it: send a message with this task's taskId and one data part {\"decision\":\"approve\"|\"reject\",\"approvalId\",\"argumentsSha256\"}."},
				Map{"data": Map{"approvalId": v["id"], "tool": v["tool"], "access": v["access"], "arguments": v["arguments"],
					"argumentsSha256": v["arguments_sha256"], "expiresAt": time.Unix(a.Expires.Unix(), 0).UTC().Format(time.RFC3339)},
					"mediaType": "application/json"})
		}
	case "TASK_STATE_FAILED":
		code := run.Error
		if code == "" {
			code = "failed"
		}
		st["message"] = agentMsg(Map{"text": "The run failed: " + code})
	}
	return st
}

// a2aTask is the Task of a run (spec section 4.1.1). Artifacts: the final answer, when there is one.
func (g *Gateway) a2aTask(run *agentRun, withArtifacts bool) Map {
	t := Map{"id": run.ID, "contextId": run.ID, "status": g.a2aStatus(run),
		"metadata": Map{"nexus": Map{"projectId": run.ProjectID, "model": run.Model, "steps": run.Steps, "toolCalls": run.ToolCalls}}}
	if withArtifacts {
		if a := a2aResultArtifact(run); a != nil {
			t["artifacts"] = []any{a}
		}
	}
	return t
}

func a2aResultArtifact(run *agentRun) Map {
	if run.State != agentCompleted || run.Result == "" {
		return nil
	}
	return Map{"artifactId": "result", "name": "result", "parts": []any{Map{"text": run.Result, "mediaType": "text/plain"}}}
}

// a2aGet is GetTask.
func (g *Gateway) a2aGet(k *APIKey, id string) (*agentRun, *a2aErr) {
	if !agentRunIDRe.MatchString(id) {
		return nil, newA2AErr(a2aErrTaskNotFound, "task not found")
	}
	run, err := g.agents.get(k, id)
	if err != nil {
		return nil, newA2AErr(a2aErrTaskNotFound, "task not found")
	}
	return run, nil
}

// a2aCancel is CancelTask.
func (g *Gateway) a2aCancel(r *http.Request, k *APIKey, id string) (*agentRun, *a2aErr) {
	if e := g.enforce(k); e != nil {
		return nil, &a2aErr{api: e}
	}
	run, ae := g.a2aGet(k, id)
	if ae != nil {
		return nil, ae
	}
	if run.terminal() || !g.agents.cancel(run.ID, errAgentCancelled) {
		return nil, newA2AErr(a2aErrTaskNotCancelable, "the task has already finished")
	}
	log.Printf("a2a: key %s cancelled task %s", k.ID, run.ID)
	// The executor ends the run once its current model or tool call returns; wait up to a second so the answer
	// usually shows the final state (as POST /v1/agents/runs/{id}/cancel does).
	wait := time.NewTimer(time.Second)
	defer wait.Stop()
waiting:
	for {
		_, terminal, changed := g.agents.watch(run.ID)
		if terminal {
			break
		}
		select {
		case <-changed:
		case <-wait.C:
			break waiting
		case <-r.Context().Done():
			break waiting
		}
	}
	cur, err := g.agents.get(k, run.ID)
	if err != nil {
		return nil, newA2AErr(a2aErrTaskNotFound, "task not found")
	}
	return cur, nil
}

// a2aListParams is a validated ListTasksRequest.
type a2aListParams struct {
	contextID, status string
	pageSize, offset  int
	after             time.Time
	artifacts         bool
}

// parseListParams validates ListTasks parameters given as strings (query) or JSON values (JSON-RPC).
func parseListParams(p Map) (*a2aListParams, *a2aErr) {
	bad := func(msg string) *a2aErr { return newA2AErr(a2aErrInvalidParams, msg) }
	out := &a2aListParams{pageSize: 50}
	num := func(v any) (int, bool) {
		switch x := v.(type) {
		case float64:
			return int(x), x == float64(int(x))
		case string:
			n, err := strconv.Atoi(x)
			return n, err == nil
		}
		return 0, false
	}
	for k, v := range p {
		switch k {
		case "tenant":
			if v != nil && v != "" {
				return nil, bad("this agent has no tenants; leave tenant empty")
			}
		case "contextId":
			s, _ := v.(string)
			if s != "" && !a2aIDRe.MatchString(s) {
				return nil, bad("contextId is not a valid id")
			}
			out.contextID = s
		case "status":
			s, _ := v.(string)
			if s != "" && s != "TASK_STATE_UNSPECIFIED" && !strings.HasPrefix(s, "TASK_STATE_") {
				return nil, bad("status must be a TaskState name")
			}
			if s != "TASK_STATE_UNSPECIFIED" {
				out.status = s
			}
		case "pageSize":
			n, ok := num(v)
			if !ok || n < 1 || n > a2aMaxPageSize {
				return nil, bad(fmt.Sprintf("pageSize must be 1 to %d", a2aMaxPageSize))
			}
			out.pageSize = n
		case "pageToken":
			s, _ := v.(string)
			if s == "" {
				continue
			}
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > agentMaxStoredRunsGuard {
				return nil, bad("pageToken is not a token from this agent")
			}
			out.offset = n
		case "historyLength":
			if n, ok := num(v); !ok || n < 0 || n > 1000 {
				return nil, bad("historyLength must be 0 to 1000")
			}
		case "statusTimestampAfter":
			s, _ := v.(string)
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return nil, bad("statusTimestampAfter must be an RFC 3339 time")
			}
			out.after = t
		case "includeArtifacts":
			switch v {
			case true, "true":
				out.artifacts = true
			case false, "false":
			default:
				return nil, bad("includeArtifacts must be a boolean")
			}
		default:
			return nil, bad("unknown field " + safeField(k))
		}
	}
	return out, nil
}

// agentMaxStoredRunsGuard bounds a page token (far above any key's stored runs).
const agentMaxStoredRunsGuard = 1 << 20

// a2aList is ListTasks: the key's own tasks, newest first.
func (g *Gateway) a2aList(k *APIKey, lp *a2aListParams) Map {
	all := g.agents.list(k, agentMaxStoredRunsGuard)
	var sel []*agentRun
	for _, run := range all {
		if lp.contextID != "" && run.ID != lp.contextID {
			continue
		}
		if lp.status != "" && g.a2aState(run) != lp.status {
			continue
		}
		if !lp.after.IsZero() {
			if ts, err := time.Parse("2006-01-02T15:04:05.000Z", a2aTimestamp(run)); err != nil || !ts.After(lp.after) {
				continue
			}
		}
		sel = append(sel, run)
	}
	tasks := []any{}
	next := ""
	if lp.offset < len(sel) {
		end := lp.offset + lp.pageSize
		if end < len(sel) {
			next = strconv.Itoa(end)
		} else {
			end = len(sel)
		}
		for _, run := range sel[lp.offset:end] {
			tasks = append(tasks, g.a2aTask(run, lp.artifacts))
		}
	}
	return Map{"tasks": tasks, "nextPageToken": next, "pageSize": lp.pageSize, "totalSize": len(sel)}
}

// a2aStream writes a task's StreamResponse events as SSE until the task is terminal or waits for input (spec section
// 3.1.2 and 11.7). wrap turns one StreamResponse into the binding's data line (JSON-RPC envelope or bare).
func (g *Gateway) a2aStream(w http.ResponseWriter, r *http.Request, k *APIKey, id string, wrap func(Map) any) *apiErr {
	release, err := g.agents.openStream(k)
	if err != nil {
		e := newErr(429, "too many open event streams", "too_many_streams")
		e.retry = 5
		return e
	}
	defer release()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	rc := http.NewResponseController(w)
	emit := func(sr Map) bool {
		b, err := json.Marshal(wrap(sr))
		if err != nil {
			return false
		}
		// One JSON line (json.Marshal escapes newlines), so the SSE framing cannot be broken (CWE-93).
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	keep := time.NewTicker(agentKeepalive)
	defer keep.Stop()
	end := time.NewTimer(agentStreamMax)
	defer end.Stop()
	first, last := true, ""
	for {
		_, _, changed := g.agents.watch(id)
		run, err := g.agents.get(k, id)
		if err != nil {
			return nil
		}
		state := g.a2aState(run)
		if first {
			if !emit(Map{"task": g.a2aTask(run, true)}) {
				return nil
			}
			first, last = false, state
		} else if state != last {
			if a := a2aResultArtifact(run); a != nil && state == "TASK_STATE_COMPLETED" {
				if !emit(Map{"artifactUpdate": Map{"taskId": run.ID, "contextId": run.ID, "artifact": a, "lastChunk": true}}) {
					return nil
				}
			}
			if !emit(Map{"statusUpdate": Map{"taskId": run.ID, "contextId": run.ID, "status": g.a2aStatus(run)}}) {
				return nil
			}
			last = state
		}
		if a2aTerminalState(state) || state == "TASK_STATE_INPUT_REQUIRED" {
			return nil // terminal or interrupted: the stream closes (spec section 3.1.2)
		}
		select {
		case <-changed:
		case <-keep.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil || rc.Flush() != nil {
				return nil
			}
		case <-r.Context().Done():
			return nil
		case <-end.C:
			return nil
		case <-g.stop:
			return nil
		}
	}
}

// ---------------------------------------------------------------- JSON-RPC binding (spec section 9)

// a2aJSONRPC serves POST /a2a/v1.
func (g *Gateway) a2aJSONRPC(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if r.Method != http.MethodPost {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	r.Body = http.MaxBytesReader(w, r.Body, g.Cfg.MaxBodyBytes) // streaming cap (CWE-770)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return newErr(413, "request too large", "too_large")
		}
		return newErr(400, "unreadable body", "invalid_request")
	}
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return a2aRPCReply(w, nil, nil, newA2AErr(a2aErrParse, "Invalid JSON payload"))
	}
	id := req.ID
	// A request id is a string or a number; batches and notifications are not served (one call per POST).
	if req.JSONRPC != "2.0" || len(id) == 0 || (id[0] != '"' && (id[0] < '0' || id[0] > '9') && id[0] != '-') || len(id) > 140 {
		return a2aRPCReply(w, nil, nil, newA2AErr(a2aErrInvalidRequest, "Request payload validation error"))
	}
	if ve := a2aCheckVersion(r); ve != nil {
		return a2aRPCReply(w, id, nil, ve)
	}
	params := Map{}
	if len(req.Params) > 0 && string(req.Params) != "null" {
		if json.Unmarshal(req.Params, &params) != nil || params == nil {
			return a2aRPCReply(w, id, nil, newA2AErr(a2aErrInvalidParams, "params must be an object"))
		}
	}
	switch req.Method {
	case "SendMessage", "SendStreamingMessage":
		sp, ae := g.parseSendParams(params)
		if ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		if req.Method == "SendStreamingMessage" {
			sp.returnImmediate = true
		}
		run, ae := g.a2aSend(r, k, sp)
		if ae != nil {
			if ae.api != nil {
				return ae.api // the gateway's own rate-limit answer (429 with Retry-After)
			}
			return a2aRPCReply(w, id, nil, ae)
		}
		if req.Method == "SendStreamingMessage" {
			return g.a2aStream(w, r, k, run.ID, func(sr Map) any { return Map{"jsonrpc": "2.0", "id": id, "result": sr} })
		}
		if !sp.returnImmediate {
			g.a2aWait(r, run.ID)
		}
		cur, ae := g.a2aGet(k, run.ID)
		if ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		return a2aRPCReply(w, id, Map{"task": g.a2aTask(cur, true)}, nil)
	case "GetTask":
		if ae := onlyKeys(params, "tenant", "id", "historyLength"); ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		tid, _ := params["id"].(string)
		run, ae := g.a2aGet(k, tid)
		if ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		return a2aRPCReply(w, id, g.a2aTask(run, true), nil)
	case "ListTasks":
		lp, ae := parseListParams(params)
		if ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		return a2aRPCReply(w, id, g.a2aList(k, lp), nil)
	case "CancelTask":
		if ae := onlyKeys(params, "tenant", "id", "metadata"); ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		tid, _ := params["id"].(string)
		run, ae := g.a2aCancel(r, k, tid)
		if ae != nil {
			if ae.api != nil {
				return ae.api
			}
			return a2aRPCReply(w, id, nil, ae)
		}
		return a2aRPCReply(w, id, g.a2aTask(run, true), nil)
	case "SubscribeToTask":
		if ae := onlyKeys(params, "tenant", "id"); ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		tid, _ := params["id"].(string)
		run, ae := g.a2aGet(k, tid)
		if ae != nil {
			return a2aRPCReply(w, id, nil, ae)
		}
		if a2aTerminalState(g.a2aState(run)) {
			return a2aRPCReply(w, id, nil, newA2AErr(a2aErrUnsupportedOp, "the task has finished"))
		}
		return g.a2aStream(w, r, k, run.ID, func(sr Map) any { return Map{"jsonrpc": "2.0", "id": id, "result": sr} })
	case "GetExtendedAgentCard":
		return a2aRPCReply(w, id, nil, newA2AErr(a2aErrExtendedCard, "this agent has no extended card"))
	case "CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "ListTaskPushNotificationConfigs", "DeleteTaskPushNotificationConfig":
		if g.a2aPush == nil {
			return a2aRPCReply(w, id, nil, newA2AErr(a2aErrPushNotSupported, "push notifications are not supported"))
		}
		res, ae := g.a2aPushRPC(k, req.Method, params)
		return a2aRPCReply(w, id, res, ae)
	}
	return a2aRPCReply(w, id, nil, newA2AErr(a2aErrMethodNotFound, "Method not found"))
}

// onlyKeys refuses parameters outside the allow-list (CWE-20).
func onlyKeys(p Map, allowed ...string) *a2aErr {
	for k := range p {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
				break
			}
		}
		if !found {
			return newA2AErr(a2aErrInvalidParams, "unknown field "+safeField(k))
		}
	}
	if t, present := p["tenant"]; present && t != nil && t != "" {
		return newA2AErr(a2aErrInvalidParams, "this agent has no tenants; leave tenant empty")
	}
	return nil
}

// a2aRPCReply writes a JSON-RPC 2.0 response with HTTP 200 (JSON-RPC errors travel in the body).
func a2aRPCReply(w http.ResponseWriter, id json.RawMessage, result any, ae *a2aErr) *apiErr {
	resp := Map{"jsonrpc": "2.0"}
	if id == nil {
		resp["id"] = nil
	} else {
		resp["id"] = id
	}
	if ae != nil {
		resp["error"] = Map{"code": ae.code, "message": ae.msg}
	} else {
		resp["result"] = result
	}
	send(w, 200, resp, nil)
	return nil
}
