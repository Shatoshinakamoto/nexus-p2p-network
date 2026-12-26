// connector_mcp.go -- the MCP client of remote connectors, phase CN2 of ADR-058
// (docs/features/chat-connectors-design.md s2.4, s2.5): the Streamable HTTP transport, tools/list and tools/call.
//
// Each operation opens a short session: initialize, notifications/initialized, the request, then DELETE of the
// session when the server gave one. The key holder's access token (connector_oauth.go accessToken) is sent as a
// Bearer header to the connector's own MCP address and nowhere else.
//
// Inputs: answers from remote MCP servers (untrusted: sizes, shapes, names and texts are all checked).
// Outputs: tool lists (descriptions and schemas cleaned and capped) and tool results as plain text.
// Trust boundaries: gateway -> listed remote service (OAuth token of one key holder).
//
// Security controls:
//   - Only the operator-listed address of the connector is called, through the guarded client (public addresses
//     only, no redirects, bounded headers) and checkServiceURL again before each request (CWE-918, OWASP API7).
//   - The token goes only in the Authorization header of requests to that address, never in a URL, log or error
//     (CWE-598, CWE-532). The protocol version the server picks must be one this client knows (fail closed).
//   - Every answer is bounded (JSON or SSE), JSON-RPC ids are matched, server-sent requests (sampling, elicitation)
//     are ignored rather than answered, so the server cannot make the gateway do anything (CWE-400, CWE-20).
//   - Tool names from the server must be on the operator's list and fit a closed pattern; descriptions and schemas
//     are capped and stripped of control characters; they are labelled as text from the service (OWASP LLM01).
//   - Errors returned to callers are fixed sentences; server error texts are capped and only ever shown to the
//     model as untrusted data (CWE-209).
//
// Dependencies: Go standard library only.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// connectorCallTimeout bounds one tool call (all its HTTP requests together).
	connectorCallTimeout = 30 * time.Second
	// connectorListBytes bounds one tools/list answer; connectorListPages the pages read.
	connectorListBytes = 1 << 20
	connectorListPages = 5
	// connectorDescBytes and connectorSchemaBytes cap what a model is shown of one remote tool.
	connectorDescBytes   = 1024
	connectorSchemaBytes = 8 << 10
	// connectorToolCacheTTL is how long a key holder's tool list of one connector is reused.
	connectorToolCacheTTL = 5 * time.Minute
	// connectorRunResultBytes is the most text of one result a run's model sees: below agentMaxToolResultBytes so
	// the JSON envelope fits.
	connectorRunResultBytes = 40 << 10
)

// connectorProtocolVersions are the MCP protocol versions this client speaks; the server must pick one.
var connectorProtocolVersions = map[string]bool{"2025-11-25": true, "2025-06-18": true, "2025-03-26": true}

var (
	errConnectorAuth     = errors.New("the service refused the sign-in; sign in to the connector again")
	errConnectorProtocol = errors.New("the service did not answer as an MCP server")
	errConnectorTooLarge = errors.New("the service's answer is too large")
)

// connectorTool is one remote tool the operator allows, as the server described it.
type connectorTool struct {
	Remote string // the server's name, on the operator's list
	Desc   string // cleaned, capped
	Schema Map    // cleaned input schema (an object schema)
	Read   bool   // operator lists it as read AND the server marks it readOnlyHint
}

// connectorToolCache keeps the last tool list per key holder and connector.
type connectorToolCache struct {
	mu   sync.Mutex
	byKC map[connectorRecordKey]connectorToolEntry
}

type connectorToolEntry struct {
	tools []connectorTool
	at    time.Time
}

// connMCPSession is one short MCP session with a remote server.
type connMCPSession struct {
	cs      *connectorService
	c       *connector
	token   string
	sid     string // Mcp-Session-Id, when the server gave one
	version string // negotiated protocol version
	next    int
}

// mcpClient is the HTTP client of MCP requests (longer timeout than discovery).
func (cs *connectorService) mcpClient() *http.Client {
	if cs.mcp != nil {
		return cs.mcp
	}
	return cs.client
}

// mcpOpen starts a session: initialize, then notifications/initialized.
func (cs *connectorService) mcpOpen(ctx context.Context, c *connector, token string) (*connMCPSession, error) {
	s := &connMCPSession{cs: cs, c: c, token: token}
	res, err := s.rpc(ctx, "initialize", Map{"protocolVersion": connectorMCPProtocolVer, "capabilities": Map{},
		"clientInfo": Map{"name": "p2p-ai-gateway", "version": "1"}}, connectorMaxMetaBytes)
	if err != nil {
		return nil, err
	}
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(res, &init) != nil || !connectorProtocolVersions[init.ProtocolVersion] {
		s.close()
		return nil, errConnectorProtocol // SECURITY: fail closed on a protocol this client does not know
	}
	s.version = init.ProtocolVersion
	if err := s.notify(ctx, "notifications/initialized"); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// post sends one JSON-RPC message and returns the response (body not yet read).
func (s *connMCPSession) post(ctx context.Context, msg Map) (*http.Response, error) {
	// SECURITY: the address is the operator's, checked again here (CWE-918).
	if err := checkServiceURL(s.c.MCPURL, s.cs.allowPrivate); err != nil {
		return nil, errors.New("the connector's address is not allowed")
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, errors.New("the request could not be encoded")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.MCPURL, bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("bad address")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	// SECURITY: the token only in this header, only to the connector's own address (CWE-598).
	req.Header.Set("Authorization", "Bearer "+s.token)
	if s.version != "" {
		req.Header.Set("MCP-Protocol-Version", s.version)
	}
	if s.sid != "" {
		req.Header.Set("Mcp-Session-Id", s.sid)
	}
	resp, err := s.cs.mcpClient().Do(req)
	if err != nil {
		// The caller gets a fixed text. The reason is for the operator's log only: it names the service's address, but
		// neither the token nor the message (NIST SI-11, CWE-209, CWE-532).
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err // without the method and the whole URL in front
		}
		reason, _ := capUTF8(err.Error(), 300)
		log.Printf("connectors: %s could not be reached: %q", s.c.ID, reason) // SECURITY: quoted, one line (CWE-117)
		return nil, errors.New("the service could not be reached")
	}
	return resp, nil
}

// connMCPSessionIDOK reports whether a session id is visible ASCII of a sane length (MCP: 0x21-0x7E).
func connMCPSessionIDOK(sid string) bool {
	if sid == "" || len(sid) > 256 {
		return false
	}
	for i := 0; i < len(sid); i++ {
		if sid[i] < 0x21 || sid[i] > 0x7e {
			return false
		}
	}
	return true
}

// statusErr maps a refusing HTTP status to a fixed error.
func mcpStatusErr(code int) error {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errConnectorAuth
	case http.StatusNotFound:
		return errors.New("the service ended the session")
	case http.StatusTooManyRequests:
		return errors.New("the service is rate limiting; try again later")
	}
	return fmt.Errorf("the service answered with status %d", code)
}

// rpc sends one request and waits for its response; max bounds the body read.
func (s *connMCPSession) rpc(ctx context.Context, method string, params Map, max int) (json.RawMessage, error) {
	s.next++
	id := s.next
	resp, err := s.post(ctx, Map{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, mcpStatusErr(resp.StatusCode)
	}
	if method == "initialize" {
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			if !connMCPSessionIDOK(sid) {
				return nil, errConnectorProtocol
			}
			s.sid = sid
		}
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	body := io.LimitReader(resp.Body, int64(max)+1)
	var msg []byte
	switch ct {
	case "application/json":
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, errConnectorProtocol
		}
		if len(b) > max {
			return nil, errConnectorTooLarge
		}
		msg = b
	case "text/event-stream":
		if msg, err = sseFind(body, id, max); err != nil {
			return nil, err
		}
	default:
		return nil, errConnectorProtocol
	}
	return connRPCResult(msg, id)
}

// connRPCError is a JSON-RPC error from the server: its message is untrusted text, capped.
type connRPCError struct{ msg string }

func (e *connRPCError) Error() string { return "the service refused the request: " + e.msg }

// connRPCResult reads a JSON-RPC response with id and returns its result.
func connRPCResult(b []byte, id int) (json.RawMessage, error) {
	var r struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &r) != nil || r.JSONRPC != "2.0" || string(r.ID) != fmt.Sprint(id) {
		return nil, errConnectorProtocol
	}
	if r.Error != nil {
		return nil, &connRPCError{msg: cleanServiceText(r.Error.Message, 200)}
	}
	if len(r.Result) == 0 {
		return nil, errConnectorProtocol
	}
	return r.Result, nil
}

// sseFind reads an SSE stream until the JSON-RPC response with id arrives. Other messages (notifications, and
// requests the server sends to the client such as sampling or elicitation) are skipped, never answered.
//
// SECURITY: the reader is bounded by the caller (LimitReader of max+1); lines and events are bounded too (CWE-400).
func sseFind(r io.Reader, id, max int) ([]byte, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), max+1) // one line may be as long as the whole bound, no longer
	var data bytes.Buffer
	want := fmt.Sprint(id)
	for sc.Scan() {
		line := bytes.TrimRight(sc.Bytes(), "\r")
		if len(line) == 0 { // end of an event
			if data.Len() > 0 {
				ev := bytes.TrimSpace(data.Bytes())
				var probe struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				if json.Unmarshal(ev, &probe) == nil && probe.Method == "" && string(probe.ID) == want {
					return append([]byte(nil), ev...), nil
				}
				data.Reset()
			}
			continue
		}
		if v, isData := bytes.CutPrefix(line, []byte("data:")); isData {
			if data.Len()+len(v) > max {
				return nil, errConnectorTooLarge
			}
			data.Write(bytes.TrimPrefix(v, []byte(" ")))
			data.WriteByte('\n')
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		return nil, errConnectorTooLarge
	}
	// A last event without its blank line still counts.
	if ev := bytes.TrimSpace(data.Bytes()); len(ev) > 0 {
		var probe struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(ev, &probe) == nil && probe.Method == "" && string(probe.ID) == want {
			return append([]byte(nil), ev...), nil
		}
	}
	return nil, errConnectorProtocol // the stream ended without our response
}

// notify sends a notification (no id); the server answers 202 Accepted.
func (s *connMCPSession) notify(ctx context.Context, method string) error {
	resp, err := s.post(ctx, Map{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return mcpStatusErr(resp.StatusCode)
	}
	return nil
}

// close ends the session at the server when it has an id (best effort, short timeout).
func (s *connMCPSession) close() {
	if s.sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.c.MCPURL, nil)
	if err != nil || checkServiceURL(s.c.MCPURL, s.cs.allowPrivate) != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Mcp-Session-Id", s.sid)
	if s.version != "" {
		req.Header.Set("MCP-Protocol-Version", s.version)
	}
	if resp, err := s.cs.mcpClient().Do(req); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
}

// cleanServiceText removes control characters (keeping newlines and tabs) and caps s at n bytes on a rune
// boundary. SECURITY: text from a service may try to look like gateway text or carry terminal escapes (CWE-150).
func cleanServiceText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	out, _ := capUTF8(s, n)
	return out
}

// cleanSchema keeps a remote input schema when it is a small JSON object schema; otherwise it is replaced by an
// open object schema (the server still checks the arguments).
func cleanSchema(raw json.RawMessage) Map {
	var m Map
	if len(raw) == 0 || len(raw) > connectorSchemaBytes || json.Unmarshal(raw, &m) != nil || m["type"] != "object" {
		return Map{"type": "object"}
	}
	return m
}

// listTools returns the operator-allowed tools of connector c for key holder keyID (cached for a few minutes).
func (cs *connectorService) listTools(ctx context.Context, keyID string, c *connector) ([]connectorTool, error) {
	k := connectorRecordKey{keyID, c.ID}
	cs.tools.mu.Lock()
	if e, hit := cs.tools.byKC[k]; hit && cs.now().Sub(e.at) < connectorToolCacheTTL {
		cs.tools.mu.Unlock()
		return e.tools, nil
	}
	cs.tools.mu.Unlock()
	if len(c.Tools) == 0 {
		return nil, nil // the operator offers no tools of this connector
	}
	token, err := cs.accessToken(ctx, keyID, c.ID)
	if err != nil {
		return nil, err
	}
	s, err := cs.mcpOpen(ctx, c, token)
	if err != nil {
		return nil, err
	}
	defer s.close()
	listed, reads := map[string]bool{}, map[string]bool{}
	for _, t := range c.Tools {
		listed[t] = true
	}
	for _, t := range c.ReadTools {
		reads[t] = true
	}
	var out []connectorTool
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < connectorListPages; page++ {
		params := Map{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := s.rpc(ctx, "tools/list", params, connectorListBytes)
		if err != nil {
			return nil, err
		}
		var lr struct {
			Tools []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Annotations struct {
					ReadOnlyHint bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if json.Unmarshal(res, &lr) != nil {
			return nil, errConnectorProtocol
		}
		for _, t := range lr.Tools {
			// SECURITY: only tools on the operator's list, each once (deny by default, NIST CM-7).
			if !listed[t.Name] || seen[t.Name] {
				continue
			}
			seen[t.Name] = true
			read := reads[t.Name] && t.Annotations.ReadOnlyHint
			if c.ReadOnly && !read {
				continue // a read-only connector offers read tools only
			}
			out = append(out, connectorTool{Remote: t.Name, Desc: cleanServiceText(t.Description, connectorDescBytes),
				Schema: cleanSchema(t.InputSchema), Read: read})
		}
		if lr.NextCursor == "" || len(lr.NextCursor) > 1024 {
			break
		}
		cursor = lr.NextCursor
	}
	cs.tools.mu.Lock()
	if cs.tools.byKC == nil {
		cs.tools.byKC = map[connectorRecordKey]connectorToolEntry{}
	}
	if len(cs.tools.byKC) >= connectorMaxPending { // bounded cache: drop all rather than grow (CWE-400)
		clear(cs.tools.byKC)
	}
	cs.tools.byKC[k] = connectorToolEntry{tools: out, at: cs.now()}
	cs.tools.mu.Unlock()
	return out, nil
}

// forgetTools drops the cached tool list of a sign-in (after a new sign-in or a disconnect).
func (cs *connectorService) forgetTools(keyID, connID string) {
	cs.tools.mu.Lock()
	delete(cs.tools.byKC, connectorRecordKey{keyID, connID})
	cs.tools.mu.Unlock()
}

// connectorCallResult is a tool result as the run shows it to the model.
type connectorCallResult struct {
	Text      string
	IsError   bool
	Truncated bool
	Skipped   int // content parts that were not text
}

// callTool calls one remote tool with the key holder's token. The answer is bounded by c.MaxResult.
func (cs *connectorService) callTool(ctx context.Context, keyID string, c *connector, remote string, args Map) (*connectorCallResult, error) {
	token, err := cs.accessToken(ctx, keyID, c.ID)
	if err != nil {
		return nil, err
	}
	s, err := cs.mcpOpen(ctx, c, token)
	if err != nil {
		return nil, err
	}
	defer s.close()
	// The raw answer may be larger than the text (JSON escaping, structured copies): allow 4x, then cap the text.
	res, err := s.rpc(ctx, "tools/call", Map{"name": remote, "arguments": args}, 4*c.MaxResult+connectorMaxMetaBytes)
	if err != nil {
		return nil, err
	}
	var cr struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		IsError           bool            `json:"isError"`
	}
	if json.Unmarshal(res, &cr) != nil {
		return nil, errConnectorProtocol
	}
	out := &connectorCallResult{IsError: cr.IsError}
	var b strings.Builder
	for _, part := range cr.Content {
		if part.Type != "text" {
			out.Skipped++ // images, audio and resource links are not passed on (text-only, like node files)
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(part.Text)
		if b.Len() > c.MaxResult {
			break
		}
	}
	if b.Len() == 0 && len(cr.StructuredContent) > 0 {
		b.Write(cr.StructuredContent)
	}
	limit := min(c.MaxResult, connectorRunResultBytes)
	text := cleanServiceText(b.String(), limit+1)
	out.Text, out.Truncated = capUTF8(text, limit)
	return out, nil
}
