// Package labartex bridges the offline lab's chat-only model broker to the OpenAI-compatible
// /v1/chat/completions API that a separately installed ARTEX (ADR-063 section 8.3) expects, so an
// arm's-length ARTEX process inside the no-network lab can reach a model without ever opening a
// network socket.
//
// Place in the project: it runs inside the lab container only, started by the artex lab driver
// (cmd/p2plab-artex, a later increment). It is the one and only thing ARTEX talks to for inference;
// ARTEX is pointed at it with ARTEX_LLM_BASE_URL=http://127.0.0.1:<port>/v1. Because ARTEX reaches
// it over plain loopback HTTP and this package never imports or links any ARTEX code, the AGPL-3.0
// boundary of section 8.3.1 is preserved (ARTEX stays a separate program).
//
// Inputs and trust boundaries: the HTTP request body comes from ARTEX, which is itself driving over
// a person's own (possibly malicious) code, so it is untrusted (CWE-20). The broker answer is an
// untrusted model completion. The bridge validates and clamps every request to the broker's own
// allow-list before forwarding, and shapes the answer back without interpreting it.
//
// Security controls:
//   - Loopback only: the listener binds 127.0.0.1, never a routable address (NIST SC-7, CWE-668).
//   - Request bounds: a hard body-size cap and the broker's limits on message count, content length
//     and max_tokens (CWE-400, CWE-770).
//   - Role allow-list: only system/user/assistant reach the broker; other roles are coerced to the
//     nearest allowed one, never passed through blindly (CWE-20).
//   - Optional bearer token minted by the caller, required on every request, so even on loopback a
//     stray in-container process cannot use the bridge (defense in depth, NIST AC-3).
//   - No egress: the bridge only ever dials the broker's Unix socket; it opens no network socket, so
//     it cannot be turned into an exfiltration channel (CWE-918). The lab's egress canaries are the
//     backstop.
//
// Dependencies: Go standard library only.
package labartex

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// maxRequestBytes caps the OpenAI request body the bridge will read (CWE-400). ARTEX prompts are
	// large but bounded; this is comfortably above a full context window of text.
	maxRequestBytes = 4 << 20
	// brokerMaxMessages / brokerMaxContent / brokerMaxTokens mirror the broker's own limits
	// (internal/node/lab_broker.go) so the bridge rejects or clamps before the broker has to.
	brokerMaxMessages = 64
	brokerMaxContent  = 64 << 10
	brokerMaxTokens   = 2048
	// defaultMaxTokens is used when the request names none; it keeps answers bounded.
	defaultMaxTokens = 1024
	// answerLimit bounds how much of the broker answer the bridge reads back (CWE-400).
	answerLimit = 128 << 10
	// maxQueuedCalls bounds how many broker calls may wait on the serialization gate at once. ARTEX
	// runs a planner plus a few workers that call concurrently; the broker answers one at a time, so
	// the bridge serializes them (one in flight) and lets a small number queue. Beyond this the bridge
	// sheds load with 429 rather than growing an unbounded backlog (CWE-400). PC e2e fault: without
	// serialization most of ARTEX's concurrent calls were rejected by the broker's one-at-a-time rule.
	maxQueuedCalls = 12
)

// Bridge is a configured OpenAI-to-broker translator. Build one with New, then mount Handler on a
// loopback server, or use ListenAndServe.
type Bridge struct {
	brokerSocket string
	brokerModel  string // reported as the model name in responses; cosmetic only
	token        string // required bearer token, or "" to accept any Authorization
	client       *http.Client
	// gate serializes broker calls to one in flight (the broker answers one at a time); waiting is
	// bounded by queued (CWE-400). ARTEX's concurrent agent calls queue here instead of being rejected.
	gate   chan struct{}
	queued atomic.Int64
}

// New builds a Bridge.
//
// brokerSocket is the absolute path of the node's chat-only broker Unix socket inside the container
// (the P2P_LAB_INFER_SOCKET the runner sets). model is the label echoed back as the response model
// (purely cosmetic; the broker chooses the real model). token, when non-empty, must be presented as
// "Authorization: Bearer <token>" on every request.
//
// Security: the HTTP client is pinned to dial only the Unix socket, so no value in a request can make
// it reach the network (CWE-918). Preconditions: brokerSocket must be a path the broker is serving.
func New(brokerSocket, model, token string) (*Bridge, error) {
	if brokerSocket == "" {
		return nil, errors.New("labartex: broker socket path is required")
	}
	if model == "" {
		model = "p2p-lab-broker"
	}
	// SECURITY: the transport dials ONLY the broker's Unix socket regardless of the URL host, so the
	// bridge can never be redirected to a network address (CWE-918, NIST SC-7).
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", brokerSocket)
		},
		DisableKeepAlives: true,
	}
	return &Bridge{
		brokerSocket: brokerSocket,
		brokerModel:  model,
		token:        token,
		// The broker serializes calls and is slow; give a generous but finite timeout (CWE-400).
		client: &http.Client{Timeout: 170 * time.Second, Transport: tr},
		gate:   make(chan struct{}, 1), // one broker call in flight at a time
	}, nil
}

// openAIMessage is one chat message in an OpenAI request. Content may be a plain string or an array
// of content parts; the bridge flattens the text parts and ignores the rest. tool_calls (on an
// assistant turn) and tool_call_id (on a tool turn) are kept so the bridge can re-render a tool
// conversation as plain text for the chat-only broker (see renderHistory).
type openAIMessage struct {
	Role       string           `json:"role"`
	Content    json.RawMessage  `json:"content"`
	Name       string           `json:"name,omitempty"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

// openAIToolCall is one function tool-call the model asked for (or that the client is replaying back
// as prior history). Arguments is a JSON string, as in the OpenAI API.
type openAIToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// openAITool is one tool the client (ARTEX) offers the model. Only type:"function" is understood.
type openAITool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	} `json:"function"`
}

// openAIRequest is the subset of the OpenAI chat-completions request the bridge understands.
//
// tools are supported through *prompted* tool-calling: because the offline-lab broker is chat-only
// (it carries messages + max_tokens and nothing else, by design — a guard we do not widen), the
// bridge, not the broker, does the whole tool protocol. When tools are present it injects a text
// instruction telling the model how to emit a tool call as JSON, forwards plain chat to the broker,
// and parses any tool call back out into a real OpenAI tool_calls response. This keeps the broker's
// surface unchanged and contains every bit of tool translation inside the sealed container. It is
// best-effort and model-dependent (not native function-calling); documented as such.
//
// temperature, top_p, etc. are still accepted and ignored.
type openAIRequest struct {
	Messages   []openAIMessage `json:"messages"`
	MaxTokens  *int            `json:"max_tokens"`
	Stream     bool            `json:"stream"`
	Tools      []openAITool    `json:"tools,omitempty"`
	ToolChoice json.RawMessage `json:"tool_choice,omitempty"`
}

// brokerRequest is the broker's /v1/lab/chat body (allow-list: messages + max_tokens only).
type brokerRequest struct {
	Messages  []brokerMessage `json:"messages"`
	MaxTokens int             `json:"max_tokens"`
}

type brokerMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Handler is the http.Handler that serves POST /v1/chat/completions. SECURITY: it is written to be
// mounted only on a loopback listener (see ListenAndServe); it performs no authorization beyond the
// optional bearer token because it is not meant to be network-reachable.
func (b *Bridge) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", b.handleChat)
	// A minimal models list: some OpenAI clients probe it on startup.
	mux.HandleFunc("/v1/models", b.handleModels)
	return mux
}

func (b *Bridge) authOK(r *http.Request) bool {
	if b.token == "" {
		return true
	}
	const p = "Bearer "
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, p) {
		return false
	}
	// SECURITY: constant-time compare so a wrong token cannot be guessed by timing (CWE-208).
	return subtle.ConstantTimeCompare([]byte(h[len(p):]), []byte(b.token)) == 1
}

func (b *Bridge) handleModels(w http.ResponseWriter, r *http.Request) {
	if !b.authOK(r) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   []map[string]any{{"id": b.brokerModel, "object": "model", "owned_by": "p2p-lab"}},
	})
}

func (b *Bridge) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !b.authOK(r) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// SECURITY: bound the body before decoding (CWE-400).
	var req openAIRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBytes+1))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Stream {
		// Streaming is not supported by the chat-only broker; tell the client plainly rather than
		// pretend. ARTEX falls back to a non-streamed call.
		writeErr(w, http.StatusBadRequest, "streaming is not supported by the offline lab broker")
		return
	}
	bmsgs, err := toBrokerMessages(req.Messages)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// SECURITY: prompted tool-calling stays entirely in the bridge; the broker still sees only chat
	// (messages + max_tokens). When the client offered tools, prepend a text instruction that teaches
	// the model the JSON tool-call protocol, then re-cap to the broker's message ceiling (CWE-770).
	if len(req.Tools) > 0 {
		if instr := toolInstruction(req.Tools); instr != "" {
			bmsgs = capMessages(append([]brokerMessage{{Role: "system", Content: instr}}, bmsgs...))
		}
	}
	maxTok := defaultMaxTokens
	if req.MaxTokens != nil {
		maxTok = *req.MaxTokens
	}
	if maxTok < 1 {
		maxTok = 1
	}
	if maxTok > brokerMaxTokens {
		maxTok = brokerMaxTokens // SECURITY: clamp to the broker's ceiling (CWE-770).
	}

	// Serialize to the broker's one-at-a-time limit: ARTEX's planner and workers call concurrently,
	// and without this the broker rejects all but one. A small, bounded number may queue; beyond that
	// the bridge sheds load rather than backlog without limit (CWE-400). The broker's own 30/min rate
	// cap is unchanged and still applies — this only removes the needless concurrency rejections.
	if b.queued.Add(1) > maxQueuedCalls {
		b.queued.Add(-1)
		writeErr(w, http.StatusTooManyRequests, "broker busy; too many queued calls")
		return
	}
	defer b.queued.Add(-1)
	select {
	case b.gate <- struct{}{}:
		defer func() { <-b.gate }()
	case <-r.Context().Done():
		writeErr(w, http.StatusServiceUnavailable, "request cancelled while queued for the broker")
		return
	}

	content, err := b.callBroker(r.Context(), brokerRequest{Messages: bmsgs, MaxTokens: maxTok})
	if err != nil {
		// 502: the upstream (broker) failed. No broker detail is leaked beyond a short reason.
		writeErr(w, http.StatusBadGateway, "broker call failed: "+err.Error())
		return
	}

	// If tools were offered and the model emitted a recognizable tool call, return it as a real
	// OpenAI tool_calls response so ARTEX's agent loop advances; otherwise return plain content.
	if len(req.Tools) > 0 {
		if tc, ok := extractToolCall(content, req.Tools); ok {
			writeJSON(w, http.StatusOK, map[string]any{
				"id":      "labchat-" + randID(),
				"object":  "chat.completion",
				"created": time.Now().Unix(),
				"model":   b.brokerModel,
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role":       "assistant",
						"content":    nil,
						"tool_calls": []openAIToolCall{tc},
					},
					"finish_reason": "tool_calls",
				}},
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":      "labchat-" + randID(),
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   b.brokerModel,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": content},
			"finish_reason": "stop",
		}},
	})
}

// toBrokerMessages validates and coerces OpenAI messages into the broker's allow-list. SECURITY:
// roles are coerced to system/user/assistant (never passed through unknown), content is flattened to
// text and length-capped, and the message count is bounded (CWE-20, CWE-400).
func toBrokerMessages(in []openAIMessage) ([]brokerMessage, error) {
	if len(in) == 0 {
		return nil, errors.New("messages is required and must be non-empty")
	}
	out := make([]brokerMessage, 0, len(in))
	for _, m := range in {
		role := coerceRole(m.Role)
		content := renderContent(m)
		if len(content) > brokerMaxContent {
			content = content[:brokerMaxContent] // SECURITY: cap before the broker has to (CWE-400).
		}
		out = append(out, brokerMessage{Role: role, Content: content})
	}
	// SECURITY (CWE-770): bound the message count to the broker's ceiling. A long ARTEX agent
	// conversation routinely exceeds it; rejecting the call (the old behaviour) failed the whole task,
	// so we TRIM instead — capMessages keeps the task context (the leading system/task turns) and the
	// most recent turns. PC e2e fault: once ARTEX's history passed 64 messages every call was rejected
	// with "too many messages", so the planner's later steps never reached the model.
	return capMessages(out), nil
}

// renderContent turns one OpenAI message — including a prior assistant turn that carried tool_calls,
// or a tool-result turn — into plain text the chat-only broker can carry, so a multi-step ARTEX agent
// conversation survives the round trip. SECURITY: this only re-serializes untrusted text as text; it
// never executes anything (CWE-20).
func renderContent(m openAIMessage) string {
	text := flattenContent(m.Content)
	switch m.Role {
	case "tool", "function":
		// A tool result the client is feeding back. Label it so the model knows what it is.
		name := m.Name
		if name == "" {
			name = m.ToolCallID
		}
		if name == "" {
			name = "tool"
		}
		return "[result of tool " + name + "]\n" + text
	case "assistant":
		if len(m.ToolCalls) > 0 {
			// Render a prior tool call in the SAME JSON protocol toolInstruction asks the model to
			// emit ({"tool":...,"arguments":...}). PC e2e fault: when the history used a prose form
			// like "[called tool X with ...]", models copied THAT text instead of the JSON, so their
			// next call could not be parsed. Echoing the protocol form keeps the few-shot consistent.
			var b strings.Builder
			if text != "" {
				b.WriteString(text)
				b.WriteByte('\n')
			}
			for _, tc := range m.ToolCalls {
				args := strings.TrimSpace(tc.Function.Arguments)
				if args == "" || !json.Valid([]byte(args)) {
					args = "{}"
				}
				obj := `{"tool": ` + strconv.Quote(tc.Function.Name) + `, "arguments": ` + args + "}"
				b.WriteString(obj)
				b.WriteByte('\n')
			}
			return strings.TrimRight(b.String(), "\n")
		}
	}
	return text
}

// toolInstruction builds the system text that teaches the model the bridge's JSON tool-call protocol.
// It lists each offered tool with its description and JSON-schema parameters. SECURITY: tool names and
// schemas come from ARTEX (untrusted) and are only ever embedded as text in a prompt (CWE-20); the
// whole instruction is length-bounded (CWE-400).
func toolInstruction(tools []openAITool) string {
	var b strings.Builder
	b.WriteString("You can use tools. To call one, reply with ONLY a single JSON object and nothing else:\n")
	b.WriteString(`{"tool": "<name>", "arguments": { ... }}` + "\n")
	b.WriteString("Call exactly one tool per reply, or answer in plain text if no tool is needed. Available tools:\n")
	for _, t := range tools {
		if t.Function.Name == "" {
			continue
		}
		b.WriteString("- ")
		b.WriteString(t.Function.Name)
		if t.Function.Description != "" {
			b.WriteString(": ")
			b.WriteString(t.Function.Description)
		}
		if len(t.Function.Parameters) > 0 && len(t.Function.Parameters) < 2000 {
			b.WriteString(" (arguments schema: ")
			b.Write(t.Function.Parameters)
			b.WriteString(")")
		}
		b.WriteByte('\n')
		if b.Len() > brokerMaxContent {
			break // SECURITY: never let the instruction exceed the broker's content cap (CWE-400).
		}
	}
	s := b.String()
	if len(s) > brokerMaxContent {
		s = s[:brokerMaxContent]
	}
	return s
}

// capMessages keeps msgs within the broker's message ceiling by dropping the MIDDLE of the
// conversation, never the head or the tail. The head is the persistent context ARTEX needs for the
// whole run — its system prompt(s), the bridge's injected tool instruction, and the first turn that
// states the task — and the tail is the most recent turns. SECURITY: bounds the broker's work
// (CWE-770).
//
// PC e2e fault: the old version kept ONLY msgs[0] plus the newest turns, so on a long agent
// conversation ARTEX's system prompt and task statement (after index 0, or index 0 itself once the
// tool instruction was prepended) were dropped, the planner lost the task, and the run looped without
// scanning anything (0 findings, 0 files). Keeping a proper head fixes that.
func capMessages(msgs []brokerMessage) []brokerMessage {
	if len(msgs) <= brokerMaxMessages {
		return msgs
	}
	// Head: all leading consecutive system messages (persistent instructions + the injected tool
	// instruction), plus the first non-system turn (the task statement).
	head := 0
	for head < len(msgs) && msgs[head].Role == "system" {
		head++
	}
	if head < len(msgs) {
		head++ // also keep the first non-system turn: the task
	}
	// Never let the head crowd out recent turns: cap it to half the ceiling so at least half the
	// budget is always the most recent exchange.
	if head > brokerMaxMessages/2 {
		head = brokerMaxMessages / 2
	}
	tailN := brokerMaxMessages - head // head+tailN == brokerMaxMessages < len(msgs): no overlap
	out := make([]brokerMessage, 0, brokerMaxMessages)
	out = append(out, msgs[:head]...)              // the task context
	out = append(out, msgs[len(msgs)-tailN:]...)    // the most recent turns
	return out
}

// coerceRole maps any OpenAI role to one the broker accepts. tool/function results and the
// "developer" role carry context, so they become user/system text rather than being dropped.
func coerceRole(r string) string {
	switch r {
	case "system", "user", "assistant":
		return r
	case "developer":
		return "system"
	default: // tool, function, or anything unexpected: treat as user-provided context.
		return "user"
	}
}

// flattenContent turns OpenAI content (a string, or an array of {type,text} parts) into plain text.
// Non-text parts (images, audio) are ignored: the broker is text-only.
func flattenContent(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(p.Text)
			}
		}
		return b.String()
	}
	return ""
}

// extractToolCall tries to parse a tool call out of a model answer produced under the prompted
// protocol in toolInstruction. It returns the first JSON object whose tool name matches one of the
// offered tools. SECURITY: the scan is bounded in both input length and attempts (CWE-400, CWE-1333 —
// no regex backtracking); the parsed name is checked against an allow-list, so the model cannot
// invent a tool ARTEX did not offer (CWE-20).
func extractToolCall(answer string, tools []openAITool) (openAIToolCall, bool) {
	allowed := make(map[string]bool, len(tools))
	for _, t := range tools {
		if t.Function.Name != "" {
			allowed[t.Function.Name] = true
		}
	}
	if len(allowed) == 0 {
		return openAIToolCall{}, false
	}
	// Bound the region we scan and how many candidate objects we try.
	const scanLimit = 32 << 10
	s := answer
	if len(s) > scanLimit {
		s = s[:scanLimit]
	}
	attempts := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		attempts++
		if attempts > 64 {
			break
		}
		var cand struct {
			Tool     string `json:"tool"`
			Name     string `json:"name"`
			Function *struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"function"`
			Arguments  json.RawMessage `json:"arguments"`
			Args       json.RawMessage `json:"args"`
			Parameters json.RawMessage `json:"parameters"`
		}
		dec := json.NewDecoder(strings.NewReader(s[i:]))
		if err := dec.Decode(&cand); err != nil {
			continue
		}
		name := cand.Tool
		if name == "" {
			name = cand.Name
		}
		if name == "" && cand.Function != nil {
			name = cand.Function.Name
		}
		if name == "" || !allowed[name] {
			continue
		}
		argsRaw := firstRaw(cand.Arguments, cand.Args, cand.Parameters)
		if len(argsRaw) == 0 && cand.Function != nil {
			argsRaw = cand.Function.Arguments
		}
		return openAIToolCall{
			ID:   "call_" + randID(),
			Type: "function",
			Function: struct {
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			}{Name: name, Arguments: compactArgs(argsRaw)},
		}, true
	}
	return openAIToolCall{}, false
}

// firstRaw returns the first non-empty raw JSON value.
func firstRaw(vals ...json.RawMessage) json.RawMessage {
	for _, v := range vals {
		if len(v) > 0 {
			return v
		}
	}
	return nil
}

// compactArgs renders a tool-call arguments value as the JSON string the OpenAI schema expects.
// Empty or unparseable arguments become "{}" so ARTEX always gets valid JSON.
func compactArgs(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return "{}"
	}
	if buf.Len() > brokerMaxContent {
		return "{}"
	}
	return buf.String()
}

// callBroker posts the request to the broker over its Unix socket and returns the answer content.
func (b *Bridge) callBroker(ctx context.Context, br brokerRequest) (string, error) {
	body, err := json.Marshal(br)
	if err != nil {
		return "", err
	}
	// The host in the URL is ignored by the pinned Unix-socket transport.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://lab/v1/lab/chat", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return "", errors.New("broker unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("broker status %d", resp.StatusCode)
	}
	var out struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, answerLimit+1024)).Decode(&out); err != nil {
		return "", errors.New("broker answer invalid")
	}
	if len(out.Content) > answerLimit {
		out.Content = out.Content[:answerLimit]
	}
	return out.Content, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr writes an OpenAI-shaped error object so ARTEX's client parses it.
func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{"message": msg, "type": "invalid_request_error"}})
}
