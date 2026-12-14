package node

// lab_broker.go -- the chat-only model broker for offline security labs (ADR-063, design section 8.3).
//
// Purpose: a lab has no network, but its engine (P2P-AI's own lab driver, or ARTEX through the
// driver's shim) needs a model. The node serves one Unix socket, mounted into the lab runner's
// container, that answers chat requests with this node's own local model. Model calls therefore
// never leave the node's machine, and the socket can carry chat text and nothing else.
//
//	POST /v1/lab/chat {"messages": [{"role": "system"|"user"|"assistant", "content": string}], "max_tokens"?: 1-2048}
//	  -> {"content": string}
//
// Inputs and trust boundaries: everything on the socket comes from inside a lab (untrusted: a
// prompt-injected engine, a hostile target). The model name and backend address are operator
// configuration (lab_infer_model, ollama_url), never request data.
//
// Security controls:
//   - CWE-918 / NIST SC-7(5): no URL, host, model, tool, file or format field is accepted; unknown
//     fields are refused; the backend is the node's configured model server only.
//   - CWE-400 / CWE-770: request at most 256 KiB, at most 64 messages, each at most 64 KiB, answer
//     capped by max_tokens (<= 2048) and 64 KiB; one call at a time; at most 30 calls a minute.
//   - CWE-532: only counts and durations are logged, never prompt or answer text.
//   - CWE-209: fixed error codes; backend errors are not echoed.
//   - Socket mode 0660 in a folder the operator shares with the lab runner only (CWE-668).
//
// Dependencies: Go standard library; this package's Ollama client.

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	labBrokerMaxBody     = 256 << 10
	labBrokerMaxMessages = 64
	labBrokerMaxContent  = 64 << 10
	labBrokerMaxAnswer   = 64 << 10
	labBrokerMaxTokens   = 2048
	labBrokerPerMinute   = 30
	labBrokerCallTimeout = 120 * time.Second
	// Native tool-calling bounds. These apply ONLY when the broker is started with tools enabled
	// (lab_infer_tools, off by default); otherwise a "tools" field is refused and the broker stays
	// strictly chat-only. Tool definitions, tool calls and tool results are DATA the broker relays
	// between the model and the engine: the broker never executes a tool (CWE-20, NIST AC-4).
	labBrokerMaxTools      = 64        // at most this many tool definitions per request (CWE-770)
	labBrokerMaxToolsBytes = 128 << 10 // total serialized tool definitions (CWE-400)
	labBrokerMaxToolCalls  = 32        // at most this many tool calls carried in/out (CWE-770)
	labBrokerMaxToolName   = 128       // cap on a tool/function/tool_name string (CWE-20)
	// labArtexDefaultNumCtx is the model context window the broker asks for on the native-tool-calling
	// (ARTEX) path when the operator set no explicit lab_infer_num_ctx. ARTEX's system prompt carries
	// ~48 tool schemas (~16k tokens); an 8k/16k context truncates it and the model answers empty, so a
	// larger window is needed for the engine to work at all. The plain chat-only lab does not set this.
	labArtexDefaultNumCtx = 32768
)

// labChatResult is the broker's answer: the assistant text plus any native tool calls the model made
// (empty unless tools are enabled and the model called one). SECURITY: ToolCalls is relayed data, the
// broker never acts on it (CWE-20).
type labChatResult struct {
	Content   string
	ToolCalls []any
}

// labChatFunc runs one chat on the node's model and returns the answer. tools is the (already bounded)
// list of tool definitions to offer the model, or nil. Replaced in tests.
type labChatFunc func(ctx context.Context, msgs []any, tools []any, maxTokens int) (labChatResult, error)

// labBroker is the handler behind the lab socket.
type labBroker struct {
	chat  labChatFunc
	tools bool       // native tool-calling enabled (lab_infer_tools); when false the chat-only guard is strict
	mu    sync.Mutex // one call at a time
	rmu   sync.Mutex
	win   time.Time
	used  int
	now   func() time.Time
}

func (b *labBroker) allow() bool {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	now := b.now()
	if now.Sub(b.win) >= time.Minute {
		b.win, b.used = now, 0
	}
	if b.used >= labBrokerPerMinute {
		return false
	}
	b.used++
	return true
}

func labFail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code}})
}

// parseLabChat validates a broker request. SECURITY: exact allow-list (CWE-20). When toolsEnabled is
// false the request is strictly chat-only ({messages:[{role,content}], max_tokens}); a "tools" field
// is refused. When true (lab_infer_tools, off by default) it additionally accepts bounded tool
// definitions, assistant tool_calls history, and tool-result messages — all as DATA relayed to/from
// the model, never executed. Returns the cleaned messages, the cleaned tools (nil when none), the
// token cap, and an error code ("" on success).
func parseLabChat(body map[string]any, toolsEnabled bool) ([]any, []any, int, string) {
	for k := range body {
		switch k {
		case "messages", "max_tokens":
		case "tools":
			if !toolsEnabled {
				// SECURITY: the chat-only guard stays strict unless the operator enabled tools.
				return nil, nil, 0, "unknown_field"
			}
		default:
			return nil, nil, 0, "unknown_field"
		}
	}
	maxTok := 512
	if v, ok := body["max_tokens"]; ok {
		f, isNum := v.(float64)
		if !isNum || f != float64(int(f)) || f < 1 || f > labBrokerMaxTokens {
			return nil, nil, 0, "invalid_max_tokens"
		}
		maxTok = int(f)
	}
	list, ok := body["messages"].([]any)
	if !ok || len(list) == 0 || len(list) > labBrokerMaxMessages {
		return nil, nil, 0, "invalid_messages"
	}
	out := make([]any, 0, len(list))
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, nil, 0, "invalid_messages"
		}
		cm, bad := cleanLabMessage(m, toolsEnabled)
		if bad != "" {
			return nil, nil, 0, bad
		}
		out = append(out, cm)
	}
	var tools []any
	if raw, ok := body["tools"]; ok { // reachable only when toolsEnabled (guarded above)
		t, bad := cleanLabTools(raw)
		if bad != "" {
			return nil, nil, 0, bad
		}
		tools = t
	}
	return out, tools, maxTok, ""
}

// cleanLabMessage validates one message and returns the whitelisted copy to forward to the model.
// Without tools it is exactly {role in system|user|assistant, content:string}. With tools it also
// accepts role "tool" and the optional keys tool_calls (assistant history) and tool_name — nothing
// else — each bounded. SECURITY: unknown keys are refused (CWE-20); content is length-capped and
// NUL-free (CWE-400); tool_calls is bounded in count and serialized size (CWE-770); the broker only
// RELAYS these to the model, never interprets or runs them.
func cleanLabMessage(m map[string]any, toolsEnabled bool) (map[string]any, string) {
	role, _ := m["role"].(string)
	content, isStr := m["content"].(string)
	if !isStr || len(content) > labBrokerMaxContent || strings.IndexByte(content, 0) >= 0 {
		return nil, "invalid_messages"
	}
	if !toolsEnabled {
		if len(m) != 2 || (role != "system" && role != "user" && role != "assistant") {
			return nil, "invalid_messages"
		}
		return map[string]any{"role": role, "content": content}, ""
	}
	if role != "system" && role != "user" && role != "assistant" && role != "tool" {
		return nil, "invalid_messages"
	}
	out := map[string]any{"role": role, "content": content}
	for k, v := range m {
		switch k {
		case "role", "content":
		case "tool_name":
			s, ok := v.(string)
			if !ok || len(s) > labBrokerMaxToolName || strings.IndexByte(s, 0) >= 0 {
				return nil, "invalid_messages"
			}
			out["tool_name"] = s
		case "tool_calls":
			tc, ok := v.([]any)
			if !ok || len(tc) > labBrokerMaxToolCalls {
				return nil, "invalid_messages"
			}
			if b, err := json.Marshal(tc); err != nil || len(b) > labBrokerMaxToolsBytes {
				return nil, "invalid_messages"
			}
			out["tool_calls"] = tc
		default:
			return nil, "invalid_messages" // SECURITY: no other keys reach the model (CWE-20)
		}
	}
	return out, ""
}

// cleanLabTools validates the tool-definition list: at most labBrokerMaxTools entries, each an object,
// and at most labBrokerMaxToolsBytes serialized in total. SECURITY: the definitions are opaque DATA
// forwarded to the model server; the broker does not act on them, so it bounds size/count/shape only
// (CWE-770, CWE-400) rather than trusting their contents.
func cleanLabTools(raw any) ([]any, string) {
	list, ok := raw.([]any)
	if !ok || len(list) > labBrokerMaxTools {
		return nil, "invalid_tools"
	}
	for _, it := range list {
		if _, ok := it.(map[string]any); !ok {
			return nil, "invalid_tools"
		}
	}
	if b, err := json.Marshal(list); err != nil || len(b) > labBrokerMaxToolsBytes {
		return nil, "invalid_tools"
	}
	return list, ""
}

func (b *labBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/lab/chat" {
		labFail(w, 404, "not_found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, labBrokerMaxBody)
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		labFail(w, 400, "invalid_json")
		return
	}
	msgs, tools, maxTok, bad := parseLabChat(body, b.tools)
	if bad != "" {
		labFail(w, 400, bad)
		return
	}
	if !b.allow() {
		labFail(w, 429, "rate_limited")
		return
	}
	if !b.mu.TryLock() {
		labFail(w, 429, "busy")
		return
	}
	defer b.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), labBrokerCallTimeout)
	defer cancel()
	start := time.Now()
	res, err := b.chat(ctx, msgs, tools, maxTok)
	if err != nil {
		log.Printf("lab broker: model call failed after %d ms", time.Since(start).Milliseconds())
		labFail(w, 502, "model_unavailable")
		return
	}
	text := res.Content
	if len(text) > labBrokerMaxAnswer {
		text = text[:labBrokerMaxAnswer]
	}
	resp := map[string]any{"content": text}
	// SECURITY: carry back at most labBrokerMaxToolCalls tool calls as DATA; the broker never runs
	// them (CWE-770, CWE-20). Only present when tools are enabled and the model made a call.
	if tc := res.ToolCalls; len(tc) > 0 {
		if len(tc) > labBrokerMaxToolCalls {
			tc = tc[:labBrokerMaxToolCalls]
		}
		resp["tool_calls"] = tc
	}
	log.Printf("lab broker: %d messages, %d tools, %d answer bytes, %d tool_calls, %d ms",
		len(msgs), len(tools), len(text), len(res.ToolCalls), time.Since(start).Milliseconds())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
