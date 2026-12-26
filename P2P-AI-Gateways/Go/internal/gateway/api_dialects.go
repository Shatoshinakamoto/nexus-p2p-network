// api_dialects.go: two more client dialects on the gateway's one chat path (build batch B2, 2026-12-12).
//
// Purpose: the gateway spoke only the OpenAI Chat Completions and Ollama dialects, so clients that speak another
// wire format could not use the network without a separate proxy. This file adds:
//
//   - Anthropic Messages:   POST /v1/messages and POST /v1/messages/count_tokens
//     (Claude Code, the Anthropic SDKs, LiteLLM, LocalAI and other Messages clients)
//   - OpenAI Responses:     POST /v1/responses
//     (Codex CLI, which since February 2026 speaks only this dialect, and newer OpenAI SDK clients)
//
// How it works: each request body is translated into an OpenAI Chat Completions body and then goes through
// parseOpenAI (server.go), the same parser, validators (ValidateMessages, ValidateTools, checkOptions,
// parseResponseFormat) and infer path as /v1/chat/completions. Only the answer's wire format differs; it is written
// by api_dialects_out.go. Nothing here schedules, routes, meters or authorizes on its own.
//
// Inputs and trust boundaries: the request body is untrusted client input. The key is checked by g.auth and the
// rate limit by g.enforce before the body is read, exactly as for /v1/chat/completions.
//
// Security controls:
//   - Same authentication, rate limit, model allow-list, body-size cap and output-token cap as the chat route
//     (NIST AC-3, CWE-770): the translation runs after g.auth/g.enforce and before g.infer, never instead of them.
//   - Strict translation (CWE-20, OWASP API8): every content block, input item and tool type is matched against an
//     allow-list. A type the gateway cannot honour is refused with 400 instead of being dropped, so a client never
//     silently loses an image, a document or a server-side tool it asked for. The only items dropped on purpose are
//     the model's own earlier reasoning (Anthropic "thinking"/"redacted_thinking" blocks, Responses "reasoning"
//     items), which carry no instructions from the client and which local models cannot verify anyway.
//   - No server-side actions on the client's behalf: the gateway never runs a tool, opens an outbound connection or
//     keeps a container for a caller (SSRF CWE-918, CWE-94). Request fields that ask for that (Anthropic
//     "mcp_servers", "container") are refused. Declarations of server-side or built-in tools (Anthropic server tools
//     such as web search or the advisor, Responses built-in tools such as web_search, local_shell or mcp) are left
//     out of the request and never shown to the model, and the answer's X-P2P-Tools-Dropped header gives their
//     count. Leaving a declaration out only removes a capability, so it fails closed; it keeps clients that send
//     such declarations by default (Claude Code, Codex) working, as Anthropic's gateway guide asks.
//   - Stateless by design: Responses "previous_response_id", "conversation" and "background" are refused; the
//     gateway stores no responses (answers always say "store": false), so there is no cross-key response lookup to
//     get wrong (OWASP API1 BOLA, CWE-639).
//   - Error text never echoes client strings except allow-listed type names (safeTypeName), so a crafted "type"
//     cannot inject into logs or a client UI (CWE-117, CWE-79).
//   - Tool calls the model emits are still filtered to the tools the client declared (FilterToolCalls).
//
// Dependencies: Go standard library only.
package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Dialect names, used as Canon.API values and as GATEWAY_API_DIALECTS entries.
const (
	apiAnthropic = "anthropic"
	apiResponses = "responses"
)

// apiDialectNames is the allow-list for GATEWAY_API_DIALECTS (config.go); "none" turns both off.
var apiDialectNames = []string{apiAnthropic, apiResponses, "none"}

// maxDialectStops mirrors the chat route's limit on stop strings (OpenAI's own limit of 4).
const maxDialectStops = 4

// maxDialectTools bounds the tool list before translation, the same limit ValidateTools applies after it (CWE-770):
// dropped server-tool declarations count too, so a client cannot send an unbounded list of them.
const maxDialectTools = 128

// safeTypeRe is the shape a client-sent type name must have before it may appear in an error message.
var safeTypeRe = regexp.MustCompile(`^[a-z0-9_.-]{1,48}$`)

// safeTypeName returns a client-sent "type" value fit for an error message, or "(unnamed)".
//
// Security: only short lowercase identifiers are echoed; anything else (control characters, markup, long strings)
// is replaced so it cannot reach a log line or a client UI verbatim (CWE-117, CWE-79).
func safeTypeName(v any) string {
	s, _ := v.(string)
	if !safeTypeRe.MatchString(s) {
		return "(unnamed)"
	}
	return s
}

// dialectOn reports whether this gateway serves the named dialect (GATEWAY_API_DIALECTS).
func (c *Config) dialectOn(name string) bool { return listHasStr(c.APIDialects, name) }

// routeDialects serves the dialect routes; handled is false for any other request, and for a dialect route that
// GATEWAY_API_DIALECTS turned off (it then falls through to the gateway's ordinary 404).
//
// Preconditions: none; the handler authenticates the caller itself.
// Security: auth (g.auth) and rate limiting (g.enforce) run before the body is read, as on /v1/chat/completions.
func (g *Gateway) routeDialects(w http.ResponseWriter, r *http.Request, ip string) (*apiErr, bool) {
	if r.Method != http.MethodPost {
		return nil, false
	}
	p := r.URL.Path
	var dialect string
	switch p {
	case "/v1/messages", "/v1/messages/count_tokens":
		dialect = apiAnthropic
	case "/v1/responses":
		dialect = apiResponses
	default:
		return nil, false
	}
	if !g.Cfg.dialectOn(dialect) {
		return nil, false
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e, true
	}
	if e := g.enforce(k); e != nil {
		return e, true
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e, true
	}
	// SECURITY: these dialects have no requirements field; a minimum score must not be dropped unseen (CWE-636).
	if minScoreAsked(b) {
		return newErr(400, "requirements.min_score works with /v1/chat/completions, /api/chat and /api/generate", "invalid_request"), true
	}
	p2pPol, le := extractP2PLicense(b)
	if le != nil {
		return le, true
	}
	var chat Map
	var dropped int
	if dialect == apiAnthropic {
		// count_tokens bodies carry no max_tokens; the translation only needs it for a real answer.
		chat, dropped, e = messagesToChat(b, p == "/v1/messages")
	} else {
		chat, dropped, e = responsesToChat(b)
	}
	if e != nil {
		return e, true
	}
	if dropped > 0 {
		// A count only, never the tools' names (they are client text; CWE-113 header injection is impossible here).
		w.Header().Set("X-P2P-Tools-Dropped", strconv.Itoa(dropped))
	}
	c, e := parseOpenAI(chat)
	if e != nil {
		return e, true
	}
	if le := g.applyRequestLicence(r, k, b, p2pPol, c); le != nil {
		return le, true
	}
	// top_k is an Anthropic sampling option the OpenAI parser does not copy; it is range-checked here the same way
	// the Ollama path checks it (checkOptions, options.go; CWE-20).
	if v, has := chat["top_k"]; has && v != nil {
		c.Options["top_k"] = v
		if s := checkOptions(c.Options); s != "" {
			return newErr(400, s, "invalid_request"), true
		}
	}
	c.API = dialect
	if p == "/v1/messages/count_tokens" {
		// An estimate from the same tokenizer-free rule the gateway meters with (EstimateTokens, core.go): the
		// gateway does not know which model a node will load, so an exact count is not possible. Documented.
		tools, _ := json.Marshal(c.Tools)
		n := EstimateTokens(msgText(c.Messages))
		if len(c.Tools) > 0 {
			n += EstimateTokens(string(tools))
		}
		return ok(w, Map{"input_tokens": n}), true
	}
	if e := g.resolveAuto(r, k, c); e != nil { // model "auto" (client_selection.go)
		return e, true
	}
	return g.infer(w, r, k, c), true
}

// ---------------------------------------------------------------------------------------------------------------
// Anthropic Messages -> OpenAI Chat Completions

// messagesToChat translates an Anthropic Messages request body into a Chat Completions body for parseOpenAI.
//
// Parameters: b is the decoded client body (untrusted); needMax is true for /v1/messages, where max_tokens is
// required as in the Anthropic API, and false for count_tokens.
// Returns: the chat body and the number of server-tool declarations left out, or a 400 error naming what is not
// supported.
//
// Accepted: model, max_tokens, system (string or text blocks), messages (user/assistant, and system entries, which
// newer Claude Code versions send mid-conversation; text, tool_use, tool_result, thinking blocks), tools (custom
// tools; server tools are left out and counted), tool_choice, temperature, top_p, top_k, stop_sequences, stream,
// thinking. Other fields (metadata, service_tier, context_management, output_config ...) and cache_control markers
// are ignored, so new client fields do not break requests. Refused: image, document and other non-text content,
// mcp_servers, container.
// Security: see the file header (CWE-20, CWE-918, CWE-117).
func messagesToChat(b Map, needMax bool) (Map, int, *apiErr) {
	if v, has := b["mcp_servers"]; has && v != nil {
		if l, _ := v.([]any); len(l) > 0 {
			// SECURITY: remote MCP servers would make the gateway connect out for the caller (CWE-918).
			return nil, 0, newErr(400, "mcp_servers is not supported by this gateway", "invalid_request")
		}
	}
	if v, has := b["container"]; has && v != nil {
		return nil, 0, newErr(400, "container is not supported by this gateway", "invalid_request")
	}
	out := Map{"model": b["model"]}
	if needMax {
		if b["max_tokens"] == nil {
			return nil, 0, newErr(400, "max_tokens is required", "invalid_request")
		}
		out["max_tokens"] = b["max_tokens"] // range-checked by parseOpenAI and capped in infer (capOutput)
	}
	for _, f := range []string{"temperature", "top_p", "top_k", "stream"} {
		if v, has := b[f]; has && v != nil {
			out[f] = v
		}
	}
	if v, has := b["stop_sequences"]; has && v != nil {
		l, isList := v.([]any)
		if !isList || len(l) > maxDialectStops {
			return nil, 0, newErr(400, "stop_sequences must be a list of at most 4 strings", "invalid_request")
		}
		out["stop"] = l
	}
	if v, has := b["thinking"]; has && v != nil {
		tm, _ := v.(Map)
		switch tm["type"] {
		case "enabled", "adaptive":
			out["think"] = true
		case "disabled":
			out["think"] = false
		default:
			return nil, 0, newErr(400, "thinking.type must be enabled, adaptive or disabled", "invalid_request")
		}
	}

	msgs := []any{}
	if sys, e := anthropicSystem(b["system"]); e != nil {
		return nil, 0, e
	} else if sys != "" {
		msgs = append(msgs, Map{"role": "system", "content": sys})
	}
	raw, isList := b["messages"].([]any)
	if !isList {
		return nil, 0, newErr(400, "messages must be a list", "invalid_request")
	}
	for _, x := range raw {
		m, isMap := x.(Map)
		if !isMap {
			return nil, 0, newErr(400, "invalid message", "invalid_request")
		}
		role, _ := m["role"].(string)
		if role == "system" {
			// Newer Claude Code versions put system entries mid-conversation (some with empty content, carrying
			// only output_config). The text becomes a system message; an empty entry adds nothing.
			sys, e := anthropicSystem(m["content"])
			if e != nil {
				return nil, 0, e
			}
			if sys != "" {
				msgs = append(msgs, Map{"role": "system", "content": sys})
			}
			continue
		}
		if role != "user" && role != "assistant" {
			return nil, 0, newErr(400, "message role must be user, assistant or system", "invalid_request")
		}
		translated, e := anthropicMessage(role, m["content"])
		if e != nil {
			return nil, 0, e
		}
		msgs = append(msgs, translated...)
	}
	out["messages"] = msgs

	tools, dropped, e := anthropicTools(b["tools"])
	if e != nil {
		return nil, 0, e
	}
	if tc, has := b["tool_choice"]; has && tc != nil {
		tcm, _ := tc.(Map)
		switch tcm["type"] {
		case "none":
			tools = nil // the client asked for no tool use: the model is not shown any
		case "auto", "any", "tool":
			// Accepted. "any" and "tool" cannot be forced on the node's model; documented limitation.
		default:
			return nil, 0, newErr(400, "tool_choice.type must be auto, any, tool or none", "invalid_request")
		}
	}
	if len(tools) > 0 {
		out["tools"] = tools
	}
	return out, dropped, nil
}

// anthropicSystem returns the system prompt text: a string, or a list of text blocks joined by newlines.
func anthropicSystem(v any) (string, *apiErr) {
	switch s := v.(type) {
	case nil:
		return "", nil
	case string:
		return s, nil
	case []any:
		parts := make([]string, 0, len(s))
		for _, x := range s {
			bm, _ := x.(Map)
			if bm["type"] != "text" {
				return "", newErr(400, "system blocks must be text blocks", "invalid_request")
			}
			t, _ := bm["text"].(string)
			parts = append(parts, t)
		}
		return strings.Join(parts, "\n"), nil
	}
	return "", newErr(400, "system must be a string or a list of text blocks", "invalid_request")
}

// anthropicMessage turns one Anthropic message into one or more Chat Completions messages.
//
// A user message's tool_result blocks become "tool" messages placed before the user's own text, which is the order
// Chat Completions expects (tool answers directly after the assistant turn that called them). An assistant message's
// text and tool_use blocks become one assistant message with tool_calls.
func anthropicMessage(role string, content any) ([]any, *apiErr) {
	if s, isStr := content.(string); isStr {
		return []any{Map{"role": role, "content": s}}, nil
	}
	blocks, isList := content.([]any)
	if !isList {
		return nil, newErr(400, "message content must be a string or a list of blocks", "invalid_request")
	}
	var text strings.Builder
	var calls, toolMsgs []any
	for _, x := range blocks {
		bm, isMap := x.(Map)
		if !isMap {
			return nil, newErr(400, "invalid content block", "invalid_request")
		}
		switch bm["type"] {
		case "text":
			t, _ := bm["text"].(string)
			text.WriteString(t)
		case "thinking", "redacted_thinking":
			if role != "assistant" {
				return nil, newErr(400, "thinking blocks belong to assistant messages", "invalid_request")
			}
			// Dropped on purpose: the model's own earlier reasoning, not client instructions (file header).
		case "tool_use":
			if role != "assistant" {
				return nil, newErr(400, "tool_use blocks belong to assistant messages", "invalid_request")
			}
			id, _ := bm["id"].(string)
			name, _ := bm["name"].(string)
			calls = append(calls, Map{"id": id, "type": "function", "function": Map{"name": name, "arguments": bm["input"]}})
		case "tool_result":
			if role != "user" {
				return nil, newErr(400, "tool_result blocks belong to user messages", "invalid_request")
			}
			id, _ := bm["tool_use_id"].(string)
			res, e := toolResultText(bm["content"])
			if e != nil {
				return nil, e
			}
			if isErr, _ := bm["is_error"].(bool); isErr {
				res = "Error: " + res // the model sees that the tool failed, as Anthropic's own models do
			}
			toolMsgs = append(toolMsgs, Map{"role": "tool", "tool_call_id": id, "content": res})
		default:
			// SECURITY: refused, not dropped (file header); only an allow-listed name is echoed (CWE-117).
			return nil, newErr(400, "content block type "+safeTypeName(bm["type"])+" is not supported by this gateway", "invalid_request")
		}
	}
	out := toolMsgs
	if role == "assistant" {
		m := Map{"role": "assistant", "content": text.String()}
		if len(calls) > 0 {
			m["tool_calls"] = calls
		}
		return append(out, m), nil
	}
	if text.Len() > 0 || len(toolMsgs) == 0 {
		out = append(out, Map{"role": "user", "content": text.String()})
	}
	return out, nil
}

// toolResultText returns a tool_result's content as text: a string, or text blocks joined together.
func toolResultText(v any) (string, *apiErr) {
	switch c := v.(type) {
	case nil:
		return "", nil
	case string:
		return c, nil
	case []any:
		var sb strings.Builder
		for _, x := range c {
			bm, _ := x.(Map)
			if bm["type"] != "text" {
				return "", newErr(400, "tool_result content block type "+safeTypeName(bm["type"])+" is not supported by this gateway", "invalid_request")
			}
			t, _ := bm["text"].(string)
			sb.WriteString(t)
		}
		return sb.String(), nil
	}
	return "", newErr(400, "tool_result content must be a string or a list of text blocks", "invalid_request")
}

// anthropicTools turns Anthropic custom tools into Chat Completions function tools. Server tools (they carry a
// "type" other than "custom": web search, code execution, the advisor ...) are left out and counted: the gateway
// runs no tools on a caller's behalf (CWE-918, CWE-94), and leaving one out only removes a capability.
// The resulting list is validated again by ValidateTools in parseOpenAI (name pattern, count, size).
func anthropicTools(v any) ([]any, int, *apiErr) {
	if v == nil {
		return nil, 0, nil
	}
	l, isList := v.([]any)
	if !isList || len(l) > maxDialectTools {
		return nil, 0, newErr(400, "tools must be a list of at most 128 entries", "invalid_request")
	}
	out := make([]any, 0, len(l))
	dropped := 0
	for _, x := range l {
		tm, isMap := x.(Map)
		if !isMap {
			return nil, 0, newErr(400, "invalid tool definition", "invalid_request")
		}
		if ty, has := tm["type"]; has && ty != nil && ty != "custom" {
			dropped++
			continue
		}
		fn := Map{"name": tm["name"]}
		if d, has := tm["description"]; has {
			fn["description"] = d
		}
		if s, has := tm["input_schema"]; has {
			fn["parameters"] = s
		}
		out = append(out, Map{"type": "function", "function": fn})
	}
	return out, dropped, nil
}

// ---------------------------------------------------------------------------------------------------------------
// OpenAI Responses -> OpenAI Chat Completions

// responsesToChat translates an OpenAI Responses request body into a Chat Completions body for parseOpenAI.
//
// Accepted: model, instructions, input (a string or a list of message, function_call, function_call_output and
// reasoning items), tools (function tools; built-in tools are left out and counted), tool_choice, max_output_tokens,
// temperature, top_p, stream, text.format, reasoning.effort; other fields (store, include, parallel_tool_calls,
// prompt_cache_key, metadata, user, safety_identifier, truncation, service_tier, text.verbosity ...) are ignored.
// Refused: previous_response_id, conversation, background (the gateway keeps no state), image/file/audio input and
// item types it cannot honour.
// Security: see the file header (CWE-20, CWE-639, CWE-918).
func responsesToChat(b Map) (Map, int, *apiErr) {
	if s, _ := b["previous_response_id"].(string); s != "" {
		return nil, 0, newErr(400, "previous_response_id is not supported: this gateway stores no responses; send the whole conversation in input", "invalid_request")
	}
	if v, has := b["conversation"]; has && v != nil {
		return nil, 0, newErr(400, "conversation is not supported: this gateway stores no conversations; send the whole conversation in input", "invalid_request")
	}
	if bg, _ := b["background"].(bool); bg {
		return nil, 0, newErr(400, "background responses are not supported by this gateway", "invalid_request")
	}
	out := Map{"model": b["model"]}
	if v, has := b["max_output_tokens"]; has && v != nil {
		out["max_tokens"] = v
	}
	for _, f := range []string{"temperature", "top_p", "stream"} {
		if v, has := b[f]; has && v != nil {
			out[f] = v
		}
	}
	if v, has := b["reasoning"]; has && v != nil {
		rm, _ := v.(Map)
		switch rm["effort"] {
		case nil:
		case "none":
			out["think"] = false
		case "minimal", "low", "medium", "high", "xhigh":
			out["think"] = true
		default:
			return nil, 0, newErr(400, "reasoning.effort must be none, minimal, low, medium, high or xhigh", "invalid_request")
		}
	}
	if t, has := b["text"]; has && t != nil {
		tm, _ := t.(Map)
		if f, has := tm["format"]; has && f != nil {
			rf, e := responsesFormat(f)
			if e != nil {
				return nil, 0, e
			}
			if rf != nil {
				out["response_format"] = rf // bounded by parseResponseFormat in parseOpenAI
			}
		}
	}

	msgs := []any{}
	if ins, has := b["instructions"]; has && ins != nil {
		s, isStr := ins.(string)
		if !isStr {
			return nil, 0, newErr(400, "instructions must be a string", "invalid_request")
		}
		if s != "" {
			msgs = append(msgs, Map{"role": "system", "content": s})
		}
	}
	switch in := b["input"].(type) {
	case string:
		msgs = append(msgs, Map{"role": "user", "content": in})
	case []any:
		items, e := responsesItems(in)
		if e != nil {
			return nil, 0, e
		}
		msgs = append(msgs, items...)
	default:
		return nil, 0, newErr(400, "input must be a string or a list of items", "invalid_request")
	}
	out["messages"] = msgs

	tools, dropped, e := responsesTools(b["tools"])
	if e != nil {
		return nil, 0, e
	}
	if tc, has := b["tool_choice"]; has && tc != nil {
		switch v := tc.(type) {
		case string:
			switch v {
			case "none":
				tools = nil
			case "auto", "required":
			default:
				return nil, 0, newErr(400, "tool_choice must be auto, required, none or a function", "invalid_request")
			}
		case Map:
			if v["type"] != "function" {
				return nil, 0, newErr(400, "tool_choice type "+safeTypeName(v["type"])+" is not supported by this gateway", "invalid_request")
			}
		default:
			return nil, 0, newErr(400, "invalid tool_choice", "invalid_request")
		}
	}
	if len(tools) > 0 {
		out["tools"] = tools
	}
	return out, dropped, nil
}

// responsesFormat maps Responses text.format to a Chat Completions response_format (nil for plain text).
func responsesFormat(v any) (Map, *apiErr) {
	f, _ := v.(Map)
	switch f["type"] {
	case "text":
		return nil, nil
	case "json_object":
		return Map{"type": "json_object"}, nil
	case "json_schema":
		return Map{"type": "json_schema", "json_schema": Map{"name": f["name"], "schema": f["schema"]}}, nil
	}
	return nil, newErr(400, "text.format.type must be text, json_object or json_schema", "invalid_request")
}

// responsesItems turns Responses input items into Chat Completions messages.
//
// Consecutive function_call items join the assistant message before them (or a new one), so one model turn that
// called several tools stays one assistant message, as Chat Completions expects.
func responsesItems(in []any) ([]any, *apiErr) {
	out := []any{}
	// lastAssistant is the assistant message that function_call items attach to, or nil.
	var lastAssistant Map
	for _, x := range in {
		it, isMap := x.(Map)
		if !isMap {
			return nil, newErr(400, "invalid input item", "invalid_request")
		}
		ty, _ := it["type"].(string)
		if ty == "" && it["role"] != nil {
			ty = "message" // the "easy input message" form has a role and content but no type
		}
		switch ty {
		case "message":
			role, _ := it["role"].(string)
			switch role {
			case "developer", "system":
				role = "system"
			case "user", "assistant":
			default:
				return nil, newErr(400, "input message role must be user, assistant, system or developer", "invalid_request")
			}
			txt, e := responsesContent(it["content"])
			if e != nil {
				return nil, e
			}
			m := Map{"role": role, "content": txt}
			out = append(out, m)
			lastAssistant = nil
			if role == "assistant" {
				lastAssistant = m
			}
		case "function_call":
			callID, _ := it["call_id"].(string)
			name, _ := it["name"].(string)
			call := Map{"id": callID, "type": "function", "function": Map{"name": name, "arguments": it["arguments"]}}
			if lastAssistant == nil {
				lastAssistant = Map{"role": "assistant", "content": ""}
				out = append(out, lastAssistant)
			}
			calls, _ := lastAssistant["tool_calls"].([]any)
			lastAssistant["tool_calls"] = append(calls, call)
		case "function_call_output":
			callID, _ := it["call_id"].(string)
			txt, e := responsesContent(it["output"])
			if e != nil {
				return nil, e
			}
			out = append(out, Map{"role": "tool", "tool_call_id": callID, "content": txt})
			lastAssistant = nil
		case "reasoning":
			// Dropped on purpose: the model's own earlier reasoning (file header).
		default:
			// SECURITY: refused, not dropped; only an allow-listed name is echoed (CWE-117). item_reference would
			// need stored state, which this gateway does not keep.
			return nil, newErr(400, "input item type "+safeTypeName(ty)+" is not supported by this gateway", "invalid_request")
		}
	}
	return out, nil
}

// responsesContent returns message or tool-output content as text: a string, or input_text/output_text parts.
func responsesContent(v any) (string, *apiErr) {
	switch c := v.(type) {
	case nil:
		return "", nil
	case string:
		return c, nil
	case []any:
		var sb strings.Builder
		for _, x := range c {
			pm, _ := x.(Map)
			switch pm["type"] {
			case "input_text", "output_text", "text":
				t, _ := pm["text"].(string)
				sb.WriteString(t)
			case "refusal":
				t, _ := pm["refusal"].(string)
				sb.WriteString(t)
			default:
				return "", newErr(400, "content part type "+safeTypeName(pm["type"])+" is not supported by this gateway", "invalid_request")
			}
		}
		return sb.String(), nil
	}
	return "", newErr(400, "content must be a string or a list of parts", "invalid_request")
}

// responsesTools turns Responses function tools (flat: type, name, description, parameters, strict) into Chat
// Completions function tools. Built-in tools (web_search, file_search, code_interpreter, computer_use, mcp,
// local_shell, custom, image_generation ...) are left out and counted: the gateway runs no tools for a caller
// (CWE-918, CWE-94), and leaving one out only removes a capability.
func responsesTools(v any) ([]any, int, *apiErr) {
	if v == nil {
		return nil, 0, nil
	}
	l, isList := v.([]any)
	if !isList || len(l) > maxDialectTools {
		return nil, 0, newErr(400, "tools must be a list of at most 128 entries", "invalid_request")
	}
	out := make([]any, 0, len(l))
	dropped := 0
	for _, x := range l {
		tm, isMap := x.(Map)
		if !isMap {
			return nil, 0, newErr(400, "invalid tool definition", "invalid_request")
		}
		if tm["type"] != "function" {
			dropped++
			continue
		}
		fn := Map{"name": tm["name"]}
		if d, has := tm["description"]; has {
			fn["description"] = d
		}
		if p, has := tm["parameters"]; has {
			fn["parameters"] = p
		}
		out = append(out, Map{"type": "function", "function": fn})
	}
	return out, dropped, nil
}

// anthropicErrorType maps an HTTP status to the Anthropic error "type" its SDKs switch on.
func anthropicErrorType(status int) string {
	switch status {
	case 400, 409, 422:
		return "invalid_request_error"
	case 401:
		return "authentication_error"
	case 403:
		return "permission_error"
	case 404:
		return "not_found_error"
	case 413:
		return "request_too_large"
	case 429:
		return "rate_limit_error"
	case 503:
		return "overloaded_error"
	}
	return "api_error"
}

// validDialectConfig checks GATEWAY_API_DIALECTS against its allow-list at start-up, so a typo fails the start
// instead of silently turning a dialect off (fail closed on configuration errors, NIST CM-6).
func validDialectConfig(c *Config) error {
	for _, d := range c.APIDialects {
		if !listHasStr(apiDialectNames, d) {
			return errors.New("GATEWAY_API_DIALECTS must list anthropic and/or responses, or be none")
		}
		if d == "none" && len(c.APIDialects) > 1 {
			return errors.New("GATEWAY_API_DIALECTS=none cannot be combined with a dialect")
		}
	}
	return nil
}
