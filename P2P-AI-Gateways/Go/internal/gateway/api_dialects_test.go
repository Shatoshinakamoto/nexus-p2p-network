// api_dialects_test.go: tests for the Anthropic Messages and OpenAI Responses dialects (api_dialects.go,
// api_dialects_out.go; build batch B2).
//
// What is covered: request translation onto the chat path (system prompts, tool use and tool results, sampling
// options, structured output, reasoning switches), the non-streaming and streaming answer formats event by event,
// tool-call filtering, the refusals that keep the gateway from acting for a caller (server tools, MCP servers,
// stored state, images), sanitised error text, auth/allow-list parity with /v1/chat/completions, and the
// GATEWAY_API_DIALECTS switch. The request shapes follow the public API references and what Claude Code and Codex
// CLI send; the official SDKs themselves are exercised by TestDialectsWithOfficialSDKs (api_dialects_sdk_test.go).
package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// dialectEvent is one parsed server-sent event.
type dialectEvent struct {
	name string
	data Map
}

// streamEvents posts body to path with stream on and returns the named events in order.
func streamEvents(t *testing.T, e *env, path, key string, body Map) []dialectEvent {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", e.srv.URL+path, bytes.NewReader(b))
	req.Header.Set("x-api-key", key) // the Anthropic SDK's header; the gateway accepts it for every route
	hr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer hr.Body.Close()
	if hr.StatusCode != 200 {
		t.Fatalf("stream status %d", hr.StatusCode)
	}
	eq(t, hr.Header.Get("Content-Type"), "text/event-stream", "sse content type")
	var out []dialectEvent
	name := ""
	sc := bufio.NewScanner(hr.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, ":"):
			t.Fatalf("status comment in a dialect stream: %q", line)
		case strings.HasPrefix(line, "event: "):
			name = line[7:]
		case strings.HasPrefix(line, "data: "):
			var m Map
			if err := json.Unmarshal([]byte(line[6:]), &m); err != nil {
				t.Fatalf("bad event data %q: %v", line, err)
			}
			if m["type"] != name {
				t.Fatalf("event %q carries type %v", name, m["type"])
			}
			out = append(out, dialectEvent{name, m})
		}
	}
	return out
}

func eventNames(evs []dialectEvent) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = ev.name
	}
	return out
}

var weatherTool = Map{"name": "get_weather", "description": "Weather for a city",
	"input_schema": Map{"type": "object", "properties": Map{"city": Map{"type": "string"}}}}

// ---- Anthropic Messages

func TestAnthropicMessagesText(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	// Claude Code sends the system prompt as text blocks with cache_control markers and metadata.user_id.
	r := e.call("POST", "/v1/messages", "", Map{"model": "m", "max_tokens": 64, "temperature": 0.3, "top_k": 40,
		"stop_sequences": []string{"END"}, "metadata": Map{"user_id": "u-1"},
		"system":   []Map{{"type": "text", "text": "Be brief.", "cache_control": Map{"type": "ephemeral"}}},
		"messages": []Map{{"role": "user", "content": []Map{{"type": "text", "text": "hello", "cache_control": Map{"type": "ephemeral"}}}}}},
		"x-api-key", user, "anthropic-version", "2023-06-01")
	eq(t, r.status, 200, r.text)
	eq(t, r.json["type"], "message", "type")
	eq(t, r.json["role"], "assistant", "role")
	eq(t, r.json["stop_reason"], "end_turn", "stop reason")
	content := r.json["content"].([]any)
	eq(t, len(content), 1, "one block")
	eq(t, content[0].(Map)["type"], "text", "text block")
	eq(t, content[0].(Map)["text"], "mock:hello", "text")
	eq(t, r.json["usage"].(Map)["input_tokens"], float64(10), "input tokens from node")
	eq(t, r.json["usage"].(Map)["output_tokens"], float64(5), "output tokens from node")
	if id, _ := r.json["id"].(string); !strings.HasPrefix(id, "msg_") {
		t.Fatalf("id %q", id)
	}
	m.mu.Lock()
	body := m.lastBody
	m.mu.Unlock()
	msgs := body["messages"].([]any)
	eq(t, msgs[0].(Map)["role"], "system", "system first")
	eq(t, msgs[0].(Map)["content"], "Be brief.", "system text")
	opts := body["options"].(Map)
	eq(t, opts["num_predict"], float64(64), "max_tokens")
	eq(t, opts["top_k"], float64(40), "top_k")
	eq(t, opts["stop"].([]any)[0], "END", "stop_sequences")
}

func TestAnthropicMessagesToolUse(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	r := e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 64, "tools": []Map{weatherTool},
		"tool_choice": Map{"type": "auto"}, "messages": []Map{{"role": "user", "content": "weather?"}}})
	eq(t, r.status, 200, r.text)
	eq(t, r.json["stop_reason"], "tool_use", "stop reason")
	content := r.json["content"].([]any)
	eq(t, len(content), 1, "only the declared tool survives (undeclared_evil dropped)")
	tu := content[0].(Map)
	eq(t, tu["type"], "tool_use", "tool_use block")
	eq(t, tu["name"], "get_weather", "name")
	eq(t, tu["input"].(Map)["city"], "Paris", "input object")
	id, _ := tu["id"].(string)
	if !strings.HasPrefix(id, "toolu_") {
		t.Fatalf("tool id %q", id)
	}
	m.mu.Lock()
	tools := m.lastBody["tools"].([]any)
	m.mu.Unlock()
	eq(t, tools[0].(Map)["function"].(Map)["name"], "get_weather", "tool reaches the node as a function")

	// The next turn: assistant tool_use, then the user's tool_result. The node sees a tool message naming the tool.
	r = e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 64, "tools": []Map{weatherTool},
		"messages": []any{
			Map{"role": "user", "content": "weather?"},
			Map{"role": "assistant", "content": []Map{{"type": "thinking", "thinking": "hm", "signature": "x"},
				{"type": "text", "text": "Checking."}, {"type": "tool_use", "id": id, "name": "get_weather", "input": Map{"city": "Paris"}}}},
			Map{"role": "user", "content": []Map{{"type": "tool_result", "tool_use_id": id, "content": []Map{{"type": "text", "text": "sunny"}}}}},
		}})
	eq(t, r.status, 200, r.text)
	eq(t, r.json["content"].([]any)[0].(Map)["text"], "tool said: sunny", "answer uses the tool result")
	m.mu.Lock()
	msgs := m.lastBody["messages"].([]any)
	m.mu.Unlock()
	eq(t, len(msgs), 3, "user, assistant, tool")
	asst := msgs[1].(Map)
	eq(t, asst["content"], "Checking.", "assistant text without the thinking block")
	eq(t, asst["tool_calls"].([]any)[0].(Map)["function"].(Map)["name"], "get_weather", "assistant tool call")
	eq(t, msgs[2].(Map)["role"], "tool", "tool message")
	eq(t, msgs[2].(Map)["tool_name"], "get_weather", "tool name resolved from tool_use_id")

	// is_error marks a failed tool for the model; tool_choice none hides the tools.
	r = e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 64, "tools": []Map{weatherTool},
		"tool_choice": Map{"type": "none"}, "messages": []any{
			Map{"role": "assistant", "content": []Map{{"type": "tool_use", "id": "t1", "name": "get_weather", "input": Map{}}}},
			Map{"role": "user", "content": []Map{{"type": "tool_result", "tool_use_id": "t1", "content": "timeout", "is_error": true}}},
		}})
	eq(t, r.status, 200, r.text)
	eq(t, r.json["content"].([]any)[0].(Map)["text"], "tool said: Error: timeout", "is_error prefix")
	m.mu.Lock()
	_, hasTools := m.lastBody["tools"]
	m.mu.Unlock()
	eq(t, hasTools, false, "tool_choice none sends no tools")
}

func TestAnthropicMessagesStream(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	evs := streamEvents(t, e, "/v1/messages", user, Map{"model": "m", "max_tokens": 64, "stream": true,
		"messages": []Map{{"role": "user", "content": "a b"}}})
	names := eventNames(evs)
	eq(t, names[0], "message_start", "first event")
	eq(t, names[1], "ping", "ping")
	eq(t, names[len(names)-2], "message_delta", "message_delta")
	eq(t, names[len(names)-1], "message_stop", "last event")
	var text strings.Builder
	starts, stops := 0, 0
	for _, ev := range evs {
		switch ev.name {
		case "content_block_start":
			starts++
			eq(t, ev.data["content_block"].(Map)["type"], "text", "text block")
		case "content_block_delta":
			d := ev.data["delta"].(Map)
			eq(t, d["type"], "text_delta", "text delta")
			text.WriteString(d["text"].(string))
		case "content_block_stop":
			stops++
		}
	}
	eq(t, starts == 1 && stops == 1, true, "one text block opened and closed")
	eq(t, strings.TrimSpace(text.String()), "mock:a b", "streamed text")
	md := evs[len(evs)-2].data
	eq(t, md["delta"].(Map)["stop_reason"], "end_turn", "stop reason")
	eq(t, md["usage"].(Map)["output_tokens"], float64(5), "usage")
	eq(t, md["served_model_engine"], "ollama", "engine kind on the last delta")

	// Tool use in a stream: the tool_use block arrives whole with its input as one input_json_delta.
	evs = streamEvents(t, e, "/v1/messages", user, Map{"model": "m", "max_tokens": 64, "stream": true,
		"tools": []Map{weatherTool}, "messages": []Map{{"role": "user", "content": "weather?"}}})
	var tool Map
	var partial string
	for _, ev := range evs {
		if ev.name == "content_block_start" && ev.data["content_block"].(Map)["type"] == "tool_use" {
			tool = ev.data["content_block"].(Map)
		}
		if ev.name == "content_block_delta" && ev.data["delta"].(Map)["type"] == "input_json_delta" {
			partial += ev.data["delta"].(Map)["partial_json"].(string)
		}
		if ev.name == "content_block_start" {
			if n, _ := ev.data["content_block"].(Map)["name"].(string); n == "undeclared_evil" {
				t.Fatal("undeclared tool call streamed")
			}
		}
	}
	if tool == nil {
		t.Fatalf("no tool_use block: %v", eventNames(evs))
	}
	eq(t, tool["name"], "get_weather", "tool name")
	eq(t, partial, `{"city":"Paris"}`, "input json")
	eq(t, evs[len(evs)-2].data["delta"].(Map)["stop_reason"], "tool_use", "stop reason tool_use")
}

func TestAnthropicMessagesThinking(t *testing.T) {
	ae, k, last := thinkNode(t)
	r := ae.call("POST", "/v1/messages", k, Map{"model": "m", "max_tokens": 64, "thinking": Map{"type": "enabled", "budget_tokens": 1024},
		"messages": []Map{{"role": "user", "content": "hi"}}})
	eq(t, r.status, 200, r.text)
	content := r.json["content"].([]any)
	eq(t, content[0].(Map)["type"], "thinking", "thinking block first")
	eq(t, content[0].(Map)["thinking"], "Let me think.", "reasoning text")
	eq(t, content[1].(Map)["text"], "Answer.", "answer without reasoning")
	eq(t, last()["think"], true, "thinking enabled reaches the node as think")

	evs := streamEvents(t, ae.env, "/v1/messages", k, Map{"model": "m", "max_tokens": 64, "stream": true,
		"thinking": Map{"type": "enabled", "budget_tokens": 1024}, "messages": []Map{{"role": "user", "content": "hi"}}})
	var kinds []string
	for _, ev := range evs {
		if ev.name == "content_block_start" {
			kinds = append(kinds, ev.data["content_block"].(Map)["type"].(string))
		}
	}
	eq(t, strings.Join(kinds, ","), "thinking,text", "thinking block, then text block")
}

func TestAnthropicMessagesRefusalsAndErrors(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	hello := []Map{{"role": "user", "content": "hello"}}
	for name, bad := range map[string]Map{
		"no max_tokens":    {"model": "m", "messages": hello},
		"image block":      {"model": "m", "max_tokens": 8, "messages": []Map{{"role": "user", "content": []Map{{"type": "image", "source": Map{"type": "url", "url": "http://169.254.169.254/"}}}}}},
		"mcp servers":      {"model": "m", "max_tokens": 8, "messages": hello, "mcp_servers": []Map{{"type": "url", "url": "http://10.0.0.1/mcp", "name": "x"}}},
		"container":        {"model": "m", "max_tokens": 8, "messages": hello, "container": "c1"},
		"tool role":        {"model": "m", "max_tokens": 8, "messages": []Map{{"role": "tool", "content": "x"}}},
		"tool_use by user": {"model": "m", "max_tokens": 8, "messages": []Map{{"role": "user", "content": []Map{{"type": "tool_use", "id": "a", "name": "b", "input": Map{}}}}}},
		"five stops":       {"model": "m", "max_tokens": 8, "messages": hello, "stop_sequences": []string{"a", "b", "c", "d", "e"}},
		"bad thinking":     {"model": "m", "max_tokens": 8, "messages": hello, "thinking": Map{"type": "maybe"}},
		"bad tool name":    {"model": "m", "max_tokens": 8, "messages": hello, "tools": []Map{{"name": "bad name!", "input_schema": Map{}}}},
		"temperature":      {"model": "m", "max_tokens": 8, "messages": hello, "temperature": 9},
	} {
		r := e.call("POST", "/v1/messages", adminKey, bad) // admin: no rate limit in the loop
		eq(t, r.status, 400, name+": "+r.text)
		eq(t, r.json["type"], "error", name+": anthropic error shape")
		eq(t, r.json["error"].(Map)["type"], "invalid_request_error", name+": error type")
	}
	// SECURITY: a crafted block type is not echoed into the error text (CWE-117/79).
	r := e.call("POST", "/v1/messages", adminKey, Map{"model": "m", "max_tokens": 8,
		"messages": []Map{{"role": "user", "content": []Map{{"type": "<script>\nINJECTED"}}}}})
	eq(t, r.status, 400, r.text)
	if strings.Contains(r.text, "script") || strings.Contains(r.text, "INJECTED") {
		t.Fatalf("client text echoed: %s", r.text)
	}
	r = e.call("POST", "/v1/messages", "", Map{"model": "m", "max_tokens": 8, "messages": hello})
	eq(t, r.status, 401, "needs a key")
	eq(t, r.json["error"].(Map)["type"], "authentication_error", "auth error type")
	r = e.call("POST", "/v1/messages", scopedKey(e, "other"), Map{"model": "m", "max_tokens": 8, "messages": hello})
	eq(t, r.status, 404, "model allow-list applies")
	eq(t, r.json["error"].(Map)["type"], "not_found_error", "not found type")

	// Server tools (web search, the advisor ...) are left out, never shown to the model, and counted in a header;
	// mid-conversation system entries (newer Claude Code) become system messages, empty ones add nothing.
	r = e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 8, "tools": []Map{weatherTool,
		{"type": "web_search_20250305", "name": "web_search"}, {"type": "advisor_20260301", "name": "advisor"}},
		"messages": []Map{{"role": "user", "content": "hello"}, {"role": "system", "content": ""},
			{"role": "system", "content": []Map{{"type": "text", "text": "Answer in French."}}}}})
	eq(t, r.status, 200, r.text)
	eq(t, r.h.Get("X-P2P-Tools-Dropped"), "2", "two server tools dropped")
	m.mu.Lock()
	tools := m.lastBody["tools"].([]any)
	msgs := m.lastBody["messages"].([]any)
	m.mu.Unlock()
	eq(t, len(tools), 1, "only the custom tool reaches the node")
	eq(t, len(msgs), 2, "user + one system message (the empty entry adds nothing)")
	eq(t, msgs[1].(Map)["content"], "Answer in French.", "mid-conversation system text")
	r = e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 8, "messages": hello})
	eq(t, r.h.Get("X-P2P-Tools-Dropped"), "", "no header when nothing was dropped")
	many := make([]Map, 129)
	for i := range many {
		many[i] = Map{"type": "web_search_20250305", "name": "web_search"}
	}
	eq(t, e.call("POST", "/v1/messages", adminKey, Map{"model": "m", "max_tokens": 8, "messages": hello, "tools": many}).status, 400, "tool list bounded before dropping")

	// count_tokens: an estimate, no max_tokens needed, never reaches a node.
	r = e.call("POST", "/v1/messages/count_tokens", user, Map{"model": "m", "messages": hello, "tools": []Map{weatherTool}})
	eq(t, r.status, 200, r.text)
	if n, _ := r.json["input_tokens"].(float64); n < 2 {
		t.Fatalf("input_tokens %v", r.json["input_tokens"])
	}
}

// ---- OpenAI Responses

func TestResponsesText(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	// Codex CLI shape: instructions, a list input with a developer message, store false, include, prompt_cache_key.
	r := e.call("POST", "/v1/responses", user, Map{"model": "m", "instructions": "Be brief.", "store": false,
		"include": []string{"reasoning.encrypted_content"}, "prompt_cache_key": "abc", "parallel_tool_calls": false,
		"max_output_tokens": 32, "text": Map{"verbosity": "low"},
		"input": []Map{{"type": "message", "role": "developer", "content": []Map{{"type": "input_text", "text": "Use metric units."}}},
			{"type": "message", "role": "user", "content": []Map{{"type": "input_text", "text": "hello"}}}}})
	eq(t, r.status, 200, r.text)
	eq(t, r.json["object"], "response", "object")
	eq(t, r.json["status"], "completed", "status")
	eq(t, r.json["store"], false, "nothing stored")
	out := r.json["output"].([]any)
	eq(t, len(out), 1, "one output item")
	msg := out[0].(Map)
	eq(t, msg["type"], "message", "message item")
	eq(t, msg["content"].([]any)[0].(Map)["text"], "mock:hello", "output_text")
	u := r.json["usage"].(Map)
	eq(t, u["input_tokens"], float64(10), "input tokens")
	eq(t, u["total_tokens"], float64(15), "total tokens")
	m.mu.Lock()
	msgs := m.lastBody["messages"].([]any)
	opts := m.lastBody["options"].(Map)
	m.mu.Unlock()
	eq(t, msgs[0].(Map)["content"], "Be brief.", "instructions become the system message")
	eq(t, msgs[1].(Map)["role"], "system", "developer becomes system")
	eq(t, opts["num_predict"], float64(32), "max_output_tokens")

	// A plain string input and a JSON schema text format.
	r = e.call("POST", "/v1/responses", user, Map{"model": "m", "input": "hi",
		"text": Map{"format": Map{"type": "json_schema", "name": "x", "schema": Map{"type": "object"}}}})
	eq(t, r.status, 200, r.text)
	m.mu.Lock()
	format, _ := m.lastBody["format"].(Map)
	m.mu.Unlock()
	eq(t, format["type"], "object", "json schema reaches the node")
}

func TestResponsesFunctionCalls(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	tools := []Map{{"type": "function", "name": "get_weather", "description": "Weather", "parameters": Map{"type": "object"}, "strict": false}}
	r := e.call("POST", "/v1/responses", user, Map{"model": "m", "tools": tools, "tool_choice": "auto", "input": "weather?"})
	eq(t, r.status, 200, r.text)
	out := r.json["output"].([]any)
	eq(t, len(out), 1, "only the declared function call")
	fc := out[0].(Map)
	eq(t, fc["type"], "function_call", "function_call item")
	eq(t, fc["name"], "get_weather", "name")
	eq(t, fc["arguments"], `{"city":"Paris"}`, "arguments as JSON text")
	callID, _ := fc["call_id"].(string)

	// Next turn: the reasoning item is dropped, the call and its output reach the node as assistant + tool.
	r = e.call("POST", "/v1/responses", user, Map{"model": "m", "tools": tools, "input": []any{
		Map{"role": "user", "content": "weather?"},
		Map{"type": "reasoning", "id": "rs_1", "summary": []any{}, "encrypted_content": "opaque"},
		Map{"type": "function_call", "call_id": callID, "name": "get_weather", "arguments": `{"city":"Paris"}`},
		Map{"type": "function_call_output", "call_id": callID, "output": "sunny"},
	}})
	eq(t, r.status, 200, r.text)
	eq(t, r.json["output"].([]any)[0].(Map)["content"].([]any)[0].(Map)["text"], "tool said: sunny", "answer uses the output")
	m.mu.Lock()
	msgs := m.lastBody["messages"].([]any)
	m.mu.Unlock()
	eq(t, len(msgs), 3, "user, assistant with the call, tool")
	eq(t, msgs[1].(Map)["tool_calls"].([]any)[0].(Map)["function"].(Map)["arguments"].(Map)["city"], "Paris", "arguments parsed")
	eq(t, msgs[2].(Map)["tool_name"], "get_weather", "tool name from call_id")
}

func TestResponsesStream(t *testing.T) {
	e := setup(t, nil)
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	evs := streamEvents(t, e, "/v1/responses", user, Map{"model": "m", "stream": true, "input": "a b"})
	names := eventNames(evs)
	want := []string{"response.created", "response.in_progress", "response.output_item.added", "response.content_part.added"}
	eq(t, strings.Join(names[:4], ","), strings.Join(want, ","), "opening events")
	eq(t, names[len(names)-1], "response.completed", "last event")
	var text strings.Builder
	for i, ev := range evs {
		eq(t, ev.data["sequence_number"], float64(i), "sequence_number counts every event")
		if ev.name == "response.output_text.delta" {
			text.WriteString(ev.data["delta"].(string))
		}
	}
	eq(t, strings.TrimSpace(text.String()), "mock:a b", "streamed text")
	final := evs[len(evs)-1].data["response"].(Map)
	eq(t, final["status"], "completed", "final status")
	eq(t, final["output"].([]any)[0].(Map)["content"].([]any)[0].(Map)["text"], text.String(), "final text = deltas")
	eq(t, final["usage"].(Map)["output_tokens"], float64(5), "usage")

	evs = streamEvents(t, e, "/v1/responses", user, Map{"model": "m", "stream": true, "input": "weather?",
		"tools": []Map{{"type": "function", "name": "get_weather", "parameters": Map{"type": "object"}}}})
	var args string
	for _, ev := range evs {
		if ev.name == "response.function_call_arguments.done" {
			args = ev.data["arguments"].(string)
			eq(t, ev.data["name"], "get_weather", "call name")
		}
	}
	eq(t, args, `{"city":"Paris"}`, "streamed arguments")
	final = evs[len(evs)-1].data["response"].(Map)
	for _, it := range final["output"].([]any) {
		if it.(Map)["name"] == "undeclared_evil" {
			t.Fatal("undeclared call in output")
		}
	}
}

func TestResponsesReasoning(t *testing.T) {
	ae, k, last := thinkNode(t)
	r := ae.call("POST", "/v1/responses", k, Map{"model": "m", "input": "hi", "reasoning": Map{"effort": "xhigh"}})
	eq(t, r.status, 200, r.text)
	out := r.json["output"].([]any)
	eq(t, out[0].(Map)["type"], "reasoning", "reasoning item first")
	eq(t, out[0].(Map)["content"].([]any)[0].(Map)["text"], "Let me think.", "reasoning text")
	eq(t, out[1].(Map)["content"].([]any)[0].(Map)["text"], "Answer.", "answer")
	eq(t, last()["think"], true, "effort reaches the node as think")

	evs := streamEvents(t, ae.env, "/v1/responses", k, Map{"model": "m", "stream": true, "input": "hi", "reasoning": Map{"effort": "low"}})
	var kinds []string
	for _, ev := range evs {
		if ev.name == "response.output_item.added" {
			kinds = append(kinds, ev.data["item"].(Map)["type"].(string))
		}
	}
	eq(t, strings.Join(kinds, ","), "reasoning,message", "reasoning item before the message")
}

func TestResponsesRefusals(t *testing.T) {
	e := setup(t, nil)
	m := e.addNode("n1", 24, nil)
	for name, bad := range map[string]Map{
		"previous_response_id": {"model": "m", "input": "x", "previous_response_id": "resp_other_key"},
		"conversation":         {"model": "m", "input": "x", "conversation": "conv_1"},
		"background":           {"model": "m", "input": "x", "background": true},
		"image input":          {"model": "m", "input": []Map{{"role": "user", "content": []Map{{"type": "input_image", "image_url": "http://169.254.169.254/"}}}}},
		"item_reference":       {"model": "m", "input": []Map{{"type": "item_reference", "id": "msg_1"}}},
		"bad role":             {"model": "m", "input": []Map{{"role": "tool", "content": "x"}}},
		"bad effort":           {"model": "m", "input": "x", "reasoning": Map{"effort": "max"}},
		"bad format":           {"model": "m", "input": "x", "text": Map{"format": Map{"type": "yaml"}}},
		"no input":             {"model": "m"},
		"no model":             {"input": "x"},
	} {
		r := e.call("POST", "/v1/responses", adminKey, bad)
		eq(t, r.status, 400, name+": "+r.text)
		if _, isMap := r.json["error"].(Map); !isMap {
			t.Fatalf("%s: OpenAI error shape: %s", name, r.text)
		}
	}
	// Built-in tools (web_search, local_shell, mcp ...) are left out and counted; the function tool stays.
	r := e.call("POST", "/v1/responses", adminKey, Map{"model": "m", "input": "x", "tools": []Map{{"type": "web_search"},
		{"type": "local_shell"}, {"type": "mcp", "server_url": "http://10.0.0.1"}, {"type": "function", "name": "f", "parameters": Map{"type": "object"}}}})
	eq(t, r.status, 200, r.text)
	eq(t, r.h.Get("X-P2P-Tools-Dropped"), "3", "three built-in tools dropped")
	m.mu.Lock()
	eq(t, len(m.lastBody["tools"].([]any)), 1, "only the function tool reaches the node")
	m.mu.Unlock()
	eq(t, e.call("POST", "/v1/responses", "", Map{"model": "m", "input": "x"}).status, 401, "needs a key")
	eq(t, e.call("POST", "/v1/responses", scopedKey(e, "other"), Map{"model": "m", "input": "x"}).status, 404, "allow-list applies")
}

func TestDialectsSwitch(t *testing.T) {
	e := setup(t, func(c *Config) { c.APIDialects = []string{"none"} })
	e.addNode("n1", 24, nil)
	user := e.userKey(-1)
	eq(t, e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 8, "messages": []Map{{"role": "user", "content": "x"}}}).status, 404, "anthropic off")
	eq(t, e.call("POST", "/v1/responses", user, Map{"model": "m", "input": "x"}).status, 404, "responses off")

	e = setup(t, func(c *Config) { c.APIDialects = []string{apiResponses} })
	e.addNode("n1", 24, nil)
	user = e.userKey(-1)
	eq(t, e.call("POST", "/v1/messages", user, Map{"model": "m", "max_tokens": 8, "messages": []Map{{"role": "user", "content": "x"}}}).status, 404, "anthropic not listed")
	eq(t, e.call("POST", "/v1/responses", user, Map{"model": "m", "input": "x"}).status, 200, "responses listed")

	for _, bad := range [][]string{{"gemini"}, {"none", "anthropic"}} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		c.APIDialects = bad
		if c.Validate() == nil {
			t.Fatalf("GATEWAY_API_DIALECTS=%v accepted", bad)
		}
	}
	eq(t, strings.Join(DefaultConfig().APIDialects, ","), "anthropic,responses", "default")
}
