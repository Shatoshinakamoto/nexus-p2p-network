// api_dialects_out.go: answers in the Anthropic Messages and OpenAI Responses wire formats (build batch B2).
//
// Purpose: api_dialects.go translates a dialect request onto the gateway's one chat path; this file writes the
// node's answer back in the dialect the client spoke: one JSON body for a non-streaming request, or the dialect's
// named server-sent events for a streaming one. formatFull and streamOut (server.go) call in here when Canon.API is
// apiAnthropic or apiResponses; every other dialect is untouched.
//
// Inputs and trust boundaries: the node's answer (text, reasoning, tool calls, token counts) is treated as data. Tool
// calls were already filtered to the tools the client declared (FilterToolCalls, core.go), reasoning is bounded by
// maxReasoningBytes before it gets here, and every value is written through encoding/json, so a node cannot inject
// extra events or break out of a JSON string (CWE-74, CWE-116).
//
// Security controls:
//   - Answers name the engine kind only ("served_model_engine"), never the node that served them (CWE-200), as on
//     the chat route (served_engine.go).
//   - Identifiers (msg_, toolu_, resp_, fc_, call_ ...) are fresh random values (randHex, crypto/rand); none reveals
//     a job id, node id or key id.
//   - The gateway stores nothing: every Responses object says "store": false.
//   - A failure after the stream started is reported as the dialect's own error event with the gateway's fixed error
//     text, never an internal error string (CWE-209).
//
// Wire formats follow the public references: Anthropic Messages streaming (message_start, content_block_start,
// content_block_delta, content_block_stop, message_delta, message_stop, ping, error) and OpenAI Responses streaming
// (response.created ... response.completed, with a sequence_number on every event). They are checked against the
// official Python SDKs by TestDialectsWithOfficialSDKs (api_dialects_sdk_test.go).
//
// Dependencies: Go standard library only.
package gateway

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// isDialect reports whether the request spoke one of this file's dialects.
func (c *Canon) isDialect() bool { return c.API == apiAnthropic || c.API == apiResponses }

// dialectState is the per-stream state of an Anthropic or Responses stream (one per streamOut).
type dialectState struct {
	id      string // msg_... (Anthropic) or resp_... (Responses)
	created int64
	seq     int // Responses sequence_number of the next event

	// Anthropic: index of the next content block and the type of the open one ("", "thinking", "text").
	blockIdx int
	open     string

	// Responses: index of the next output item, the open message item's id ("" until text starts), the reasoning
	// buffered until the message starts (it is sent as one complete item), and the finished items in order.
	outIdx int
	msgID  string
	think  strings.Builder
	items  []Map
}

// callArgsObject returns a tool call's arguments as a JSON object (Anthropic "input" must be one). A JSON string is
// parsed; anything that is not an object becomes {} rather than a malformed tool_use block.
func callArgsObject(v any) Map {
	switch a := v.(type) {
	case Map:
		return a
	case string:
		var m Map
		if json.Unmarshal([]byte(a), &m) == nil && m != nil {
			return m
		}
	}
	return Map{}
}

// callArgsString returns a tool call's arguments as a JSON text (Responses "arguments" is a string).
func callArgsString(v any) string {
	if s, isStr := v.(string); isStr && json.Valid([]byte(s)) {
		return s
	}
	b, err := json.Marshal(callArgsObject(v))
	if err != nil {
		return "{}"
	}
	return string(b)
}

// callName returns a filtered tool call's function name.
func callName(call Map) string {
	fn, _ := call["function"].(Map)
	n, _ := fn["name"].(string)
	return n
}

// anthropicStopReason maps the node's done_reason and the presence of tool calls to an Anthropic stop_reason.
func anthropicStopReason(r Map, calls []Map) string {
	if len(calls) > 0 {
		return "tool_use"
	}
	if r["done_reason"] == "length" {
		return "max_tokens"
	}
	return "end_turn"
}

// formatDialect writes a non-streaming answer for a dialect request. It returns false (and writes nothing) for any
// other Canon.API, so formatFull can call it first.
func (g *Gateway) formatDialect(w http.ResponseWriter, c *Canon, text string, calls []Map, r Map, tp, tc int, engine string) bool {
	switch c.API {
	case apiAnthropic:
		content := []Map{}
		if th := thinkingOf(r); th != "" {
			// No signature: local models do not sign their reasoning. Clients send these blocks back and the
			// gateway drops them (api_dialects.go), so nothing ever verifies one.
			content = append(content, Map{"type": "thinking", "thinking": th, "signature": ""})
		}
		if text != "" || len(calls) == 0 {
			content = append(content, Map{"type": "text", "text": text})
		}
		for _, call := range calls {
			content = append(content, Map{"type": "tool_use", "id": "toolu_" + randHex(12), "name": callName(call),
				"input": callArgsObject(call["function"].(Map)["arguments"])})
		}
		body := Map{"id": "msg_" + randHex(12), "type": "message", "role": "assistant", "model": c.Model,
			"content": content, "stop_reason": anthropicStopReason(r, calls), "stop_sequence": nil,
			"usage": Map{"input_tokens": tp, "output_tokens": tc}}
		if engine != "" {
			body["served_model_engine"] = engine // engine kind only, never a node (CWE-200)
		}
		send(w, 200, body, nil)
		return true
	case apiResponses:
		var items []Map
		if th := thinkingOf(r); th != "" {
			items = append(items, responsesReasoningItem(th))
		}
		if text != "" || len(calls) == 0 {
			items = append(items, responsesMessageItem("msg_"+randHex(12), text, "completed"))
		}
		for _, call := range calls {
			items = append(items, responsesCallItem(call, "completed"))
		}
		incomplete := r["done_reason"] == "length" && len(calls) == 0
		send(w, 200, responsesObject(c, "resp_"+randHex(12), time.Now().Unix(), items, tp, tc, cachedPromptTokens(r, tp), incomplete, engine), nil)
		return true
	}
	return false
}

// cachedPromptTokens reads the serving node's `prompt_cache_hit_tokens` (NR-9) from a final response map and clamps
// it to [0, promptTokens]. A cached prefix is always a prefix of the prompt, so it can never exceed the prompt
// token count; a missing field (upstream Ollama and any backend that does not report it) yields 0 — honest, not
// fabricated. SECURITY: bounds untrusted node-reported counts before they reach a client usage field (CWE-20).
func cachedPromptTokens(final Map, promptTokens int) int {
	c := asInt(final["prompt_cache_hit_tokens"])
	if c < 0 {
		c = 0
	}
	if c > promptTokens {
		c = promptTokens
	}
	return c
}

// responsesMessageItem is an assistant message output item with one output_text part.
func responsesMessageItem(id, text, status string) Map {
	return Map{"type": "message", "id": id, "status": status, "role": "assistant",
		"content": []Map{{"type": "output_text", "text": text, "annotations": []any{}, "logprobs": []any{}}}}
}

// responsesReasoningItem is a reasoning output item holding the model's reasoning text.
func responsesReasoningItem(text string) Map {
	return Map{"type": "reasoning", "id": "rs_" + randHex(12), "summary": []any{},
		"content": []Map{{"type": "reasoning_text", "text": text}}}
}

// responsesCallItem is a function_call output item for one filtered tool call.
func responsesCallItem(call Map, status string) Map {
	fn, _ := call["function"].(Map)
	return Map{"type": "function_call", "id": "fc_" + randHex(12), "call_id": "call_" + randHex(12),
		"name": callName(call), "arguments": callArgsString(fn["arguments"]), "status": status}
}

// responsesTools lists the request's tools back in the Responses (flat) form, as the Responses object echoes them.
func responsesToolEcho(tools []Map) []Map {
	out := make([]Map, 0, len(tools))
	for _, t := range tools {
		fn, _ := t["function"].(Map)
		out = append(out, Map{"type": "function", "name": fn["name"], "description": fn["description"],
			"parameters": fn["parameters"], "strict": false})
	}
	return out
}

// responsesObject is the Responses "response" object, used for the non-streaming body and for the stream's first
// (in_progress, no output) and last (completed or incomplete) events.
// cached is how many of the tp prompt tokens the serving node reported as served from its prefix cache
// (prompt_cache_hit_tokens, NR-9). It is already clamped to [0, tp] by the caller; 0 means the node sent no such
// field (e.g. upstream Ollama) — an honest "not measured / none", never a fabricated figure (CWE-20, truthful
// telemetry).
func responsesObject(c *Canon, id string, created int64, items []Map, tp, tc, cached int, incomplete bool, engine string) Map {
	status := "completed"
	var details any
	if incomplete {
		status, details = "incomplete", Map{"reason": "max_output_tokens"}
	}
	if items == nil {
		status, items = "in_progress", []Map{}
	}
	body := Map{"id": id, "object": "response", "created_at": created, "status": status, "error": nil,
		"incomplete_details": details, "instructions": nil, "model": c.Model, "output": items,
		"parallel_tool_calls": true, "previous_response_id": nil, "reasoning": Map{"effort": nil, "summary": nil},
		"store": false, "text": Map{"format": Map{"type": "text"}}, "tool_choice": "auto",
		"tools": responsesToolEcho(c.Tools), "truncation": "disabled", "metadata": Map{},
		"max_output_tokens": c.Options["num_predict"], "temperature": c.Options["temperature"], "top_p": c.Options["top_p"]}
	if status != "in_progress" {
		body["completed_at"] = time.Now().Unix()
		// NR-9: report the node's real prefix-cache hit count instead of a hard-coded 0 (CWE-20: value is
		// caller-clamped to the prompt length; CISA Secure by Design: truthful telemetry).
		body["usage"] = Map{"input_tokens": tp, "input_tokens_details": Map{"cached_tokens": cached},
			"output_tokens": tc, "output_tokens_details": Map{"reasoning_tokens": 0}, "total_tokens": tp + tc}
		if engine != "" {
			body["served_model_engine"] = engine // engine kind only (CWE-200)
		}
	} else {
		body["usage"] = nil
	}
	return body
}

// ---------------------------------------------------------------------------------------------------------------
// Streaming

// event writes one named server-sent event. json.Marshal escapes every string, so a node's text cannot add lines
// or events of its own (CWE-74).
func (s *streamOut) event(name string, data Map) error {
	b, _ := json.Marshal(data)
	return s.write("event: " + name + "\ndata: " + string(b) + "\n\n")
}

// revent writes one Responses event with its type and the next sequence_number.
func (s *streamOut) revent(name string, data Map) error {
	data["type"] = name
	data["sequence_number"] = s.ds.seq
	s.ds.seq++
	return s.event(name, data)
}

// dialectBegin writes the opening events, once, right after the 200 status line.
func (s *streamOut) dialectBegin() {
	s.ds = &dialectState{created: s.created}
	switch s.c.API {
	case apiAnthropic:
		s.ds.id = "msg_" + randHex(12)
		// input_tokens is an estimate here; the exact count from the node goes in message_delta at the end.
		s.event("message_start", Map{"type": "message_start", "message": Map{"id": s.ds.id, "type": "message",
			"role": "assistant", "model": s.c.Model, "content": []any{}, "stop_reason": nil, "stop_sequence": nil,
			"usage": Map{"input_tokens": int(creditPromptEstimate(s.body)), "output_tokens": 0}}})
		s.event("ping", Map{"type": "ping"})
	case apiResponses:
		s.ds.id = "resp_" + randHex(12)
		r := responsesObject(s.c, s.ds.id, s.created, nil, 0, 0, 0, false, "") // in_progress: usage is null anyway
		s.revent("response.created", Map{"response": r})
		s.revent("response.in_progress", Map{"response": r})
	}
}

// anthropicOpen makes sure a content block of the given type ("thinking" or "text") is open, closing another one.
func (s *streamOut) anthropicOpen(kind string) error {
	if s.ds.open == kind {
		return nil
	}
	if err := s.anthropicClose(); err != nil {
		return err
	}
	block := Map{"type": "text", "text": ""}
	if kind == "thinking" {
		block = Map{"type": "thinking", "thinking": "", "signature": ""}
	}
	s.ds.open = kind
	return s.event("content_block_start", Map{"type": "content_block_start", "index": s.ds.blockIdx, "content_block": block})
}

// anthropicClose closes the open content block, if any.
func (s *streamOut) anthropicClose() error {
	if s.ds.open == "" {
		return nil
	}
	s.ds.open = ""
	idx := s.ds.blockIdx
	s.ds.blockIdx++
	return s.event("content_block_stop", Map{"type": "content_block_stop", "index": idx})
}

// dialectThinking streams a piece of the model's reasoning.
func (s *streamOut) dialectThinking(th string) error {
	if s.c.API == apiResponses {
		// Buffered and sent as one complete reasoning item before the message (responsesFlushReasoning); the
		// reasoning-delta events are newer than many clients, a complete item works everywhere.
		if s.ds.msgID == "" && s.ds.think.Len()+len(th) <= maxReasoningBytes {
			s.ds.think.WriteString(th)
		}
		return nil
	}
	if err := s.anthropicOpen("thinking"); err != nil {
		return err
	}
	return s.event("content_block_delta", Map{"type": "content_block_delta", "index": s.ds.blockIdx,
		"delta": Map{"type": "thinking_delta", "thinking": th}})
}

// responsesFlushReasoning sends the buffered reasoning as one complete output item.
func (s *streamOut) responsesFlushReasoning() error {
	if s.ds.think.Len() == 0 {
		return nil
	}
	item := responsesReasoningItem(s.ds.think.String())
	s.ds.think.Reset()
	idx := s.ds.outIdx
	s.ds.outIdx++
	s.ds.items = append(s.ds.items, item)
	if err := s.revent("response.output_item.added", Map{"output_index": idx, "item": item}); err != nil {
		return err
	}
	return s.revent("response.output_item.done", Map{"output_index": idx, "item": item})
}

// dialectText streams a piece of the answer text.
func (s *streamOut) dialectText(piece string) error {
	if s.c.API == apiAnthropic {
		if err := s.anthropicOpen("text"); err != nil {
			return err
		}
		return s.event("content_block_delta", Map{"type": "content_block_delta", "index": s.ds.blockIdx,
			"delta": Map{"type": "text_delta", "text": piece}})
	}
	if s.ds.msgID == "" {
		if err := s.responsesOpenMessage(); err != nil {
			return err
		}
	}
	return s.revent("response.output_text.delta", Map{"item_id": s.ds.msgID, "output_index": s.ds.outIdx,
		"content_index": 0, "delta": piece, "logprobs": []any{}})
}

// responsesOpenMessage starts the assistant message item and its output_text part.
func (s *streamOut) responsesOpenMessage() error {
	if err := s.responsesFlushReasoning(); err != nil {
		return err
	}
	s.ds.msgID = "msg_" + randHex(12)
	item := Map{"type": "message", "id": s.ds.msgID, "status": "in_progress", "role": "assistant", "content": []any{}}
	if err := s.revent("response.output_item.added", Map{"output_index": s.ds.outIdx, "item": item}); err != nil {
		return err
	}
	return s.revent("response.content_part.added", Map{"item_id": s.ds.msgID, "output_index": s.ds.outIdx,
		"content_index": 0, "part": Map{"type": "output_text", "text": "", "annotations": []any{}, "logprobs": []any{}}})
}

// dialectFinish writes the closing events: the tool calls, the stop reason, usage and the end marker.
// p and k are the prompt and completion token counts finish() settled on.
func (s *streamOut) dialectFinish(p, k int) {
	engine := s.g.jobEngine(s.j)
	if s.c.API == apiAnthropic {
		s.anthropicClose()
		for _, call := range s.calls {
			fn, _ := call["function"].(Map)
			args, _ := json.Marshal(callArgsObject(fn["arguments"]))
			idx := s.ds.blockIdx
			s.ds.blockIdx++
			s.event("content_block_start", Map{"type": "content_block_start", "index": idx, "content_block": Map{
				"type": "tool_use", "id": "toolu_" + randHex(12), "name": callName(call), "input": Map{}}})
			s.event("content_block_delta", Map{"type": "content_block_delta", "index": idx,
				"delta": Map{"type": "input_json_delta", "partial_json": string(args)}})
			s.event("content_block_stop", Map{"type": "content_block_stop", "index": idx})
		}
		md := Map{"type": "message_delta", "delta": Map{"stop_reason": anthropicStopReason(s.final, s.calls), "stop_sequence": nil},
			"usage": Map{"input_tokens": p, "output_tokens": k}}
		if engine != "" {
			md["served_model_engine"] = engine // engine kind only (CWE-200)
		}
		s.event("message_delta", md)
		s.event("message_stop", Map{"type": "message_stop"})
		return
	}
	// Responses: close the text item (opening an empty one when the answer had neither text nor tool calls).
	if s.ds.msgID == "" && len(s.calls) == 0 {
		s.responsesOpenMessage()
	}
	s.responsesFlushReasoning()
	if s.ds.msgID != "" {
		txt := s.acc.String()
		idx := s.ds.outIdx
		s.ds.outIdx++
		part := Map{"type": "output_text", "text": txt, "annotations": []any{}, "logprobs": []any{}}
		s.revent("response.output_text.done", Map{"item_id": s.ds.msgID, "output_index": idx, "content_index": 0, "text": txt, "logprobs": []any{}})
		s.revent("response.content_part.done", Map{"item_id": s.ds.msgID, "output_index": idx, "content_index": 0, "part": part})
		item := responsesMessageItem(s.ds.msgID, txt, "completed")
		s.ds.items = append(s.ds.items, item)
		s.revent("response.output_item.done", Map{"output_index": idx, "item": item})
	}
	for _, call := range s.calls {
		item := responsesCallItem(call, "completed")
		idx := s.ds.outIdx
		s.ds.outIdx++
		added := Map{}
		for k, v := range item {
			added[k] = v
		}
		added["arguments"], added["status"] = "", "in_progress"
		s.revent("response.output_item.added", Map{"output_index": idx, "item": added})
		s.revent("response.function_call_arguments.delta", Map{"item_id": item["id"], "output_index": idx, "delta": item["arguments"]})
		s.revent("response.function_call_arguments.done", Map{"item_id": item["id"], "output_index": idx,
			"name": item["name"], "arguments": item["arguments"]})
		s.ds.items = append(s.ds.items, item)
		s.revent("response.output_item.done", Map{"output_index": idx, "item": item})
	}
	incomplete := s.final["done_reason"] == "length" && len(s.calls) == 0
	r := responsesObject(s.c, s.ds.id, s.ds.created, s.ds.items, p, k, cachedPromptTokens(s.final, p), incomplete, engine)
	if incomplete {
		s.revent("response.incomplete", Map{"response": r})
		return
	}
	s.revent("response.completed", Map{"response": r})
}

// dialectError reports a failure after the stream started as the dialect's own error event. The message is the
// gateway's fixed error text (apiErr.msg), never an internal error string (CWE-209).
func (s *streamOut) dialectError(e *apiErr) {
	if s.c.API == apiAnthropic {
		s.event("error", Map{"type": "error", "error": Map{"type": anthropicErrorType(e.status), "message": e.msg}})
		return
	}
	s.revent("error", Map{"code": e.code, "message": e.msg, "param": nil})
}
