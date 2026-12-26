package gateway

// api_completions.go -- POST /v1/completions, the legacy OpenAI text completion API, plus
// routeAPI, the dispatcher for the routes added in api_*.go.
//
// Purpose: clients and libraries that still use the "prompt in, text out" API (some agents,
// eval harnesses, LangChain's OpenAI LLM class) can use the network without a chat wrapper.
//
// How it works: the request becomes the same canonical request as /api/generate (one user
// turn holding the prompt) and runs through the normal inference path (infer in server.go):
// key entitlement, rate limit, quota, concurrency slots, routing, failover, metering and job
// status. Only the response shape differs (formatFull and streamOut in server.go).
//
// Inputs / trust boundaries: the JSON body is untrusted client input. It is size-capped by
// readBody (GATEWAY_MAX_BODY_BYTES) and validated here.
//
// Security controls:
//   - CWE-20: allow-list of accepted fields and types; features that would change meaning
//     (suffix, echo, logprobs, n/best_of > 1, token-id prompts) are refused with 400 rather
//     than silently ignored.
//   - CWE-770: prompt length is bounded by the body cap and ValidateMessages; at most four
//     stop sequences of at most 200 bytes each.
//   - Same entitlement, quota and metering as chat (OWASP API4/API5): nothing new is reachable.
//
// Dependencies: Go standard library only.

import (
	"encoding/json"
	"math"
	"net/http"
)

// routeAPI dispatches the routes that live in api_*.go. handled is false for any other
// request, which then goes through the main switch in route (server.go).
func (g *Gateway) routeAPI(w http.ResponseWriter, r *http.Request, ip string) (*apiErr, bool) {
	if e, handled := g.routeModels(w, r, ip); handled {
		return e, true
	}
	if e, handled := g.routeSelection(w, r, ip); handled { // GET /v1/tiers, /v1/combos (client_selection.go)
		return e, true
	}
	if e, handled := g.routeDialects(w, r, ip); handled { // Anthropic Messages, OpenAI Responses (api_dialects.go)
		return e, true
	}
	m, p := r.Method, r.URL.Path
	switch {
	case m == "POST" && p == "/v1/completions":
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
		p2pPol, le := extractP2PLicense(b)
		if le != nil {
			return le, true
		}
		c, e := parseCompletion(b)
		if e != nil {
			return e, true
		}
		if le := g.applyRequestLicence(r, k, b, p2pPol, c); le != nil {
			return le, true
		}
		if e := g.resolveAuto(r, k, c); e != nil { // model "auto" (client_selection.go)
			return e, true
		}
		return g.infer(w, r, k, c), true
	case m == "POST" && (p == "/v1/embeddings" || p == "/api/embed" || p == "/api/embeddings"):
		return g.embeddings(w, r, ip), true
	case m == "POST" && p == "/api/pull":
		return g.pull(w, r, ip), true
	}
	return nil, false
}

// sse reports whether the request's stream is server-sent events (OpenAI chat or legacy completions, Anthropic
// Messages, OpenAI Responses) rather than Ollama NDJSON.
func (c *Canon) sse() bool { return c.API == "openai" || c.API == "completions" || c.isDialect() }

// parseCompletion validates a /v1/completions body and returns the canonical request.
//
// Accepted: model, prompt (a string, or a list holding exactly one string), max_tokens
// (default 16, as in the OpenAI API), temperature, top_p, stop (string or up to 4 strings),
// seed, stream, stream_options.include_usage, user (ignored); ranges as in checkOptions
// (options.go). max_tokens above GATEWAY_MAX_OUTPUT_TOKENS is lowered to it. Refused with 400: suffix,
// echo=true, logprobs, n or best_of other than 1, token-id prompts.
func parseCompletion(b Map) (*Canon, *apiErr) {
	bad := func(msg string) (*Canon, *apiErr) { return nil, newErr(400, msg, "invalid_request") }
	model, _ := b["model"].(string)
	if model == "" || len(model) > 200 {
		return bad("model is required")
	}
	var prompt string
	switch v := b["prompt"].(type) {
	case string:
		prompt = v
	case []any:
		s, isStr := any(nil), false
		if len(v) == 1 {
			s = v[0]
			_, isStr = s.(string)
		}
		if !isStr {
			// Batches and token-id arrays would need one job per prompt; refused for now.
			return bad("prompt must be a string or a list of one string")
		}
		prompt = s.(string)
	default:
		return bad("prompt is required")
	}
	if s, _ := b["suffix"].(string); s != "" {
		return bad("suffix is not supported")
	}
	if e, _ := b["echo"].(bool); e {
		return bad("echo is not supported")
	}
	if v, has := b["logprobs"]; has && v != nil {
		return bad("logprobs is not supported")
	}
	for _, f := range []string{"n", "best_of"} {
		if v, has := b[f]; has && v != nil && v != float64(1) {
			return bad(f + " must be 1")
		}
	}
	msgs := []any{Map{"role": "user", "content": prompt}}
	if s := ValidateMessages(msgs); s != "" {
		return bad(s)
	}
	opts := Map{"num_predict": float64(16)}
	if v, has := b["max_tokens"]; has && v != nil {
		f, isNum := v.(float64)
		if !isNum || f < 1 || f > 1e6 || f != math.Trunc(f) {
			return bad("max_tokens must be a positive integer")
		}
		opts["num_predict"] = f
	}
	for _, f := range []string{"temperature", "top_p", "seed"} {
		if v, has := b[f]; has && v != nil {
			opts[f] = v // checked by checkOptions below
		}
	}
	switch v := b["stop"].(type) {
	case nil:
	case string:
		if len(v) > 200 {
			return bad("invalid stop")
		}
		opts["stop"] = []string{v}
	case []any:
		l, okList := strList(v, 4)
		if !okList {
			return bad("invalid stop")
		}
		opts["stop"] = l
	default:
		return bad("invalid stop")
	}
	// SECURITY: the same type and range checks as every other inference API (options.go, CWE-20).
	if s := checkOptions(opts); s != "" {
		return bad(s)
	}
	c := &Canon{Model: model, Messages: toMaps(msgs), Options: opts, API: "completions"}
	c.Stream, _ = b["stream"].(bool)
	if so, isMap := b["stream_options"].(Map); isMap {
		c.IncludeUsage, _ = so["include_usage"].(bool)
	}
	return c, nil
}

// finishReason maps an Ollama done_reason to the OpenAI finish_reason.
func finishReason(r Map) string {
	if r["done_reason"] == "length" {
		return "length"
	}
	return "stop"
}

// completionBody is a non-streaming text_completion response.
func completionBody(c *Canon, id string, created int64, text, fr string, tp, tc int) Map {
	return Map{"id": id, "object": "text_completion", "created": created, "model": c.Model,
		"choices": []Map{{"text": text, "index": 0, "logprobs": nil, "finish_reason": fr}},
		"usage":   Map{"prompt_tokens": tp, "completion_tokens": tc, "total_tokens": tp + tc}}
}

// cmplChunk is one streamed text_completion event; fr is nil until the last one.
func (s *streamOut) cmplChunk(text string, fr any) string {
	b, _ := json.Marshal(Map{"id": s.oid, "object": "text_completion", "created": s.created, "model": s.c.Model,
		"choices": []Map{{"text": text, "index": 0, "logprobs": nil, "finish_reason": fr}}})
	return "data: " + string(b) + "\n\n"
}
