package gateway

// node_counts.go -- limits for the token counts a node reports with its answer.
//
// Purpose: a node's final answer carries prompt_eval_count and eval_count. The gateway charges both to the caller's
// key (monthly cap, project caps, combo budgets), shows them as usage, pays credits for them and learns the node's
// speed from them. They are the node's own claim, and a contributor's node is not trusted. boundNodeCounts runs once,
// where an answer enters the gateway (callNonStream and callStream in server.go), so every later reader sees counts
// that this request can really have. The federation hub has had the same rule for its members from the start
// (federation.ParseHubAnswer).
//
// Inputs / trust boundary: a node's decoded answer (untrusted) and the size and options of the request that the
// gateway itself sent. Output: the same answer, its two counts corrected in place. Nothing is logged.
//
// Security controls:
//   - CWE-20, CWE-1284, NIST SI-10: only a number of at least 1 is a count, and it is lowered to what the request
//     allows. So an answer can never change a key's monthly use by anything but what this request can have cost
//     (CWE-770, OWASP API4).
//   - CWE-190: limits are applied to the float64 of the JSON number, before it becomes an int, so a number beyond
//     int64 cannot turn negative.
//   - Fail safe (CWE-636): an unusable count is removed; answerTokens then charges the gateway's own estimate, under
//     the same output limit, so leaving a count out gains a node nothing either.
//
// Not covered: a count that is too low but at least 1 is believed. The gateway has no tokenizer of the model to check
// it with (docs/features/request-and-project-caps.md).
//
// Dependencies: Go standard library only.

import "math"

// promptOverheadTokens is what a chat template may add to a prompt by itself: role markers, a default system prompt,
// the instructions for tool calls. Generous on purpose, so that an honest node's count is never cut.
const promptOverheadTokens = 1024

// boundNodeCounts corrects the token counts of res, a node's final answer, in place.
//   - eval_count: at most outputLimit(body, maxOut).
//   - prompt_eval_count: at most promptBytes + promptOverheadTokens, because a token covers at least one byte of text.
//   - A count that is missing, not a number or below 1 is removed; fractions are cut off.
//
// body is the request as sent to the node; promptBytes is its size in bytes plus the unpacked size of files that the
// node writes into the prompt; maxOut is GATEWAY_MAX_OUTPUT_TOKENS.
func boundNodeCounts(res, body Map, promptBytes, maxOut int) {
	boundCount(res, "eval_count", outputLimit(body, maxOut))
	boundCount(res, "prompt_eval_count", float64(promptBytes)+promptOverheadTokens)
}

// outputLimit is the most tokens the answer to body may have: its options.num_predict, or maxOut without one.
func outputLimit(body Map, maxOut int) float64 {
	o, _ := body["options"].(Map)
	if np := countOf(o["num_predict"]); np >= 1 {
		return float64(np)
	}
	return float64(maxOut)
}

// boundCount keeps res[field] as a whole number in 1..limit, or removes it. res may be nil (no final answer).
func boundCount(res Map, field string, limit float64) {
	f, ok := res[field].(float64)
	if !ok || !(f >= 1) || !(limit >= 1) { // written this way round so that NaN is refused too
		delete(res, field)
		return
	}
	res[field] = math.Trunc(math.Min(f, limit))
}

// answerTokens is what one answer is charged with and shown as usage: prompt tokens and reply tokens.
//   - res: the node's final answer, which callNonStream or callStream has already limited (boundNodeCounts).
//   - body: the request as sent to the node; reply: the text of the answer.
//
// Where the node gave no usable count, the gateway estimates it from the text. SECURITY: the estimate of the reply has
// the same limit as a count, so a node cannot use up a key's month with a text far longer than asked for (CWE-770).
func (g *Gateway) answerTokens(res, body Map, reply string) (prompt, output int) {
	prompt, output = asInt(res["prompt_eval_count"]), asInt(res["eval_count"])
	if prompt == 0 {
		prompt = int(creditPromptEstimate(body))
	}
	if output == 0 {
		output = int(math.Min(float64(EstimateTokens(reply)), outputLimit(body, g.Cfg.MaxOutputTokens)))
	}
	return prompt, output
}

// embedTokenLimit is the most tokens a set of embedding inputs can have: one per byte of text, plus the few markers a
// model adds to each input. It bounds the count a node reports for them (callEmbed).
func embedTokenLimit(inputs []string) int {
	const markers = 8
	n := 0
	for _, s := range inputs {
		n += len(s) + markers
	}
	return n
}

// rawBytes is the size of everything sent to nodes for job j so far, all attempts together.
func (g *Gateway) rawBytes(j *job) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return j.BytesRaw
}
