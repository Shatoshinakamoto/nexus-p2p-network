package gateway

// response_format.go — PRV-23b (the private master's chat phase b): the two OpenAI-compatible request fields that shape an
// answer: response_format (structured output, plan row M8) and think / reasoning_effort (Think, plan row C7).
//
// Inputs / trust boundary: a client's chat request body (untrusted JSON).
// Outputs: Canon.Format (a JSON Schema object handed to the node, which hands it to Ollama's "format") and
// Canon.Think (a boolean handed to Ollama's "think").
// Security controls:
//   - closed shapes (CWE-20): response_format type text | json_object | json_schema; a schema must be a non-empty
//     object; think must be a boolean; reasoning_effort one of a fixed list. Anything else is a 400.
//   - bounded (CWE-400, CWE-770): a schema of at most maxFormatSchemaBytes encoded and maxFormatSchemaDepth levels,
//     the same limits the node applies before Ollama compiles it into a grammar (node ollama.go chatFormat).
//   - the schema only constrains the answer's shape; it grants no tool, route or permission (NIST AC-6).
// Dependencies: Go standard library only.

import "encoding/json"

const (
	maxFormatSchemaBytes = 16 << 10
	maxFormatSchemaDepth = 8
)

// parseResponseFormat checks an OpenAI response_format and returns the schema for the node, nil for plain text.
// json_object becomes the schema {"type":"object"}, which Ollama enforces as "any JSON object".
func parseResponseFormat(v any) (Map, *apiErr) {
	if v == nil {
		return nil, nil
	}
	rf, isObj := v.(Map)
	if !isObj {
		return nil, newErr(400, "response_format must be an object", "invalid_request")
	}
	switch rf["type"] {
	case "text":
		return nil, nil
	case "json_object":
		return Map{"type": "object"}, nil
	case "json_schema":
		js, _ := rf["json_schema"].(Map)
		schema, _ := js["schema"].(Map)
		if len(schema) == 0 {
			return nil, newErr(400, "response_format.json_schema.schema must be a non-empty object", "invalid_request")
		}
		b, err := json.Marshal(schema)
		if err != nil || len(b) > maxFormatSchemaBytes || formatSchemaDepth(schema, 1) > maxFormatSchemaDepth {
			return nil, newErr(400, "response_format schema is too large or too deep", "invalid_request")
		}
		return schema, nil
	}
	return nil, newErr(400, "response_format.type must be text, json_object or json_schema", "invalid_request")
}

// formatSchemaDepth returns the nesting depth of a decoded JSON value, stopping once it passes the limit.
func formatSchemaDepth(v any, depth int) int {
	if depth > maxFormatSchemaDepth {
		return depth
	}
	deepest := depth
	switch t := v.(type) {
	case Map:
		for _, c := range t {
			deepest = max(deepest, formatSchemaDepth(c, depth+1))
		}
	case []any:
		for _, c := range t {
			deepest = max(deepest, formatSchemaDepth(c, depth+1))
		}
	}
	return deepest
}

// parseThink reads think (a boolean) and, for OpenAI clients, reasoning_effort ("none" turns thinking off; "low",
// "medium" and "high" turn it on; the backend has no effort levels, so they all mean on). nil = backend default.
func parseThink(think, effort any) (*bool, *apiErr) {
	if think != nil {
		b, isBool := think.(bool)
		if !isBool {
			return nil, newErr(400, "think must be true or false", "invalid_request")
		}
		return &b, nil
	}
	if effort == nil {
		return nil, nil
	}
	on := false
	switch effort {
	case "none":
	case "minimal", "low", "medium", "high":
		on = true
	default:
		return nil, newErr(400, "reasoning_effort must be none, minimal, low, medium or high", "invalid_request")
	}
	return &on, nil
}
