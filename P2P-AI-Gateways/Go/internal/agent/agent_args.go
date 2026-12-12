// agent_args.go -- (moved from package gateway by ADR-051 R-3 step 6, 2026-12-12; no behaviour change) argument clean-up and helpful refusals for tool calls made by a model in an agent run.
//
// Purpose (docs/features/tool-capability-plan.md, section 3, items 3 and 4): small models often slip on the shape
// of a call, not on its meaning: "5" for an integer, ["a.go"] for one path, "src/" for a folder, an extra field.
// Before this file such a call went to the toolkit, which answered with a short error the model could not act on.
// Now the gateway
//   - repairs slips that have exactly one reading (AgentCleanArgs), and
//   - checks the arguments against the tool's own schema and, on a mismatch, answers with the failing field, what
//     is allowed and the tool's signature (AgentCheckArgs, AgentArgHint), so the next try can be right.
//
// Inputs: the arguments object written by a model (untrusted) and the gateway's own schema of the tool
// (WorkspaceTool.Params, trusted). Outputs: a cleaned copy of the arguments, or a problem description.
//
// SECURITY:
//   - The check only ever REFUSES more, never less: every call still passes parseToolRequest (path rules), the
//     role, exec and approval checks, and the toolkit's own validation (CWE-20, NIST SI-10, AC-3).
//   - Clean-up is lossless: a value is changed only when the schema leaves one possible reading. A missing value is
//     never invented and a path is never rewritten beyond a trailing "/" or a leading "./" (CWE-22 rules stay in
//     validToolPath). The approval prompt shows the cleaned arguments, which are the ones that run.
//   - Refusal text is built from the gateway's schema and from field NAMES that pass safeField; a model's values
//     are never echoed back (no reflection of untrusted text, OWASP LLM01), and everything is size-bounded (CWE-400).
//
// Dependencies: standard library only.
package agent

import (
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	argHintMaxAllowed = 12  // most enum values listed in a refusal
	argHintMaxSigLen  = 600 // longest tool signature in a refusal
)

// ArgProblem describes why a call's arguments do not fit the tool's schema.
type ArgProblem struct {
	Field   string // the argument at fault ("" when the object as a whole is wrong)
	Message string // one sentence for the model, built from the schema only
	Allowed []any  // allowed values when the schema lists them
}

// schemaNum reads a number written in a schema as an int or float64 Go literal.
func schemaNum(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// SchemaProps returns the properties of an object schema (nil when it has none).
func SchemaProps(params Map) Map {
	p, _ := params["properties"].(Map)
	return p
}

// SchemaRequired returns the required property names of an object schema, sorted.
func SchemaRequired(params Map) []string {
	var out []string
	switch r := params["required"].(type) {
	case []string:
		out = append(out, r...)
	case []any:
		for _, v := range r {
			if s, isStr := v.(string); isStr {
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

// AgentCleanArgs returns args with slips repaired that have exactly one reading under the tool's schema, and
// the names of the arguments it changed (sorted). args itself is not modified.
//
// Repairs: a string holding a whole number (or a number) where the schema wants an integer (or number); "true" or
// "false" where it wants a boolean; a list of exactly one string where it wants a string; a whole-valued float
// stays as it is (JSON has one number type); for path arguments a leading "./" and a trailing "/" are dropped.
// SECURITY: nothing is guessed. A value that does not convert exactly is left alone for AgentCheckArgs to refuse.
func AgentCleanArgs(t WorkspaceTool, args Map) (Map, []string) {
	props := SchemaProps(t.Params)
	if len(args) == 0 || props == nil {
		return args, nil
	}
	out := make(Map, len(args))
	var changed []string
	for k, v := range args {
		out[k] = v
		prop, _ := props[k].(Map)
		if prop == nil {
			continue
		}
		want, _ := prop["type"].(string)
		// A one-element list of strings for a single string: ["a.go"] can only mean "a.go".
		if list, isList := v.([]any); isList && want == "string" && len(list) == 1 {
			if s, isStr := list[0].(string); isStr {
				out[k], v = s, s
				changed = append(changed, k)
			}
		}
		s, isStr := v.(string)
		if !isStr {
			continue
		}
		switch want {
		case "integer":
			// SECURITY: only plain decimal digits with an optional sign; no floats, exponents or spaces.
			if n, err := strconv.ParseInt(s, 10, 64); err == nil && len(s) <= 18 {
				out[k] = float64(n)
				changed = append(changed, k)
			}
		case "number":
			if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) && len(s) <= 32 {
				out[k] = f
				changed = append(changed, k)
			}
		case "boolean":
			if s == "true" || s == "false" {
				out[k] = s == "true"
				changed = append(changed, k)
			}
		}
	}
	for _, k := range t.PathArgs {
		s, isStr := out[k].(string)
		if !isStr || s == "" {
			continue
		}
		c := s
		for strings.HasPrefix(c, "./") {
			c = c[2:]
		}
		// "src/" names the folder "src"; "/" alone is not touched (it is not a workspace path).
		for len(c) > 1 && strings.HasSuffix(c, "/") {
			c = c[:len(c)-1]
		}
		if c == "." && t.RootOK[k] {
			c = "" // "." is the workspace root where the tool accepts the root
		}
		if c != s {
			out[k] = c
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 {
		return args, nil
	}
	sort.Strings(changed)
	return out, dedupSorted(changed)
}

// dedupSorted removes repeats from a sorted list.
func dedupSorted(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// AgentCheckArgs checks args against the tool's schema and returns the first problem in a stable order (unknown
// fields, then missing required fields, then each given field by name), or nil when they fit.
//
// It understands the keywords the gateway's schemas use: type, required, additionalProperties:false, enum,
// minimum, maximum, minLength, maxLength, minItems, maxItems. Unknown keywords are ignored, so this check is
// never stricter than the schema says. SECURITY: see the file header; this is an extra, earlier refusal (CWE-20).
func AgentCheckArgs(t WorkspaceTool, args Map) *ArgProblem {
	props := SchemaProps(t.Params)
	if props == nil {
		return nil // a tool without a schema is checked by its toolkit only
	}
	names := make([]string, 0, len(args))
	for k := range args {
		names = append(names, k)
	}
	sort.Strings(names)
	if extra, isBool := t.Params["additionalProperties"].(bool); isBool && !extra {
		for _, k := range names {
			if _, known := props[k]; !known {
				return &ArgProblem{Field: SafeField(k), Message: "this tool has no argument with that name; use only the arguments in the signature"}
			}
		}
	}
	for _, k := range SchemaRequired(t.Params) {
		if _, present := args[k]; !present {
			return &ArgProblem{Field: k, Message: "this required argument is missing"}
		}
	}
	for _, k := range names {
		prop, _ := props[k].(Map)
		if prop == nil {
			continue
		}
		if p := checkArgValue(args[k], prop); p != nil {
			p.Field = k
			return p
		}
	}
	return nil
}

// checkArgValue checks one value against one property schema.
func checkArgValue(v any, prop Map) *ArgProblem {
	want, _ := prop["type"].(string)
	wrongType := &ArgProblem{Message: "this argument must be " + typeWords(prop)}
	switch want {
	case "string":
		s, isStr := v.(string)
		if !isStr {
			return wrongType
		}
		// Schemas count characters; len counts bytes, so compare runes.
		n := float64(len([]rune(s)))
		if lo, has := schemaNum(prop["minLength"]); has && n < lo {
			return wrongType
		}
		if hi, has := schemaNum(prop["maxLength"]); has && n > hi {
			return wrongType
		}
	case "integer", "number":
		f, isNum := v.(float64)
		if !isNum || math.IsNaN(f) || math.IsInf(f, 0) || (want == "integer" && f != math.Trunc(f)) {
			return wrongType
		}
		if lo, has := schemaNum(prop["minimum"]); has && f < lo {
			return wrongType
		}
		if hi, has := schemaNum(prop["maximum"]); has && f > hi {
			return wrongType
		}
	case "boolean":
		if _, isBool := v.(bool); !isBool {
			return wrongType
		}
	case "array":
		list, isList := v.([]any)
		if !isList {
			return wrongType
		}
		n := float64(len(list))
		if lo, has := schemaNum(prop["minItems"]); has && n < lo {
			return wrongType
		}
		if hi, has := schemaNum(prop["maxItems"]); has && n > hi {
			return wrongType
		}
	case "object":
		if _, isObj := v.(Map); !isObj {
			return wrongType
		}
	}
	if allowed := schemaEnum(prop); len(allowed) > 0 {
		for _, a := range allowed {
			if a == v {
				return nil
			}
		}
		return &ArgProblem{Message: "this argument must be one of the allowed values", Allowed: allowed}
	}
	return nil
}

// schemaEnum returns the enum values of a property as a list of scalars (at most argHintMaxAllowed).
func schemaEnum(prop Map) []any {
	var out []any
	switch e := prop["enum"].(type) {
	case []string:
		for _, s := range e {
			out = append(out, s)
		}
	case []any:
		for _, v := range e {
			switch v.(type) {
			case string, float64, bool:
				out = append(out, v)
			}
		}
	}
	if len(out) > argHintMaxAllowed {
		out = out[:argHintMaxAllowed]
	}
	return out
}

// typeWords describes a property's type and bounds in a few words, from the schema only.
func typeWords(prop Map) string {
	want, _ := prop["type"].(string)
	num := func(key string) (string, bool) {
		f, has := schemaNum(prop[key])
		return strconv.FormatFloat(f, 'f', -1, 64), has
	}
	switch want {
	case "string":
		w := "a string"
		if hi, has := num("maxLength"); has {
			lo, hasLo := num("minLength")
			if !hasLo {
				lo = "0"
			}
			w += " of " + lo + " to " + hi + " characters"
		} else if lo, has := num("minLength"); has {
			w += " of at least " + lo + " characters"
		}
		return w
	case "integer", "number":
		w := map[string]string{"integer": "a whole number", "number": "a number"}[want]
		lo, hasLo := num("minimum")
		hi, hasHi := num("maximum")
		switch {
		case hasLo && hasHi:
			w += " from " + lo + " to " + hi
		case hasLo:
			w += " of at least " + lo
		case hasHi:
			w += " of at most " + hi
		}
		return w
	case "boolean":
		return "true or false"
	case "array":
		w := "a list"
		if hi, has := num("maxItems"); has {
			w += " of at most " + hi + " items"
		}
		return w
	case "object":
		return "an object"
	}
	return "a value of the type in the signature"
}

// ToolSignature renders a tool's arguments on one line, required ones first and optional ones marked "?", for
// example `read_file(path: string, length?: integer)`. It is built from the gateway's schema only.
func ToolSignature(t WorkspaceTool) string {
	props := SchemaProps(t.Params)
	req := map[string]bool{}
	for _, k := range SchemaRequired(t.Params) {
		req[k] = true
	}
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	// Required first, then by name: a stable order (map iteration is random).
	sort.Slice(names, func(i, j int) bool {
		if req[names[i]] != req[names[j]] {
			return req[names[i]]
		}
		return names[i] < names[j]
	})
	parts := make([]string, 0, len(names))
	for _, k := range names {
		prop, _ := props[k].(Map)
		ty, _ := prop["type"].(string)
		if ty == "" {
			ty = "any"
		}
		if e := schemaEnum(prop); len(e) > 0 {
			vals := make([]string, 0, len(e))
			for _, v := range e {
				if s, isStr := v.(string); isStr {
					vals = append(vals, strconv.Quote(s))
				}
			}
			if len(vals) == len(e) {
				ty = strings.Join(vals, "|")
			}
		}
		mark := "?"
		if req[k] {
			mark = ""
		}
		parts = append(parts, k+mark+": "+ty)
	}
	sig, _ := CapUTF8(t.Name+"("+strings.Join(parts, ", ")+")", argHintMaxSigLen)
	return sig
}

// AgentArgHint is the extra, machine-readable part of an invalid_arguments refusal: the failing field, the allowed
// values when the schema lists them, the tool's signature and one valid example call.
func AgentArgHint(t WorkspaceTool, p *ArgProblem) Map {
	h := Map{"signature": ToolSignature(t)}
	if p.Field != "" {
		h["field"] = p.Field
	}
	if len(p.Allowed) > 0 {
		h["allowed"] = p.Allowed
	}
	// One valid call to copy the shape from (agent_examples.go; gateway-written, never model text).
	if ex := ToolExample(t.Name); ex != nil {
		h["example"] = ex
	}
	return h
}
