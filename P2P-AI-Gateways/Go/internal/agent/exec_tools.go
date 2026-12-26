// exec_tools.go: pure message-condensing and tool-call parsing helpers for agent runs
// (PRC-F-28d, extracted from internal/gateway/agent_runs_exec.go).
//
// Security controls:
//   - CWE-20 / CWE-400: ParseCall checks tool names against nameRe and caps JSON-encoded argument
//     strings at maxArgBytes before decoding.
//
// Dependencies: Go standard library only.
package agent

import (
	"encoding/json"
	"regexp"
	"strings"
)

// ToolCall is one model-proposed tool invocation after name and argument shape checks.
type ToolCall struct {
	Name string         // valid tool name, or "invalid"
	Args map[string]any // nil when arguments were not an object
}

// CondenseMsgs folds the oldest tool results in place until messages fit limit bytes or only the
// newest keepResults tool results remain whole; returns how many messages were folded.
func CondenseMsgs(msgs []map[string]any, limit, keepResults int) int {
	size := 0
	var tools []int
	for i, m := range msgs {
		c, _ := m["content"].(string)
		size += len(c)
		if m["role"] == "tool" {
			tools = append(tools, i)
		}
	}
	folded := 0
	for k, i := range tools {
		if size <= limit || len(tools)-k <= keepResults {
			break
		}
		c, _ := msgs[i]["content"].(string)
		head, _ := CapUTF8(c, 300)
		short := "[folded older result, first 300 bytes; call the tool again if you need it] " + head
		if strings.HasPrefix(c, "[folded") || len(short) >= len(c) {
			continue
		}
		size -= len(c) - len(short)
		msgs[i]["content"] = short
		folded++
	}
	return folded
}

// ParseCall decodes an untrusted model tool call, keeping only allow-listed tool names and
// object arguments within maxArgBytes.
func ParseCall(raw any, nameRe *regexp.Regexp, maxArgBytes int) ToolCall {
	rc, _ := raw.(map[string]any)
	fn, _ := rc["function"].(map[string]any)
	name, _ := fn["name"].(string)
	c := ToolCall{Name: "invalid"}
	if nameRe != nil && nameRe.MatchString(name) {
		c.Name = name
	}
	switch a := fn["arguments"].(type) {
	case map[string]any:
		c.Args = a
	case nil:
		c.Args = map[string]any{}
	case string:
		var m map[string]any
		if len(a) <= maxArgBytes && json.Unmarshal([]byte(a), &m) == nil && m != nil {
			c.Args = m
		}
	}
	return c
}
