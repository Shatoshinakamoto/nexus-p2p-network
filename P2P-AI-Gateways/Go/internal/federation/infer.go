package federation

// infer.go -- ADR-051 R-3 leaf slice extracted from gateway/federation_member.go and federation_hub.go.
//
// Purpose: pure validation helpers for secret-file reading, fed_infer message/option filtering,
// and hub capacity integer/field validation.
// Inputs / trust boundaries: all JSON payloads are untrusted; secret files are operator-supplied
// local paths checked on the open handle (CWE-367).
// Security controls:
//   - CWE-367 / CWE-732: ReadSecretFile stats the open file descriptor, requires a regular file,
//     rejects group/other-readable files on POSIX, and caps bytes before allocating (CWE-770).
//   - CWE-20 / CWE-770: strict allow-lists for message roles/keys, bounded message count/bytes,
//     strict allow-list for option keys, and finite whole-number range checks.
//   - CWE-532: ReadSecretFile errors never contain file contents.
// Dependencies: standard library only.

import (
	"errors"
	"io"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
)

// ReadSecretFile reads a short secret from path: a regular file of at most maxBytes that group
// and others cannot read (POSIX). The value is trimmed. Errors never contain the content.
func ReadSecretFile(path, label string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot read " + label)
	}
	defer f.Close()
	st, err := f.Stat() // SECURITY: Stat on the open handle: the file checked is the file read (CWE-367)
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New(label + " must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", errors.New(label + " must not be readable by group or others (chmod 600)") // CWE-732
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return "", errors.New(label + " must be at most 4096 bytes")
	}
	return strings.TrimSpace(string(b)), nil
}

// ParseFedMessages validates and copies a fed_infer messages slice into role/content maps only.
// Returns (messages, errCode, errMsg).
func ParseFedMessages(v any, maxMessages int, maxBytes int64) ([]map[string]any, string, string) {
	l, ok := v.([]any)
	if !ok || len(l) == 0 || len(l) > maxMessages {
		return nil, "invalid_request", "messages must be a list of 1-256 messages"
	}
	out := make([]map[string]any, 0, len(l))
	total := int64(0)
	for _, x := range l {
		msg, ok := x.(map[string]any)
		role, _ := msg["role"].(string)
		content, okc := msg["content"].(string)
		if !ok || len(msg) != 2 || !okc || (role != "system" && role != "user" && role != "assistant") {
			return nil, "invalid_request", "each message holds exactly a role (system, user or assistant) and a string content"
		}
		if total += int64(len(content)); total > maxBytes {
			return nil, "too_large", "messages are too large"
		}
		out = append(out, map[string]any{"role": role, "content": content})
	}
	return out, "", ""
}

// FilterFedOptions checks that v is nil or a map whose keys are all inside allowKeys, returning
// a shallow copy. Returns (options, errCode, errMsg).
func FilterFedOptions(v any, allowKeys []string) (map[string]any, string, string) {
	opts := map[string]any{}
	if v == nil {
		return opts, "", ""
	}
	om, ok := v.(map[string]any)
	if !ok {
		return nil, "invalid_request", "options must be an object"
	}
	for k, val := range om {
		if !slices.Contains(allowKeys, k) {
			return nil, "invalid_request", "options has an unknown key"
		}
		opts[k] = val
	}
	return opts, "", ""
}

// WholeInRange returns true when x is a JSON float64 holding an exact integer in [0, maxVal].
func WholeInRange(x any, maxVal float64) (float64, bool) {
	f, ok := x.(float64)
	return f, ok && f >= 0 && f <= maxVal && f == math.Trunc(f)
}

// HasOnlyAllowedKeys reports whether every key in m appears in allowed.
func HasOnlyAllowedKeys(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}
