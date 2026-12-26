package federation

// wire.go -- pure federation hub/member URL validation, signed command envelope parsing, and
// plain-chat message checks (moved from package gateway federation_member.go and
// federation_hub.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// ValidHubURL checks GATEWAY_FEDERATION_URL: an https:// URL with a host and no userinfo, query,
// or fragment (CWE-319, CWE-522).
func ValidHubURL(raw string) error {
	bad := errors.New("GATEWAY_FEDERATION_URL must be an https:// URL with a host (no user info, query or fragment)")
	if raw == "" || len(raw) > 2048 {
		return bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.ContainsAny(raw, " \t\r\n") {
		return bad
	}
	return nil
}

// ParseFedProxy checks GATEWAY_FEDERATION_PROXY: http://host:port with no userinfo, path, query,
// or fragment (CWE-522, CWE-20).
func ParseFedProxy(raw string) (*url.URL, error) {
	bad := errors.New("GATEWAY_FEDERATION_PROXY must be http://host:port (a CONNECT proxy such as the reach sidecar; no user info, path or query)")
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n") {
		return nil, bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Hostname() == "" || u.Port() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, bad
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return nil, bad
	}
	return &url.URL{Scheme: "http", Host: u.Host}, nil
}

// Envelope is a signed hub command in the NODE-SPEC 3.1 layout. GatewayID holds the hub id.
type Envelope struct {
	PayloadB64, SignatureHex, GatewayID, NonceHex, CommandID string
	IssuedAtUnix, ExpiresAtUnix                              int64
}

// ParseEnvelope decodes one signed envelope strictly, rejecting missing required fields, null
// values, wrong types, or unknown keys (CWE-20, CWE-1287).
func ParseEnvelope(raw []byte) (*Envelope, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	e := &Envelope{}
	spec := []struct {
		key      string
		dst      any
		required bool
	}{
		{"payload_b64", &e.PayloadB64, true},
		{"signature_hex", &e.SignatureHex, true},
		{"gateway_id", &e.GatewayID, true},
		{"issued_at_unix", &e.IssuedAtUnix, true},
		{"expires_at_unix", &e.ExpiresAtUnix, true},
		{"nonce_hex", &e.NonceHex, true},
		{"command_id", &e.CommandID, false},
	}
	known := 0
	for _, f := range spec {
		v, ok := fields[f.key]
		if !ok || string(v) == "null" {
			if f.required {
				return nil, false
			}
			continue
		}
		known++
		if json.Unmarshal(v, f.dst) != nil {
			return nil, false
		}
	}
	if known != len(fields) {
		return nil, false
	}
	return e, true
}

// EmptyValue reports whether v is null, "", false, an empty slice, or an empty map.
func EmptyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case []any:
		return len(x) == 0
	case []map[string]any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// PlainMessages copies plain-chat messages as exactly {role, content}, returning false if any
// message carries another role, non-text content, or non-empty extra fields.
func PlainMessages(msgs []map[string]any, maxMessages int) ([]any, bool) {
	if len(msgs) < 1 || len(msgs) > maxMessages {
		return nil, false
	}
	out := make([]any, 0, len(msgs))
	for _, m := range msgs {
		role, _ := m["role"].(string)
		content, okC := m["content"].(string)
		if (role != "system" && role != "user" && role != "assistant") || !okC {
			return nil, false
		}
		for k, v := range m {
			if k == "role" || k == "content" {
				continue
			}
			if !EmptyValue(v) {
				return nil, false
			}
		}
		out = append(out, map[string]any{"role": role, "content": content})
	}
	return out, true
}

// PromptBytes returns the total length of content strings across plain-chat messages.
func PromptBytes(msgs []any) int {
	n := 0
	for _, m := range msgs {
		if mm, _ := m.(map[string]any); mm != nil {
			s, _ := mm["content"].(string)
			n += len(s)
		}
	}
	return n
}
