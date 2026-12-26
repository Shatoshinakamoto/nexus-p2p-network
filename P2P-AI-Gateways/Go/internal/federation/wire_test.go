package federation

import "testing"

func TestHubURLAndProxy(t *testing.T) {
	if err := ValidHubURL("https://hub.example/fed"); err != nil {
		t.Fatalf("valid hub URL rejected: %v", err)
	}
	for _, bad := range []string{"", "http://hub.example", "https://u:p@hub.example", "https://hub.example?a=1", "https://hub.example#x"} {
		if err := ValidHubURL(bad); err == nil {
			t.Fatalf("bad hub URL accepted: %q", bad)
		}
	}
	u, err := ParseFedProxy("http://127.0.0.1:8080")
	if err != nil || u.Host != "127.0.0.1:8080" {
		t.Fatalf("valid proxy rejected: %v %v", u, err)
	}
	for _, bad := range []string{"https://127.0.0.1:8080", "http://127.0.0.1", "http://u:p@127.0.0.1:8080", "http://127.0.0.1:8080/x", "http://127.0.0.1:99999"} {
		if _, err := ParseFedProxy(bad); err == nil {
			t.Fatalf("bad proxy accepted: %q", bad)
		}
	}
}

func TestParseEnvelopeStrict(t *testing.T) {
	good := `{"payload_b64":"YQ==","signature_hex":"00","gateway_id":"h1","issued_at_unix":1,"expires_at_unix":2,"nonce_hex":"aa"}`
	env, ok := ParseEnvelope([]byte(good))
	if !ok || env.GatewayID != "h1" || env.ExpiresAtUnix != 2 {
		t.Fatalf("valid envelope rejected: %+v %v", env, ok)
	}
	for _, bad := range []string{
		`{}`,
		`{"payload_b64":"YQ==","signature_hex":"00","gateway_id":"h1","issued_at_unix":1,"expires_at_unix":2,"nonce_hex":"aa","extra":1}`,
		`{"payload_b64":"YQ==","signature_hex":"00","gateway_id":"h1","issued_at_unix":1,"expires_at_unix":2,"nonce_hex":"aa","command_id":null}`,
	} {
		if _, ok := ParseEnvelope([]byte(bad)); ok {
			t.Fatalf("bad envelope accepted: %s", bad)
		}
	}
}

func TestPlainMessagesAndPromptBytes(t *testing.T) {
	msgs := []map[string]any{
		{"role": "system", "content": "sys", "images": []any{}},
		{"role": "user", "content": "hello"},
	}
	out, ok := PlainMessages(msgs, 10)
	if !ok || len(out) != 2 || PromptBytes(out) != 8 {
		t.Fatalf("unexpected plain messages: %+v ok=%v bytes=%d", out, ok, PromptBytes(out))
	}
	if _, ok := PlainMessages([]map[string]any{{"role": "tool", "content": "x"}}, 10); ok {
		t.Fatal("tool role must be rejected")
	}
	if _, ok := PlainMessages([]map[string]any{{"role": "user", "content": "x", "images": []any{"img"}}}, 10); ok {
		t.Fatal("non-empty extra field must be rejected")
	}
	if _, ok := PlainMessages(msgs, 1); ok {
		t.Fatal("oversized message list must be rejected")
	}
}
