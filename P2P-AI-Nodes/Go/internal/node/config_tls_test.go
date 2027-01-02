package node

import (
	"strings"
	"testing"
)

func TestParseConfigValidatesOllamaTLS(t *testing.T) {
	base := `{"node_name":"n","gateway_url":"http://127.0.0.1:8080","gateway_id":"g","gateway_public_key_hex":"` + strings.Repeat("a", 64) + `"}`
	valid := strings.Replace(base, "}", `, "ollama_url":"https://ollama.example:11434", "ollama_tls":{"ca_file":"ca.pem","pin_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}`, 1)
	if _, err := ParseConfig([]byte(valid)); err != nil {
		t.Fatalf("valid HTTPS Ollama TLS config rejected: %v", err)
	}
	invalid := []string{
		strings.Replace(base, "}", `, "ollama_tls":{"ca_file":"ca.pem"}}`, 1),
		strings.Replace(base, "}", `, "ollama_tls":{"client_key_file":"client.key"}}`, 1),
		strings.Replace(base, "}", `, "ollama_url":"https://ollama.example:11434", "ollama_tls":{"pin_sha256":"bad"}}`, 1),
	}
	for i, raw := range invalid {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("invalid TLS config %d accepted", i)
		}
	}
}

// A setting of the wrong type is named together with the type it needs; the value never appears.
func TestParseConfigNamesTheWrongSetting(t *testing.T) {
	for raw, want := range map[string]string{
		`{"max_temp_c": "85"}`:                      "max_temp_c must be a number without quotes",
		`{"allow_pull": "hunter2-secret"}`:          "allow_pull must be true or false without quotes",
		`{"node_name": 7}`:                          "node_name must be text in quotes",
		`{"allowed_models": "all"}`:                 "allowed_models must be a list in [ ]",
		`{"tls": {"pin_only": "yes"}}`:              "tls.pin_only must be true or false without quotes",
		`{"tls": true}`:                             "tls must be an object in { }",
		"{\n\"node_name\": \"n\",\n\"mode\" \"x\"}": "invalid json near line 3",
		"{\"node_name\": ":                          "invalid json near line 1",
		`["hunter2-secret"]`:                        "invalid json",
	} {
		_, err := ParseConfig([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") { // SECURITY: CWE-532
			t.Errorf("the value is in the message: %v", err)
		}
	}
}
