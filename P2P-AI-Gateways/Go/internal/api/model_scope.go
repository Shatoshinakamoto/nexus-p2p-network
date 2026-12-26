package api

// model_scope.go -- pure model name/scope validators and key-issuer constants
// (moved from package gateway api_models.go and key_issuer.go by ADR-051 R-3, PRC-F-28c,
// 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import (
	"errors"
	"regexp"
	"strings"
)

// MaxKeyModels caps a key's model allow-list (CWE-770).
const MaxKeyModels = 64

// RoleKeyIssuer is the stored role name for a key that may mint and revoke only its own user keys.
const RoleKeyIssuer = "key_issuer"

// KeyIDOnlyRe matches a key id as KeyStore creates it ("k" + 10 hex) or a short word id.
var KeyIDOnlyRe = regexp.MustCompile(`^[\w-]{1,64}$`)

// ModelNameRe is the accepted model name: Ollama names (llama3.2:1b, hf.co/org/x:Q4_K_M,
// library/qwen2.5@sha256...) without spaces, quotes or control characters.
var ModelNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)

// ModelPathRe matches GET /v1/models/{id}; the id is checked against ModelNameRe separately.
var ModelPathRe = regexp.MustCompile(`^/v1/models/(.+)$`)

// ValidModelScope checks a key's model allow-list. Each entry is a model name, or a prefix ending
// in "*" ("llama3*" allows every llama3 tag; "*" alone allows everything).
func ValidModelScope(models []string) error {
	if len(models) > MaxKeyModels {
		return errors.New("too many models (at most 64)")
	}
	for _, m := range models {
		base := strings.TrimSuffix(m, "*")
		if m == "*" {
			continue
		}
		if !ModelNameRe.MatchString(base) {
			return errors.New("invalid model in models")
		}
	}
	return nil
}

// ModelBase drops a ":latest" tag, which Ollama treats as the same model.
func ModelBase(m string) string { return strings.TrimSuffix(m, ":latest") }
