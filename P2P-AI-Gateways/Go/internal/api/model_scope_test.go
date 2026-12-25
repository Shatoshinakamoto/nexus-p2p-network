package api

import (
	"fmt"
	"testing"
)

func TestValidModelScopeAndModelBase(t *testing.T) {
	if err := ValidModelScope([]string{"*", "llama3*", "qwen2.5:0.5b-q4_k_m"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidModelScope([]string{"bad model name"}); err == nil {
		t.Fatal("space in model name must be rejected")
	}
	tooMany := make([]string, MaxKeyModels+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("m%d", i)
	}
	if err := ValidModelScope(tooMany); err == nil {
		t.Fatal("oversized model list must be rejected")
	}
	if got := ModelBase("llama3:latest"); got != "llama3" {
		t.Fatalf("got %q, want llama3", got)
	}
	if !KeyIDOnlyRe.MatchString("k0123456789") || KeyIDOnlyRe.MatchString("bad/id") {
		t.Fatal("KeyIDOnlyRe mismatch")
	}
}
