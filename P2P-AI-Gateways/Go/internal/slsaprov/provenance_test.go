package slsaprov

import (
	"errors"
	"strings"
	"testing"
)

func TestVerifyMultiArchProvenance(t *testing.T) {
	builders := map[string]struct{}{"https://github.com/actions/runner": {}}
	env := Envelope{
		PredicateType: PredicateTypeV1,
		BuilderID:     "https://github.com/actions/runner",
		CommitSHA:     strings.Repeat("a", 40),
		Subjects: []Subject{
			{Name: "gateway-amd64", Arch: "linux/amd64", SHA256: strings.Repeat("1", 64)},
			{Name: "gateway-arm64", Arch: "linux/arm64", SHA256: strings.Repeat("2", 64)},
		},
	}
	if err := Verify(env, builders, []string{"linux/amd64", "linux/arm64"}); err != nil {
		t.Fatalf("expected valid provenance, got %v", err)
	}
	env.Subjects = env.Subjects[:1]
	if err := Verify(env, builders, []string{"linux/amd64", "linux/arm64"}); !errors.Is(err, ErrMissingArch) {
		t.Fatalf("expected ErrMissingArch, got %v", err)
	}
	env.BuilderID = "https://untrusted.example/builder"
	if err := Verify(env, builders, []string{"linux/amd64"}); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance for untrusted builder, got %v", err)
	}
}
