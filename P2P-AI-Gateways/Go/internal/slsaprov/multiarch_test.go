package slsaprov

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func sampleValidManifest() MultiArchManifest {
	return MultiArchManifest{
		PredicateType: PredicateTypeV1,
		BuilderID:     "https://github.com/actions/runner",
		CommitSHA:     strings.Repeat("a", 40),
		ImageRepo:     "ghcr.io/p2p-network-gpu/gateway",
		Entries: []DigestEntry{
			{Name: "gateway-linux-amd64", Platform: "linux/amd64", Digest: "sha256:" + strings.Repeat("1", 64)},
			{Name: "gateway-linux-arm64", Platform: "linux/arm64", Digest: "sha256:" + strings.Repeat("2", 64)},
			{Name: "gateway-windows-amd64", Platform: "windows/amd64", Digest: "sha256:" + strings.Repeat("3", 64)},
		},
	}
}

func TestValidateDefaultMultiArchManifestAndEnvelopeInterop(t *testing.T) {
	builders := map[string]struct{}{"https://github.com/actions/runner": {}}
	m := sampleValidManifest()

	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	parsed, err := ParseMultiArchManifestJSON(raw)
	if err != nil {
		t.Fatalf("ParseMultiArchManifestJSON failed: %v", err)
	}
	if err := ValidateDefaultMultiArchManifest(parsed, builders); err != nil {
		t.Fatalf("expected valid 3-arch manifest, got %v", err)
	}
	env, err := EnvelopeFromManifest(parsed)
	if err != nil {
		t.Fatalf("EnvelopeFromManifest failed: %v", err)
	}
	if err := Verify(env, builders, RequiredMultiArches()); err != nil {
		t.Fatalf("Verify interop failed: %v", err)
	}
}

func TestValidateMultiArchManifestRejections(t *testing.T) {
	builders := map[string]struct{}{"https://github.com/actions/runner": {}}

	// Missing windows/amd64.
	missingWin := sampleValidManifest()
	missingWin.Entries = missingWin.Entries[:2]
	if err := ValidateDefaultMultiArchManifest(missingWin, builders); !errors.Is(err, ErrMissingArch) {
		t.Fatalf("expected ErrMissingArch for missing windows/amd64, got %v", err)
	}

	// Duplicate architecture entry.
	dupArch := sampleValidManifest()
	dupArch.Entries = append(dupArch.Entries, DigestEntry{
		Name:     "gateway-linux-amd64-dup",
		Platform: "LINUX/AMD64",
		Digest:   "sha256:" + strings.Repeat("4", 64),
	})
	if err := ValidateDefaultMultiArchManifest(dupArch, builders); !errors.Is(err, ErrDuplicateArch) {
		t.Fatalf("expected ErrDuplicateArch, got %v", err)
	}

	// Duplicate entry name.
	dupName := sampleValidManifest()
	dupName.Entries[1].Name = dupName.Entries[0].Name
	if err := ValidateDefaultMultiArchManifest(dupName, builders); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance for duplicate name, got %v", err)
	}

	// Unpinned digests (bare hex, latest tag, uppercase hex, md5).
	for _, bad := range []string{
		"",
		"latest",
		strings.Repeat("1", 64),
		"sha256:" + strings.Repeat("A", 64),
		"sha256:short",
		"md5:" + strings.Repeat("1", 32),
	} {
		unpinned := sampleValidManifest()
		unpinned.Entries[0].Digest = bad
		if err := ValidateDefaultMultiArchManifest(unpinned, builders); !errors.Is(err, ErrUnpinnedDigest) {
			t.Fatalf("digest %q: expected ErrUnpinnedDigest, got %v", bad, err)
		}
	}

	// Mutable :latest repo tag and empty trustedBuilders allow-list.
	mutableRepo := sampleValidManifest()
	mutableRepo.ImageRepo = "ghcr.io/p2p-network-gpu/gateway:latest"
	if err := ValidateDefaultMultiArchManifest(mutableRepo, builders); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance for mutable :latest repo, got %v", err)
	}
	if err := ValidateDefaultMultiArchManifest(sampleValidManifest(), map[string]struct{}{}); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance for empty trustedBuilders, got %v", err)
	}
	if err := ValidateMultiArchManifest(sampleValidManifest(), builders, nil); !errors.Is(err, ErrMissingArch) {
		t.Fatalf("expected ErrMissingArch for empty requiredArches, got %v", err)
	}

	// Strict JSON decoder rejects unknown fields and trailing data.
	if _, err := ParseMultiArchManifestJSON([]byte(`{"predicate_type":"https://slsa.dev/provenance/v1","unknown":true}`)); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance for unknown field, got %v", err)
	}
	if _, err := ParseMultiArchManifestJSON([]byte(`{} {}`)); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance for trailing JSON, got %v", err)
	}
}
