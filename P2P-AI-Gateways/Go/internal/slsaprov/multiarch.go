// =============================================================================
// File: P2P-AI-Gateways/Go/internal/slsaprov/multiarch.go
// Purpose: Multi-arch SLSA v1.0 provenance digest manifest validator covering
//          linux/amd64, linux/arm64, and windows/amd64 (docs/MASTER-TODO.md:214).
//
// Capability contract:
//   - needs: PredicateTypeV1, ErrInvalidProvenance, ErrMissingArch, isHex
//            (package-local provenance.go; Go standard library only)
//   - fails: ErrInvalidProvenance, ErrMissingArch, ErrDuplicateArch,
//            ErrUnpinnedDigest
//   - provide: RequiredMultiArches, DigestEntry, MultiArchManifest,
//              ParseMultiArchManifestJSON, ValidateMultiArchManifest,
//              ValidateDefaultMultiArchManifest, EnvelopeFromManifest
//
// Security:
//   - CWE-345 / CWE-494: fail-closed checks on predicate URI, non-empty trusted
//     builder allow-list, commit SHA, immutable sha256:<64 hex> digests,
//     duplicate platforms/names, and complete multi-arch coverage.
//   - CWE-20 / CWE-400: 64 KiB JSON cap, DisallowUnknownFields, trailing token
//     check, and bounded entry/field counts.
// =============================================================================

package slsaprov

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxManifestEntries bounds platform entries per manifest (CWE-400).
	MaxManifestEntries = 64
	// MaxManifestJSONBytes bounds raw JSON manifest payload size (CWE-400).
	MaxManifestJSONBytes = 64 * 1024
	// MaxManifestFieldBytes bounds string fields inside a manifest (CWE-20).
	MaxManifestFieldBytes = 256
	// MaxTrustedBuilders bounds allow-listed builder entries checked per call (CWE-400).
	MaxTrustedBuilders = 64

	sha256DigestPrefix = "sha256:"
)

var (
	// ErrDuplicateArch is returned when two manifest entries claim the same os/arch.
	ErrDuplicateArch = errors.New("slsaprov: duplicate architecture entry")
	// ErrUnpinnedDigest is returned when an artifact lacks a strict sha256:<64 hex> digest.
	ErrUnpinnedDigest = errors.New("slsaprov: unpinned or invalid digest")
)

// RequiredMultiArches returns a fresh slice of the canonical multi-arch release targets.
func RequiredMultiArches() []string {
	return []string{"linux/amd64", "linux/arm64", "windows/amd64"}
}

// DigestEntry binds one named artifact platform to its immutable sha256:<hex> digest.
type DigestEntry struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Digest   string `json:"digest"`
}

// MultiArchManifest represents a SLSA v1.0 multi-arch release digest manifest.
type MultiArchManifest struct {
	PredicateType string        `json:"predicate_type"`
	BuilderID     string        `json:"builder_id"`
	CommitSHA     string        `json:"commit_sha"`
	ImageRepo     string        `json:"image_repo"`
	Entries       []DigestEntry `json:"entries"`
}

func validManifestToken(s string) bool {
	if s == "" || len(s) > MaxManifestFieldBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validPlatformPart(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func normalizePlatform(raw string) (string, bool) {
	if !validManifestToken(raw) {
		return "", false
	}
	p := strings.ToLower(raw)
	osPart, archPart, ok := strings.Cut(p, "/")
	if !ok || strings.Contains(archPart, "/") {
		return "", false
	}
	if !validPlatformPart(osPart) || !validPlatformPart(archPart) {
		return "", false
	}
	return osPart + "/" + archPart, true
}

func validPinnedSHA256(digest string) (string, bool) {
	if !strings.HasPrefix(digest, sha256DigestPrefix) {
		return "", false
	}
	hexPart := digest[len(sha256DigestPrefix):]
	if !isHex(hexPart, 64) {
		return "", false
	}
	return hexPart, true
}

// ParseMultiArchManifestJSON strictly decodes a bounded SLSA v1.0 multi-arch manifest.
func ParseMultiArchManifestJSON(raw []byte) (MultiArchManifest, error) {
	if len(raw) == 0 {
		return MultiArchManifest{}, fmt.Errorf("%w: empty manifest JSON", ErrInvalidProvenance)
	}
	if len(raw) > MaxManifestJSONBytes {
		return MultiArchManifest{}, fmt.Errorf("%w: manifest JSON exceeds %d bytes", ErrInvalidProvenance, MaxManifestJSONBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m MultiArchManifest
	if err := dec.Decode(&m); err != nil {
		return MultiArchManifest{}, fmt.Errorf("%w: %v", ErrInvalidProvenance, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return MultiArchManifest{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidProvenance)
	}
	return m, nil
}

// ValidateDefaultMultiArchManifest validates m against linux/amd64, linux/arm64, and windows/amd64.
func ValidateDefaultMultiArchManifest(m MultiArchManifest, trustedBuilders map[string]struct{}) error {
	return ValidateMultiArchManifest(m, trustedBuilders, RequiredMultiArches())
}

// ValidateMultiArchManifest rejects missing architectures, duplicate platform or
// artifact entries, untrusted builders, mutable tags, and unpinned digests.
func ValidateMultiArchManifest(m MultiArchManifest, trustedBuilders map[string]struct{}, requiredArches []string) error {
	if m.PredicateType != PredicateTypeV1 {
		return fmt.Errorf("%w: unexpected predicate_type %q", ErrInvalidProvenance, m.PredicateType)
	}
	if len(trustedBuilders) == 0 || len(trustedBuilders) > MaxTrustedBuilders {
		return fmt.Errorf("%w: invalid trustedBuilders allow-list", ErrInvalidProvenance)
	}
	if !validManifestToken(m.BuilderID) {
		return fmt.Errorf("%w: invalid builder_id", ErrInvalidProvenance)
	}
	if _, ok := trustedBuilders[m.BuilderID]; !ok {
		return fmt.Errorf("%w: untrusted builder %q", ErrInvalidProvenance, m.BuilderID)
	}
	if !validManifestToken(m.CommitSHA) || !isHex(strings.ToLower(m.CommitSHA), 40) {
		return fmt.Errorf("%w: invalid commit_sha", ErrInvalidProvenance)
	}
	if !validManifestToken(m.ImageRepo) || strings.HasSuffix(strings.ToLower(m.ImageRepo), ":latest") {
		return fmt.Errorf("%w: invalid or mutable image_repo %q", ErrInvalidProvenance, m.ImageRepo)
	}
	if len(requiredArches) == 0 || len(requiredArches) > MaxManifestEntries {
		return fmt.Errorf("%w: required architectures list must be non-empty", ErrMissingArch)
	}
	if len(m.Entries) == 0 || len(m.Entries) > MaxManifestEntries {
		return fmt.Errorf("%w: entry count %d must be in 1..%d", ErrInvalidProvenance, len(m.Entries), MaxManifestEntries)
	}

	seenArches := make(map[string]struct{}, len(m.Entries))
	seenNames := make(map[string]struct{}, len(m.Entries))
	for _, entry := range m.Entries {
		if !validManifestToken(entry.Name) {
			return fmt.Errorf("%w: invalid entry name %q", ErrInvalidProvenance, entry.Name)
		}
		if _, dup := seenNames[entry.Name]; dup {
			return fmt.Errorf("%w: duplicate entry name %q", ErrInvalidProvenance, entry.Name)
		}
		seenNames[entry.Name] = struct{}{}

		plat, ok := normalizePlatform(entry.Platform)
		if !ok {
			return fmt.Errorf("%w: invalid platform %q", ErrInvalidProvenance, entry.Platform)
		}
		if _, dup := seenArches[plat]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateArch, plat)
		}
		seenArches[plat] = struct{}{}

		if _, ok := validPinnedSHA256(entry.Digest); !ok {
			return fmt.Errorf("%w: %s requires lowercase sha256:<64 hex>", ErrUnpinnedDigest, entry.Name)
		}
	}

	for _, req := range requiredArches {
		plat, ok := normalizePlatform(req)
		if !ok {
			return fmt.Errorf("%w: invalid required platform %q", ErrMissingArch, req)
		}
		if _, present := seenArches[plat]; !present {
			return fmt.Errorf("%w: %s", ErrMissingArch, plat)
		}
	}
	return nil
}

// EnvelopeFromManifest converts a multi-arch manifest into a provenance Envelope
// suitable for passing to Verify. Rejects unpinned digests.
func EnvelopeFromManifest(m MultiArchManifest) (Envelope, error) {
	if len(m.Entries) == 0 || len(m.Entries) > MaxManifestEntries {
		return Envelope{}, fmt.Errorf("%w: entry count %d must be in 1..%d", ErrInvalidProvenance, len(m.Entries), MaxManifestEntries)
	}
	subjects := make([]Subject, 0, len(m.Entries))
	for _, entry := range m.Entries {
		hexDigest, ok := validPinnedSHA256(entry.Digest)
		if !ok {
			return Envelope{}, fmt.Errorf("%w: %s", ErrUnpinnedDigest, entry.Name)
		}
		subjects = append(subjects, Subject{
			Name:   entry.Name,
			Arch:   entry.Platform,
			SHA256: hexDigest,
		})
	}
	return Envelope{
		PredicateType: m.PredicateType,
		BuilderID:     m.BuilderID,
		CommitSHA:     m.CommitSHA,
		Subjects:      subjects,
	}, nil
}
