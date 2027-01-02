package secscanpack

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateManifestAcceptsPinnedOffline(t *testing.T) {
	sha := strings.Repeat("c", 64)
	err := ValidateManifest([]ScannerSpec{
		{ID: "ruff", Version: "0.9.0", RuleBundleSHA256: sha, OfflineOnly: true, Args: []string{"check", "--no-cache"}},
		{ID: "gosec", Version: "2.22.0", RuleBundleSHA256: sha, OfflineOnly: true, Args: []string{"./..."}},
		{ID: "semgrep", Version: "1.100.0", RuleBundleSHA256: sha, OfflineOnly: true, Args: []string{"--config", "/rules/offline"}},
	})
	if err != nil {
		t.Fatalf("expected valid manifest, got %v", err)
	}
}

func TestValidateManifestRejectsUnknownOnlineAndInjection(t *testing.T) {
	sha := strings.Repeat("c", 64)
	if err := ValidateManifest([]ScannerSpec{{ID: "curl", Version: "1", RuleBundleSHA256: sha, OfflineOnly: true}}); !errors.Is(err, ErrDisallowedScanner) {
		t.Fatalf("expected disallowed scanner, got %v", err)
	}
	if err := ValidateManifest([]ScannerSpec{{ID: "semgrep", Version: "1", RuleBundleSHA256: sha, OfflineOnly: false}}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected offline-only failure, got %v", err)
	}
	if err := ValidateManifest([]ScannerSpec{{ID: "eslint", Version: "9", RuleBundleSHA256: sha, OfflineOnly: true, Args: []string{"--config", "https://evil.example/r"}}}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected remote URL refusal, got %v", err)
	}
	if err := ValidateManifest([]ScannerSpec{{ID: "shellcheck", Version: "0.10", RuleBundleSHA256: sha, OfflineOnly: true, Args: []string{"a;rm -rf /"}}}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected shell metachar refusal, got %v", err)
	}
}
