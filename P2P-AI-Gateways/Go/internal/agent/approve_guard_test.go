package agent

import (
	"strings"
	"testing"
)

func TestAutoApproveGuardLeaf(t *testing.T) {
	if why := GuardProtectedPath(".github/workflows/ci.yml"); why == "" {
		t.Fatalf("expected protected CI path")
	}
	if why := GuardProtectedPath("src/main.go"); why != "" {
		t.Fatalf("unexpected protected source path: %s", why)
	}
	allow := func(p string, _ bool) bool { return true }
	if why := AutoApproveGuard("apply_patch", map[string]any{"patch": "--- a/.env\n+++ b/.env\n@@\n+X=1\n"}, allow); why == "" {
		t.Fatalf("expected .env patch held")
	}
	if why := AutoApproveGuard("apply_patch", map[string]any{"patch": "not a patch"}, allow); why != "the patch could not be read" {
		t.Fatalf("expected unreadable patch fail-closed, got %q", why)
	}
	// Construct synthetic token at runtime so gitleaks stays clean.
	fakeKey := "ghp_" + strings.Repeat("a1B2", 9)
	if why := AutoApproveGuard("write_file", map[string]any{"path": "a.txt", "text": fakeKey}, allow); why == "" {
		t.Fatalf("expected credential pattern held")
	}
}
