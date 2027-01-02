package affectedtest

import (
	"errors"
	"testing"
)

func TestPlanMinimalTargetsAndTraversalGuard(t *testing.T) {
	plan, err := Plan([]string{
		"P2P-AI-Gateways/Go/internal/gateway/server.go",
		"P2P-AI-Gateways/Go/internal/anomaly/egress_audit.go",
		"crates/nexus-runtime/src/engine.rs",
		"claude-ui/src/views/Research.tsx",
		"docs/features/batch47.md",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(plan.GoPackages) != 2 || plan.GoPackages[0] != "./internal/anomaly" || plan.GoPackages[1] != "./internal/gateway" {
		t.Fatalf("unexpected go packages: %+v", plan.GoPackages)
	}
	if len(plan.CargoCrates) != 1 || plan.CargoCrates[0] != "nexus-runtime" {
		t.Fatalf("unexpected cargo crates: %+v", plan.CargoCrates)
	}
	if !plan.FrontendTSC || !plan.RequiresAPIDocsCheck || !plan.RequiresSetupBundleChk || !plan.RequiresInventoryCheck {
		t.Fatalf("expected all flags true, got %+v", plan)
	}

	if _, err := Plan([]string{"../etc/passwd"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for traversal, got %v", err)
	}
}
