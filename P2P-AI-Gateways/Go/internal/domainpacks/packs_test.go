package domainpacks

import (
	"errors"
	"testing"
)

func TestCatalogInvariants(t *testing.T) {
	cat := Catalog()
	if len(cat) != 10 {
		t.Fatalf("expected 10 domain packs, got %d", len(cat))
	}
	seen := make(map[string]bool, len(cat))
	for _, p := range cat {
		if seen[p.ID] {
			t.Fatalf("duplicate pack id %q", p.ID)
		}
		seen[p.ID] = true
		if p.DefaultEnabled {
			t.Fatalf("pack %q must default to disabled (CCR-2)", p.ID)
		}
		if p.SilentDownloadPolicy != "deny" {
			t.Fatalf("pack %q must deny silent downloads", p.ID)
		}
		if len(p.OptInMCPIDs) == 0 || len(p.ModelRoleSlots) == 0 || len(p.SupportedHardware) != 5 {
			t.Fatalf("pack %q missing required metadata: %+v", p.ID, p)
		}
		if p.ID == "pack-cad-3dprint" && !p.RequiresDraftBanner {
			t.Fatalf("CAD pack must require PE draft-only banner")
		}
	}
}

func TestValidateSpecDagValidAndSerializedReuse(t *testing.T) {
	order, err := ValidateSpecDag([]SpecTask{
		{ID: "spec-types", OwnedFiles: []string{"src/types.go"}},
		{ID: "impl-a", DependsOn: []string{"spec-types"}, OwnedFiles: []string{"src/a.go"}},
		{ID: "impl-b", DependsOn: []string{"spec-types"}, OwnedFiles: []string{"src/b.go"}},
		{ID: "integrate", DependsOn: []string{"impl-a", "impl-b"}, OwnedFiles: []string{"src/types.go"}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(order) != 4 || order[0] != "spec-types" || order[3] != "integrate" {
		t.Fatalf("unexpected order: %v", order)
	}
}

func TestValidateSpecDagRejectsCyclesOverlapsAndTraversal(t *testing.T) {
	if _, err := ValidateSpecDag([]SpecTask{
		{ID: "a", DependsOn: []string{"b"}},
		{ID: "b", DependsOn: []string{"a"}},
	}); !errors.Is(err, ErrInvalidDag) {
		t.Fatalf("expected ErrInvalidDag for cycle, got %v", err)
	}
	if _, err := ValidateSpecDag([]SpecTask{
		{ID: "a", OwnedFiles: []string{"src/shared.go"}},
		{ID: "b", OwnedFiles: []string{"./src/shared.go"}},
	}); !errors.Is(err, ErrOverlap) {
		t.Fatalf("expected ErrOverlap for concurrent duplicate claim, got %v", err)
	}
	for _, bad := range []string{"../etc/passwd", "/abs/path.go", `C:\win\file.go`, "a\x00b"} {
		if _, err := ValidateSpecDag([]SpecTask{{ID: "a", OwnedFiles: []string{bad}}}); !errors.Is(err, ErrInvalidDag) {
			t.Fatalf("expected ErrInvalidDag for unsafe path %q, got %v", bad, err)
		}
	}
}
