package gateway

import (
	"strings"
	"testing"
)

func TestUACLGranularScopesAndOptInAllWarning(t *testing.T) {
	p := NewUACLPolicy("gw-01")
	if p.IsAllowed(UaclOutOfSandboxProcessExec) {
		t.Fatalf("expected deny-by-default for out_of_sandbox_process_exec")
	}
	if err := p.Grant(UaclModelArchTernary); err != nil {
		t.Fatalf("Grant failed: %v", err)
	}
	if err := p.GrantResource(UaclDiagnosticsBenchmarksPublic, "nexus-engine", "tok_per_sec"); err != nil {
		t.Fatalf("GrantResource failed: %v", err)
	}
	if !p.IsResourceAllowed(UaclDiagnosticsBenchmarksPublic, "nexus-engine", "tok_per_sec") || p.IsResourceAllowed(UaclDiagnosticsBenchmarksPublic, "nexus-engine", "vram_dump") {
		t.Fatalf("fine-grained UACL resource selector failed")
	}
	if !p.IsAllowed(UaclModelArchTernary) || p.IsAllowed(UaclMasterAdminApply) {
		t.Fatalf("unexpected granular UACL state")
	}
	if err := p.Grant(UACLScope("not_a_real_scope")); err == nil {
		t.Fatalf("expected error on unknown UACL scope")
	}

	all := OptInAllWithWarning("gw-all")
	if len(all.Granted) != len(allUaclScopes) || len(all.Warnings) == 0 || !strings.Contains(all.Warnings[0], "NOT RECOMMENDED") {
		t.Fatalf("OptInAllWithWarning must enable all scopes and include NOT RECOMMENDED warning")
	}
}
