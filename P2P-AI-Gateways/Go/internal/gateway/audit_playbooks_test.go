package gateway

import "testing"

func TestBuildAuditPlaybookPlanPolyglotAndKernelIsolation(t *testing.T) {
	// Unauthorized requests fail closed.
	if _, err := BuildAuditPlaybookPlan("repo/app", []string{"Cargo.toml"}, false); err == nil {
		t.Fatal("expected unauthorized audit plan to fail closed")
	}

	polyglot, err := BuildAuditPlaybookPlan("org/polyglot-app", []string{
		"Cargo.toml", "go.mod", "package.json", "pyproject.toml", "CMakeLists.txt",
		"contracts/Vault.sol", "service/pom.xml", "win/App.csproj",
	}, true)
	if err != nil {
		t.Fatalf("polyglot plan failed: %v", err)
	}
	if polyglot.RequiresMicroVM || polyglot.AllowNetwork {
		t.Fatalf("unexpected flags on userspace polyglot plan: %+v", polyglot)
	}
	if len(polyglot.Stacks) != 8 || len(polyglot.Stages) < 10 {
		t.Fatalf("expected 8 stacks and >=10 stages, got stacks=%v stages=%d", polyglot.Stacks, len(polyglot.Stages))
	}

	kernel, err := BuildAuditPlaybookPlan("linux/ebpf-patch", []string{
		"net/ipv4/fix.patch", "bpf/filter.c", "Cargo.toml",
	}, true)
	if err != nil {
		t.Fatalf("kernel plan failed: %v", err)
	}
	if !kernel.RequiresMicroVM || kernel.AllowNetwork {
		t.Fatalf("expected RequiresMicroVM=true and AllowNetwork=false, got %+v", kernel)
	}
	for _, st := range kernel.Stages {
		if st.Backend != SandboxBackendQemuMicro || st.AllowNet {
			t.Fatalf("stage %s/%s violated microVM isolation: %+v", st.Stack, st.Tool, st)
		}
	}
}
