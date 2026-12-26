// audit_playbooks.go - AUDIT-SEC-01/02 & A10.5: Deterministic polyglot and Linux kernel/eBPF
// security audit playbook planner built on ProfileAuditTarget. Strictly defensive/read-only analysis
// descriptors; never executes tools, fetches exploits, or permits host-kernel mutation (CWE-78, CWE-250).
package gateway

import (
	"errors"
	"sort"
	"strings"
)

// AuditPlaybookStage describes one authorized, sandboxed static/fuzz/test verification step.
type AuditPlaybookStage struct {
	Stack       string   `json:"stack"`
	Tool        string   `json:"tool"`
	Mode        string   `json:"mode"` // sast | dependency | fuzz | kernel-vm-test
	Backend     string   `json:"backend"`
	AllowNet    bool     `json:"allow_network"`
	Args        []string `json:"args"`
	EmitsSARIF  bool     `json:"emits_sarif"`
	Destructive bool     `json:"destructive"`
}

// AuditPlaybookPlan binds detected stacks to required containment and authorized verification stages.
type AuditPlaybookPlan struct {
	Target          string               `json:"target"`
	Stacks          []string             `json:"stacks"`
	RequiresMicroVM bool                 `json:"requires_microvm"`
	AllowNetwork    bool                 `json:"allow_network"`
	Stages          []AuditPlaybookStage `json:"stages"`
}

var stackPlaybooks = map[string][]AuditPlaybookStage{
	"rust": {
		{Stack: "rust", Tool: "cargo-clippy", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{"clippy", "--all-targets", "--", "-D", "warnings"}, EmitsSARIF: true},
		{Stack: "rust", Tool: "cargo-audit", Mode: "dependency", Backend: SandboxBackendBubblewrap, Args: []string{"audit", "--deny", "warnings"}, EmitsSARIF: true},
	},
	"go": {
		{Stack: "go", Tool: "go-vet", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{"vet", "./..."}, EmitsSARIF: true},
		{Stack: "go", Tool: "gosec", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{"-fmt=sarif", "./..."}, EmitsSARIF: true},
	},
	"javascript": {
		{Stack: "javascript", Tool: "eslint-security", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{"--format", "json", "."}, EmitsSARIF: true},
		{Stack: "javascript", Tool: "npm-audit", Mode: "dependency", Backend: SandboxBackendBubblewrap, Args: []string{"audit", "--json"}, EmitsSARIF: true},
	},
	"python": {
		{Stack: "python", Tool: "bandit", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{"-f", "sarif", "-r", "."}, EmitsSARIF: true},
	},
	"c_cpp": {
		{Stack: "c_cpp", Tool: "cppcheck", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{"--enable=warning,security", "--xml", "."}, EmitsSARIF: true},
		{Stack: "c_cpp", Tool: "libfuzzer-dryrun", Mode: "fuzz", Backend: SandboxBackendPodman, Args: []string{"-max_total_time=30"}, EmitsSARIF: false},
	},
	"solidity": {
		{Stack: "solidity", Tool: "slither", Mode: "sast", Backend: SandboxBackendBubblewrap, Args: []string{".", "--sarif", "report.sarif"}, EmitsSARIF: true},
	},
	"jvm": {
		{Stack: "jvm", Tool: "spotbugs", Mode: "sast", Backend: SandboxBackendPodman, Args: []string{"-effort:max", "-xml"}, EmitsSARIF: true},
	},
	"dotnet": {
		{Stack: "dotnet", Tool: "dotnet-analyzers", Mode: "sast", Backend: SandboxBackendPodman, Args: []string{"build", "--no-restore", "/p:TreatWarningsAsErrors=true"}, EmitsSARIF: true},
	},
	"linux_kernel": {
		{Stack: "linux_kernel", Tool: "checkpatch-static", Mode: "sast", Backend: SandboxBackendQemuMicro, Args: []string{"--no-tree", "--strict"}, EmitsSARIF: false},
		{Stack: "linux_kernel", Tool: "qemu-kernel-boot-selftest", Mode: "kernel-vm-test", Backend: SandboxBackendQemuMicro, Args: []string{"-netdev", "none", "-no-reboot"}, EmitsSARIF: true, Destructive: true},
	},
}

// DetectExtendedAuditStacks augments ProfileAuditTarget with JVM, .NET, and eBPF detection.
func DetectExtendedAuditStacks(files []string) AuditTargetProfile {
	base := ProfileAuditTarget(files)
	seen := make(map[string]bool, len(base.Stacks)+4)
	for _, s := range base.Stacks {
		seen[s] = true
	}
	requiresVM := base.RequiresMicroVM
	for _, f := range files {
		l := strings.ToLower(strings.TrimSpace(f))
		switch {
		case strings.HasSuffix(l, "pom.xml") || strings.HasSuffix(l, "build.gradle") || strings.HasSuffix(l, ".java") || strings.HasSuffix(l, ".kt"):
			seen["jvm"] = true
		case strings.HasSuffix(l, ".csproj") || strings.HasSuffix(l, ".sln") || strings.HasSuffix(l, ".cs"):
			seen["dotnet"] = true
		case strings.Contains(l, "bpf") && strings.HasSuffix(l, ".c"):
			seen["linux_kernel"] = true
			requiresVM = true
		}
	}
	stacks := make([]string, 0, len(seen))
	for s := range seen {
		stacks = append(stacks, s)
	}
	sort.Strings(stacks)
	return AuditTargetProfile{Stacks: stacks, RequiresMicroVM: requiresVM}
}

// BuildAuditPlaybookPlan produces an authorized, offline-by-default verification plan for target files.
// Any linux_kernel/eBPF stack forces every stage onto SandboxBackendQemuMicro with AllowNet=false.
func BuildAuditPlaybookPlan(target string, files []string, authorized bool) (AuditPlaybookPlan, error) {
	if !authorized {
		return AuditPlaybookPlan{}, errors.New("explicit target authorization is required before planning an audit")
	}
	if err := validateAuditText("target", target, 256); err != nil {
		return AuditPlaybookPlan{}, err
	}
	if len(files) == 0 {
		return AuditPlaybookPlan{}, errors.New("at least one repository file path is required")
	}
	profile := DetectExtendedAuditStacks(files)
	stages := make([]AuditPlaybookStage, 0, len(profile.Stacks)*2)
	for _, stack := range profile.Stacks {
		for _, tmpl := range stackPlaybooks[stack] {
			st := tmpl
			if profile.RequiresMicroVM {
				st.Backend = SandboxBackendQemuMicro
				st.AllowNet = false
			}
			stages = append(stages, st)
		}
	}
	return AuditPlaybookPlan{
		Target:          target,
		Stacks:          profile.Stacks,
		RequiresMicroVM: profile.RequiresMicroVM,
		AllowNetwork:    false,
		Stages:          stages,
	}, nil
}
