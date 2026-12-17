package gateway

import "errors"

// UACLScope enumerates granular User Administration Control Level opt-in scopes
// for nodes and gateways communicating with the P2P-AI-Private Master Gateway.
type UACLScope string

const (
	UaclMcpToolkitRead              UACLScope = "mcp_toolkit_read"
	UaclMcpToolkitExec              UACLScope = "mcp_toolkit_exec"
	UaclSandboxExec                 UACLScope = "sandbox_exec"
	UaclSandboxFsRead               UACLScope = "sandbox_fs_read"
	UaclSandboxFsWrite              UACLScope = "sandbox_fs_write"
	UaclSandboxNetEgress            UACLScope = "sandbox_net_egress"
	UaclOutOfSandboxFsRead          UACLScope = "out_of_sandbox_fs_read"
	UaclOutOfSandboxFsWrite         UACLScope = "out_of_sandbox_fs_write"
	UaclOutOfSandboxProcessExec     UACLScope = "out_of_sandbox_process_exec"
	UaclModelInference              UACLScope = "model_inference"
	UaclModelWeightsMetadata        UACLScope = "model_weights_metadata"
	UaclModelArchTernary            UACLScope = "model_arch_ternary"
	UaclModelArchMamba              UACLScope = "model_arch_mamba"
	UaclModelArchMoe                UACLScope = "model_arch_moe"
	UaclModelArchDiffusion          UACLScope = "model_arch_diffusion"
	UaclModelArchOmni               UACLScope = "model_arch_omni"
	UaclDiagnosticsTelemetryPublic  UACLScope = "diagnostics_telemetry_public"
	UaclDiagnosticsBenchmarksPublic UACLScope = "diagnostics_benchmarks_public"
	UaclDiagnosticsDebugRedacted    UACLScope = "diagnostics_debug_redacted_public"
	UaclMasterAdminObserve          UACLScope = "master_admin_observe"
	UaclMasterAdminPropose          UACLScope = "master_admin_propose"
	UaclMasterAdminApply            UACLScope = "master_admin_apply"
)

const UaclOptInAllWarning = "WARNING (NOT RECOMMENDED): Opt-In All enables out-of-sandbox host access, sandbox network egress, and master_admin_apply. Prefer granular UACL opt-in toggles."

var allUaclScopes = []UACLScope{
	UaclMcpToolkitRead, UaclMcpToolkitExec,
	UaclSandboxExec, UaclSandboxFsRead, UaclSandboxFsWrite, UaclSandboxNetEgress,
	UaclOutOfSandboxFsRead, UaclOutOfSandboxFsWrite, UaclOutOfSandboxProcessExec,
	UaclModelInference, UaclModelWeightsMetadata,
	UaclModelArchTernary, UaclModelArchMamba, UaclModelArchMoe, UaclModelArchDiffusion, UaclModelArchOmni,
	UaclDiagnosticsTelemetryPublic, UaclDiagnosticsBenchmarksPublic, UaclDiagnosticsDebugRedacted,
	UaclMasterAdminObserve, UaclMasterAdminPropose, UaclMasterAdminApply,
}

type UACLPolicy struct {
	SubjectID   string
	Granted     map[UACLScope]bool
	FineGrained map[UACLScope]map[string]bool // scope -> "service:metric_or_feature" -> true
	Warnings    []string
}

func NewUACLPolicy(subjectID string) *UACLPolicy {
	return &UACLPolicy{
		SubjectID:   subjectID,
		Granted:     map[UACLScope]bool{},
		FineGrained: map[UACLScope]map[string]bool{},
	}
}

func (p *UACLPolicy) Grant(s UACLScope) error {
	for _, valid := range allUaclScopes {
		if valid == s {
			p.Granted[s] = true
			return nil
		}
	}
	return errors.New("unknown UACL scope")
}

// GrantResource enables a fine-grained per-service + per-metric/feature UACL rule.
func (p *UACLPolicy) GrantResource(s UACLScope, service string, metricOrFeature string) error {
	if err := p.Grant(s); err != nil {
		return err
	}
	if p.FineGrained[s] == nil {
		p.FineGrained[s] = map[string]bool{}
	}
	p.FineGrained[s][service+":"+metricOrFeature] = true
	return nil
}

func (p *UACLPolicy) IsAllowed(s UACLScope) bool {
	return p.Granted[s]
}

func (p *UACLPolicy) IsResourceAllowed(s UACLScope, service string, metricOrFeature string) bool {
	if !p.IsAllowed(s) {
		return false
	}
	rules := p.FineGrained[s]
	if len(rules) == 0 {
		return true
	}
	return rules[service+":"+metricOrFeature] || rules[service+":*"] || rules["*:"+metricOrFeature]
}

// OptInAllWithWarning enables every UACL scope while recording a mandatory NOT RECOMMENDED warning.
func OptInAllWithWarning(subjectID string) *UACLPolicy {
	p := NewUACLPolicy(subjectID)
	for _, s := range allUaclScopes {
		p.Granted[s] = true
	}
	p.Warnings = append(p.Warnings, UaclOptInAllWarning)
	return p
}
