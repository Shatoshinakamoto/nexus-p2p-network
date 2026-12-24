// sandbox_ecosphere.go - SBX-CLOUD-01..04 & AUDIT-SEC-01..03:
// Dynamic multi-language / Compose / Kernel-microVM sandbox templates, peer matching under
// ProviderHostBudget, authenticated capability-scoped webview preview proxy (no raw peer ports),
// and polyglot/kernel pentest target profiling + scoped PoC receipt verification.
// Security: deny-by-default SSRF/metadata/cross-tenant webview access (CWE-918, CWE-284, CWE-20).
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

const (
	SandboxKindLanguage      = "language-runtime"
	SandboxKindDockerCompose = "docker-compose"
	SandboxKindPodmanCompose = "podman-compose"
	SandboxKindKernelMicroVM = "kernel-microvm"
)

// SandboxTemplateSpec describes a user- or LLM-requested execution sandbox (SBX-CLOUD-01/02/04).
type SandboxTemplateSpec struct {
	TemplateID    string `json:"template_id"`
	Kind          string `json:"kind"` // language-runtime | docker-compose | podman-compose | kernel-microvm
	Runtime       string `json:"runtime"`
	AllowNetwork  bool   `json:"allow_network"`
	ExposeWebview bool   `json:"expose_webview"`
	WebviewPort   int    `json:"webview_port"`
	ReqRAMMB      int    `json:"req_ram_mb"`
	ReqVRAMMB     int    `json:"req_vram_mb"`
}

// Validate enforces safe bounds on sandbox requests.
func (s SandboxTemplateSpec) Validate() error {
	if strings.TrimSpace(s.TemplateID) == "" || strings.TrimSpace(s.Runtime) == "" {
		return errors.New("template_id and runtime are required")
	}
	switch s.Kind {
	case SandboxKindLanguage, SandboxKindDockerCompose, SandboxKindPodmanCompose, SandboxKindKernelMicroVM:
	default:
		return fmt.Errorf("invalid sandbox kind %q", s.Kind)
	}
	if s.ReqRAMMB < 128 || s.ReqRAMMB > 65536 {
		return errors.New("req_ram_mb must be in 128..65536")
	}
	if s.ExposeWebview && (s.WebviewPort < 1024 || s.WebviewPort > 65535) {
		return errors.New("webview_port must be in 1024..65535 (privileged host ports prohibited)")
	}
	if s.Kind == SandboxKindKernelMicroVM && s.AllowNetwork {
		return errors.New("kernel-microvm audit labs must keep allow_network=false")
	}
	return nil
}

// SandboxPeerCap describes a provider peer offering sandbox execution.
type SandboxPeerCap struct {
	PeerID         string
	SupportedKinds []string
	Budget         ProviderHostBudget
	ActiveThreads  int
	UsedRAMMB      int
	UsedVRAMMB     int
	Healthy        bool
}

// MatchSandboxPeer selects the first healthy peer supporting spec.Kind within ProviderHostBudget (SBX-CLOUD-02).
func MatchSandboxPeer(spec SandboxTemplateSpec, peers []SandboxPeerCap) (SandboxPeerCap, error) {
	if err := spec.Validate(); err != nil {
		return SandboxPeerCap{}, err
	}
	for _, p := range peers {
		if !p.Healthy {
			continue
		}
		supports := false
		for _, k := range p.SupportedKinds {
			if k == spec.Kind {
				supports = true
				break
			}
		}
		if !supports {
			continue
		}
		if p.Budget.CanAdmitSubthread(p.ActiveThreads, p.UsedRAMMB, p.UsedVRAMMB, spec.ReqRAMMB, spec.ReqVRAMMB) {
			return p, nil
		}
	}
	return SandboxPeerCap{}, errors.New("no healthy peer supports this sandbox template within host budget")
}

// WebviewPreviewRequest models an authenticated capability-scoped webview proxy request (SBX-CLOUD-03).
type WebviewPreviewRequest struct {
	TenantID        string
	SessionTenantID string
	CapabilityToken string
	TargetURL       string
}

// AuthorizeWebviewPreview enforces tenant match, capability token, and SSRF/metadata/host-port blocking.
func AuthorizeWebviewPreview(req WebviewPreviewRequest) error {
	if strings.TrimSpace(req.CapabilityToken) == "" {
		return errors.New("capability_token is required for webview preview")
	}
	if strings.TrimSpace(req.TenantID) == "" || req.TenantID != req.SessionTenantID {
		return errors.New("cross-tenant webview preview refused")
	}
	u, err := url.Parse(req.TargetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("invalid webview target URL")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return errors.New("raw localhost/host-port webview target refused")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return errors.New("loopback, private LAN, or cloud-metadata IP refused")
		}
	}
	return nil
}

// AuditTargetProfile identifies detected language/OS/kernel stacks and required containment (AUDIT-SEC-01/02).
type AuditTargetProfile struct {
	Stacks          []string `json:"stacks"`
	RequiresMicroVM bool     `json:"requires_microvm"`
}

// ProfileAuditTarget classifies repository manifest/patch filenames into audit stacks.
func ProfileAuditTarget(files []string) AuditTargetProfile {
	seen := make(map[string]bool)
	add := func(s string) { seen[s] = true }
	requiresVM := false

	for _, f := range files {
		l := strings.ToLower(strings.TrimSpace(f))
		switch {
		case strings.HasSuffix(l, "cargo.toml") || strings.HasSuffix(l, ".rs"):
			add("rust")
		case strings.HasSuffix(l, "go.mod") || strings.HasSuffix(l, ".go"):
			add("go")
		case strings.HasSuffix(l, "package.json") || strings.HasSuffix(l, ".ts") || strings.HasSuffix(l, ".js"):
			add("javascript")
		case strings.HasSuffix(l, "pyproject.toml") || strings.HasSuffix(l, "requirements.txt") || strings.HasSuffix(l, ".py"):
			add("python")
		case strings.HasSuffix(l, ".c") || strings.HasSuffix(l, ".cpp") || strings.HasSuffix(l, "cmakelists.txt"):
			add("c_cpp")
		case strings.HasSuffix(l, ".sol"):
			add("solidity")
		case strings.Contains(l, "kconfig") || strings.HasSuffix(l, ".patch") || strings.Contains(l, "linux/kernel") || strings.HasSuffix(l, ".ko"):
			add("linux_kernel")
			requiresVM = true
		}
	}
	stacks := make([]string, 0, len(seen))
	for k := range seen {
		stacks = append(stacks, k)
	}
	return AuditTargetProfile{Stacks: stacks, RequiresMicroVM: requiresVM}
}

// AuditReceipt records a verifiable, scope-checked pentest/audit artifact (AUDIT-SEC-03).
type AuditReceipt struct {
	Target       string `json:"target"`
	Payload      []byte `json:"payload"`
	DigestSHA256 string `json:"digest_sha256"`
}

// VerifyAuditReceipt ensures target is in scopeAllowList and payload matches DigestSHA256.
func VerifyAuditReceipt(scopeAllowList []string, rec AuditReceipt) error {
	allowed := false
	for _, s := range scopeAllowList {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(rec.Target)) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("out-of-scope audit target %q refused", rec.Target)
	}
	sum := sha256.Sum256(rec.Payload)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(rec.DigestSHA256)) {
		return errors.New("audit receipt sha256 digest mismatch")
	}
	return nil
}
