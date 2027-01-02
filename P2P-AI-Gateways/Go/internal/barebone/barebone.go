// =============================================================================
// File: P2P-AI-Gateways/Go/internal/barebone/barebone.go
// Purpose: Light desktop barebone runner and Codex sandbox C2/C4 contract
//          validator enforcing pinned installer SHA-256, net.none, CPU/RAM/disk
//          resource caps, and explicit opt-in Playwright isolation (NR-12;
//          docs/brainstorm/13-barebone-sandboxed-node.md).
//
// Capability contract:
//   - needs: Go standard library only (bytes, crypto/subtle, encoding/json,
//            errors, fmt, io, strings)
//   - fails: ErrInvalidPolicy, ErrMalformedRequest
//   - provide: ContractVersion, Backend*, Origin*, Surface*, Code*,
//              Policy, DefaultPolicy, ValidatePolicy, InstallerSpec,
//              ResourceCaps, PlaywrightSpec, Request, Decision,
//              BackendProbe, ValidateRequest, DecodeAndValidateRequest,
//              CheckBackendEligibility
//
// Security:
//   - CWE-20 / SI-10: strict JSON decoding with DisallowUnknownFields and
//     trailing-token rejection; closed allow-lists for backend, origin,
//     surface, and network mode.
//   - CWE-22 / CWE-73: absolute-path checks rejecting .. traversal, UNC,
//     Windows device paths, NUL bytes, and control characters.
//   - CWE-78: rejects shell/script wrapper extensions (.bat, .cmd, .ps1, .sh,
//     etc.) and code-loading environment variables (LD_*, DYLD_*, etc.).
//   - CWE-209 / CWE-532: decisions emit stable audit codes only and never
//     echo untrusted command lines, paths, env values, or installer strings.
//   - CWE-354 / CWE-494: constant-time pinned SHA-256 verification for
//     installers and C2/C4 sandbox helpers; HTTPS-only installer source URLs.
//   - CWE-400 / CWE-770: hard ceilings on request bytes, args, env, roots,
//     wall time, output bytes, CPU, RAM, and disk caps.
//   - NIST SC-7 / AC-6: mandatory net.none; refuses codex-restricted for
//     model-origin work; Playwright requires explicit opt-in, loopback-only,
//     and outer sandbox confinement when --no-sandbox is requested.
// =============================================================================

package barebone

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// ContractVersion matches winbox-codex contract version 1.
	ContractVersion = 1

	// NetworkModeNone is the sole permitted network mode inside the runner.
	NetworkModeNone = "net.none"

	// Backends supported by the barebone sandbox contract.
	BackendCodexElevated   = "codex-elevated"
	BackendCodexRestricted = "codex-restricted"
	BackendLinuxNative     = "linux-native"
	BackendContainer       = "container"

	// Request origins (ADR-036).
	OriginUser  = "user"
	OriginModel = "model"

	// Desktop/host integration surfaces (C2 and C4).
	SurfaceDesktopC2     = "desktop-c2"
	SurfaceTandemForgeC4 = "tandemforge-c4"

	// Stable refusal and success audit codes (never echo untrusted inputs).
	CodeOK                   = "ok"
	CodeBadVersion           = "bad_version"
	CodeInvalidBackend       = "invalid_backend"
	CodeInvalidOrigin        = "invalid_origin"
	CodeRestrictedModelBlock = "restricted_backend_model_denied"
	CodeInvalidCommand       = "invalid_command"
	CodeShellWrapperDenied   = "shell_wrapper_denied"
	CodeTooManyArgs          = "too_many_args"
	CodeArgTooLarge          = "arg_too_large"
	CodeInvalidArg           = "invalid_arg"
	CodeTooManyEnv           = "too_many_env"
	CodeInvalidEnvKey        = "invalid_env_key"
	CodeForbiddenEnvVar      = "forbidden_env_var"
	CodeInvalidEnvValue      = "invalid_env_value"
	CodeTooManyRoots         = "too_many_roots"
	CodeInvalidPath          = "invalid_path"
	CodeNetworkDenied        = "network_denied"
	CodeInstallerMissingPin  = "installer_missing_pin"
	CodeInstallerBadURL      = "installer_bad_url"
	CodeInstallerBadSHA256   = "installer_bad_sha256"
	CodeInstallerPinMismatch = "installer_pin_mismatch"
	CodeResourceCapInvalid   = "resource_cap_invalid"
	CodeResourceCapExceeded  = "resource_cap_exceeded"
	CodePlaywrightOptInReq   = "playwright_opt_in_required"
	CodePlaywrightUnsafe     = "playwright_unsafe_config"
	CodeSurfaceInvalid       = "surface_invalid"
	CodeHelperMissing        = "helper_missing"
	CodeHelperCheckFailed    = "helper_check_failed"
	CodeHelperSetupRequired  = "helper_setup_required"
	CodeHelperPinMismatch    = "helper_pin_mismatch"

	// Hard ceilings aligned with docs/brainstorm/13-barebone-sandboxed-node.md.
	MaxRequestBytes = 128 * 1024
	MaxArgs         = 256
	MaxArgBytes     = 32 * 1024
	MaxEnv          = 128
	MaxEnvKeyLen    = 64
	MaxEnvValBytes  = 4096
	MaxRoots        = 16
	MaxPathLen      = 512
	MaxWallSeconds  = 86400
	MaxOutputBytes  = 64 * 1024 * 1024
	MaxCPUCores     = 64
	MaxRAMMiB       = 65536
	MaxDiskMiB      = 102400
	MaxURLLen       = 512
	MaxNameLen      = 128
	sha256HexLen    = 64
)

var (
	// ErrInvalidPolicy is returned when Policy ceilings are invalid or exceed hard caps.
	ErrInvalidPolicy = errors.New("barebone: invalid policy")
	// ErrMalformedRequest is returned when raw JSON cannot be strictly decoded.
	ErrMalformedRequest = errors.New("barebone: malformed request")
)

var forbiddenEnvExact = map[string]struct{}{
	"LD_PRELOAD":            {},
	"LD_LIBRARY_PATH":       {},
	"LD_AUDIT":              {},
	"LD_DEBUG":              {},
	"DYLD_INSERT_LIBRARIES": {},
	"DYLD_LIBRARY_PATH":     {},
	"DYLD_FRAMEWORK_PATH":   {},
	"NODE_OPTIONS":          {},
	"PYTHONSTARTUP":         {},
	"PYTHONPATH":            {},
	"PYTHONHOME":            {},
	"RUBYOPT":               {},
	"PERL5OPT":              {},
	"CLASSPATH":             {},
	"BASH_ENV":              {},
	"ENV":                   {},
	"PROMPT_COMMAND":        {},
	"IFS":                   {},
	"COMSPEC":               {},
	"PATHEXT":               {},
	"GIT_SSH_COMMAND":       {},
	"CORECLR_PROFILER":      {},
	"DOTNET_STARTUP_HOOKS":  {},
}

var forbiddenCommandExts = []string{
	".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
	".js", ".jse", ".wsf", ".wsh", ".sh", ".bash",
	".zsh", ".fish", ".com", ".pif", ".hta",
}

// ResourceCaps limits CPU, memory, disk, runtime, and output volume.
type ResourceCaps struct {
	CPUCores    int   `json:"cpu_cores"`
	RAMMiB      int   `json:"ram_mib"`
	DiskMiB     int   `json:"disk_mib"`
	WallSeconds int   `json:"wall_s"`
	OutputBytes int64 `json:"output_bytes"`
}

// Policy defines the operator's hard upper bounds for barebone execution.
type Policy struct {
	MaxResources      ResourceCaps
	AllowPlaywright   bool
	RequireOuterBox   bool
	AllowUserRestrict bool
}

// DefaultPolicy returns a conservative light-desktop sandbox policy (Playwright off).
func DefaultPolicy() Policy {
	return Policy{
		MaxResources: ResourceCaps{
			CPUCores:    2,
			RAMMiB:      2048,
			DiskMiB:     4096,
			WallSeconds: 600,
			OutputBytes: 16 * 1024 * 1024,
		},
		AllowPlaywright:   false,
		RequireOuterBox:   true,
		AllowUserRestrict: true,
	}
}

// ValidatePolicy verifies policy ceilings do not exceed hard package maxima.
func ValidatePolicy(p Policy) error {
	return validateCapsBounds(p.MaxResources)
}

func validateCapsBounds(c ResourceCaps) error {
	if c.CPUCores < 1 || c.CPUCores > MaxCPUCores {
		return fmt.Errorf("%w: cpu_cores", ErrInvalidPolicy)
	}
	if c.RAMMiB < 64 || c.RAMMiB > MaxRAMMiB {
		return fmt.Errorf("%w: ram_mib", ErrInvalidPolicy)
	}
	if c.DiskMiB < 64 || c.DiskMiB > MaxDiskMiB {
		return fmt.Errorf("%w: disk_mib", ErrInvalidPolicy)
	}
	if c.WallSeconds < 1 || c.WallSeconds > MaxWallSeconds {
		return fmt.Errorf("%w: wall_s", ErrInvalidPolicy)
	}
	if c.OutputBytes < 1024 || c.OutputBytes > MaxOutputBytes {
		return fmt.Errorf("%w: output_bytes", ErrInvalidPolicy)
	}
	return nil
}

// InstallerSpec records an installer artifact and its pinned expected SHA-256.
type InstallerSpec struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	SourceURL      string `json:"source_url"`
	SHA256         string `json:"sha256"`
	ExpectedSHA256 string `json:"expected_sha256"`
}

// PlaywrightSpec gates headless browser tooling behind explicit opt-in and
// loopback-only outer-sandbox guarantees.
type PlaywrightSpec struct {
	Enabled       bool `json:"enabled"`
	OptIn         bool `json:"opt_in"`
	LoopbackOnly  bool `json:"loopback_only"`
	OuterSandbox  bool `json:"outer_sandbox"`
	NoSandboxFlag bool `json:"no_sandbox_flag"`
}

// Request models the cross-OS barebone sandbox contract (version 1).
type Request struct {
	Version       int               `json:"version"`
	Backend       string            `json:"backend"`
	Origin        string            `json:"origin"`
	Command       string            `json:"command"`
	Args          []string          `json:"args"`
	Env           map[string]string `json:"env"`
	WritableRoots []string          `json:"writable_roots"`
	ReadRoots     []string          `json:"read_roots"`
	DenyRead      []string          `json:"deny_read"`
	Network       bool              `json:"network"`
	NetworkMode   string            `json:"network_mode"`
	Installer     InstallerSpec     `json:"installer"`
	Resources     ResourceCaps      `json:"resources"`
	Playwright    PlaywrightSpec    `json:"playwright"`
}

// BackendProbe captures the result of inspecting a local C2/C4 sandbox helper.
type BackendProbe struct {
	Backend        string
	HelperPresent  bool
	CheckPassed    bool
	SetupComplete  bool
	HelperSHA256   string
	ExpectedSHA256 string
}

// Decision holds the fail-closed outcome using stable codes without echoing input.
type Decision struct {
	Allowed     bool
	Code        string
	Confinement string
	Reasons     []string
}

func deny(confinement string, reasons ...string) Decision {
	return Decision{
		Allowed:     false,
		Code:        reasons[0],
		Confinement: confinement,
		Reasons:     reasons,
	}
}

func validBackend(b string) bool {
	switch b {
	case BackendCodexElevated, BackendCodexRestricted, BackendLinuxNative, BackendContainer:
		return true
	default:
		return false
	}
}

func validOrigin(o string) bool {
	return o == OriginUser || o == OriginModel
}

func validSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return true
}

func hasControlOrNull(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validAbsolutePath(p string) bool {
	if len(p) == 0 || len(p) > MaxPathLen || hasControlOrNull(p) {
		return false
	}
	// Reject UNC (\\server\share or //server/share) and Windows device prefixes.
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return false
	}
	isPOSIXAbs := strings.HasPrefix(p, "/")
	isWinDriveAbs := len(p) >= 3 &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) &&
		p[1] == ':' && (p[2] == '\\' || p[2] == '/')
	if !isPOSIXAbs && !isWinDriveAbs {
		return false
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func isForbiddenCommandExt(cmd string) bool {
	lower := strings.ToLower(cmd)
	for _, ext := range forbiddenCommandExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func validEnvKey(k string) bool {
	if len(k) == 0 || len(k) > MaxEnvKeyLen {
		return false
	}
	for i := 0; i < len(k); i++ {
		b := k[i]
		isLetter := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
		isDigit := b >= '0' && b <= '9'
		if i == 0 && !(isLetter || b == '_') {
			return false
		}
		if !(isLetter || isDigit || b == '_') {
			return false
		}
	}
	return true
}

func isForbiddenEnvVar(k string) bool {
	upper := strings.ToUpper(k)
	if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") {
		return true
	}
	_, blocked := forbiddenEnvExact[upper]
	return blocked
}

func validHTTPSURL(raw string) bool {
	if len(raw) == 0 || len(raw) > MaxURLLen || hasControlOrNull(raw) {
		return false
	}
	if !strings.HasPrefix(raw, "https://") {
		return false
	}
	rest := strings.TrimPrefix(raw, "https://")
	if rest == "" || strings.ContainsAny(rest, " \t") {
		return false
	}
	host := rest
	if idx := strings.IndexByte(host, '/'); idx >= 0 {
		host = host[:idx]
	}
	if host == "" || strings.Contains(host, "@") {
		return false
	}
	return true
}

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > MaxNameLen || hasControlOrNull(s) {
		return false
	}
	return strings.TrimSpace(s) != ""
}

func checkRoots(roots []string, reasons *[]string) {
	if len(roots) > MaxRoots {
		*reasons = append(*reasons, CodeTooManyRoots)
		return
	}
	for _, r := range roots {
		if !validAbsolutePath(r) {
			*reasons = append(*reasons, CodeInvalidPath)
			return
		}
	}
}

// ValidateRequest checks req against policy and returns a fail-closed Decision
// carrying stable codes only.
func ValidateRequest(req Request, policy Policy) (Decision, error) {
	if err := ValidatePolicy(policy); err != nil {
		return Decision{}, err
	}

	confinement := ""
	if validBackend(req.Backend) {
		confinement = req.Backend
	}

	var reasons []string
	if req.Version != ContractVersion {
		reasons = append(reasons, CodeBadVersion)
	}
	if !validBackend(req.Backend) {
		reasons = append(reasons, CodeInvalidBackend)
	}
	if !validOrigin(req.Origin) {
		reasons = append(reasons, CodeInvalidOrigin)
	}
	if req.Backend == BackendCodexRestricted && (req.Origin == OriginModel || !policy.AllowUserRestrict) {
		reasons = append(reasons, CodeRestrictedModelBlock)
	}

	if !validAbsolutePath(req.Command) {
		reasons = append(reasons, CodeInvalidCommand)
	} else if isForbiddenCommandExt(req.Command) {
		reasons = append(reasons, CodeShellWrapperDenied)
	}

	if len(req.Args) > MaxArgs {
		reasons = append(reasons, CodeTooManyArgs)
	} else {
		for _, a := range req.Args {
			if len(a) > MaxArgBytes {
				reasons = append(reasons, CodeArgTooLarge)
				break
			}
			if strings.IndexByte(a, 0) >= 0 {
				reasons = append(reasons, CodeInvalidArg)
				break
			}
		}
	}

	if len(req.Env) > MaxEnv {
		reasons = append(reasons, CodeTooManyEnv)
	} else {
		for k, v := range req.Env {
			if !validEnvKey(k) {
				reasons = append(reasons, CodeInvalidEnvKey)
				break
			}
			if isForbiddenEnvVar(k) {
				reasons = append(reasons, CodeForbiddenEnvVar)
				break
			}
			if len(v) > MaxEnvValBytes || strings.IndexByte(v, 0) >= 0 {
				reasons = append(reasons, CodeInvalidEnvValue)
				break
			}
		}
	}

	checkRoots(req.WritableRoots, &reasons)
	checkRoots(req.ReadRoots, &reasons)
	checkRoots(req.DenyRead, &reasons)

	if req.Network || (req.NetworkMode != "" && req.NetworkMode != NetworkModeNone) {
		reasons = append(reasons, CodeNetworkDenied)
	}

	if !validLabel(req.Installer.Name) || !validLabel(req.Installer.Version) {
		reasons = append(reasons, CodeInstallerMissingPin)
	}
	if !validHTTPSURL(req.Installer.SourceURL) {
		reasons = append(reasons, CodeInstallerBadURL)
	}
	if req.Installer.ExpectedSHA256 == "" {
		reasons = append(reasons, CodeInstallerMissingPin)
	} else if !validSHA256Hex(req.Installer.ExpectedSHA256) || !validSHA256Hex(req.Installer.SHA256) {
		reasons = append(reasons, CodeInstallerBadSHA256)
	} else {
		got := strings.ToLower(req.Installer.SHA256)
		want := strings.ToLower(req.Installer.ExpectedSHA256)
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			reasons = append(reasons, CodeInstallerPinMismatch)
		}
	}

	if err := validateCapsBounds(req.Resources); err != nil {
		reasons = append(reasons, CodeResourceCapInvalid)
	} else if req.Resources.CPUCores > policy.MaxResources.CPUCores ||
		req.Resources.RAMMiB > policy.MaxResources.RAMMiB ||
		req.Resources.DiskMiB > policy.MaxResources.DiskMiB ||
		req.Resources.WallSeconds > policy.MaxResources.WallSeconds ||
		req.Resources.OutputBytes > policy.MaxResources.OutputBytes {
		reasons = append(reasons, CodeResourceCapExceeded)
	}

	if req.Playwright.Enabled {
		if !policy.AllowPlaywright || !req.Playwright.OptIn {
			reasons = append(reasons, CodePlaywrightOptInReq)
		}
		if !req.Playwright.LoopbackOnly {
			reasons = append(reasons, CodePlaywrightUnsafe)
		}
		if req.Playwright.NoSandboxFlag && (!req.Playwright.OuterSandbox || !policy.RequireOuterBox) {
			reasons = append(reasons, CodePlaywrightUnsafe)
		}
		if req.Network {
			reasons = append(reasons, CodePlaywrightUnsafe)
		}
	} else if req.Playwright.NoSandboxFlag {
		reasons = append(reasons, CodePlaywrightUnsafe)
	}

	if len(reasons) > 0 {
		return deny(confinement, reasons...), nil
	}
	return Decision{
		Allowed:     true,
		Code:        CodeOK,
		Confinement: confinement,
	}, nil
}

// DecodeAndValidateRequest strictly decodes raw JSON (rejecting unknown fields
// and trailing data) and validates the resulting Request against policy.
func DecodeAndValidateRequest(raw []byte, policy Policy) (Decision, error) {
	if err := ValidatePolicy(policy); err != nil {
		return Decision{}, err
	}
	if len(raw) == 0 || len(raw) > MaxRequestBytes {
		return Decision{}, ErrMalformedRequest
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Decision{}, ErrMalformedRequest
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Decision{}, ErrMalformedRequest
	}
	return ValidateRequest(req, policy)
}

// CheckBackendEligibility evaluates whether a probed local sandbox helper is
// ready to advertise on desktop-c2 or tandemforge-c4 surfaces.
func CheckBackendEligibility(surface string, probe BackendProbe) Decision {
	if surface != SurfaceDesktopC2 && surface != SurfaceTandemForgeC4 {
		return deny("", CodeSurfaceInvalid)
	}
	confinement := ""
	if validBackend(probe.Backend) {
		confinement = probe.Backend
	} else {
		return deny("", CodeInvalidBackend)
	}
	if !probe.HelperPresent {
		return deny(confinement, CodeHelperMissing)
	}
	if !probe.CheckPassed {
		return deny(confinement, CodeHelperCheckFailed)
	}
	if !probe.SetupComplete {
		return deny(confinement, CodeHelperSetupRequired)
	}
	if !validSHA256Hex(probe.ExpectedSHA256) || !validSHA256Hex(probe.HelperSHA256) {
		return deny(confinement, CodeInstallerBadSHA256)
	}
	got := strings.ToLower(probe.HelperSHA256)
	want := strings.ToLower(probe.ExpectedSHA256)
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return deny(confinement, CodeHelperPinMismatch)
	}
	return Decision{
		Allowed:     true,
		Code:        CodeOK,
		Confinement: confinement,
	}
}
