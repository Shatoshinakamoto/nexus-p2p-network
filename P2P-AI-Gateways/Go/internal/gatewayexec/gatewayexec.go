// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gatewayexec/gatewayexec.go
// Purpose: Policy and execution-spec validator for a separately sandboxed
//          gateway tool executor (R-023, CCR-6). Enforces net.none isolation,
//          capability dropping, read-only rootfs, argv-only shell refusal,
//          CPU/RAM/wall-time/PID/output caps, and per-tenant staging isolation.
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, path, strings, time)
//   - fails: ErrInvalidPolicy, ErrExecDisabled, ErrAccessDenied,
//            ErrInvalidTool, ErrInvalidSandbox, ErrShellRefused,
//            ErrInvalidArgv, ErrInvalidEnv, ErrResourceBoundExceeded,
//            ErrTenantIsolation
//   - provide: GateMode, ToolClass, ExecutorPolicy, DefaultExecutorPolicy,
//              ManifestEntry, StagingSpec, JobSpec, ValidationResult,
//              ValidateJobSpec, CheckTenantIsolation
//
// Security:
//   - CWE-20 / CWE-22: strict identifier, digest, image-pin, argv, env, and
//     canonical staging path validation (blocks traversal, absolute escapes,
//     and symlink mounts).
//   - CWE-78 / CWE-88: refuses shell invocation (UseShell=true) and known
//     shell interpreter executables in argv[0]; enforces fixed manifest argv.
//   - CWE-250 / CWE-693 / CWE-918 (CCR-6): requires net.none with loopback-only
//     namespace, no DNS/proxy, dropped capabilities with empty CapAdd,
//     no-new-privileges, read-only rootfs, non-root UID, and safe seccomp mode.
//   - CWE-400 / CWE-770: hard bounds on CPU, RAM, wall time, PID count,
//     argument payload size, output cap, argv length, and env map size.
//   - CWE-639: enforces per-tenant, per-key, per-run 0700 read-only staging
//     ownership and forbids cross-tenant reuse.
// =============================================================================

package gatewayexec

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// GateMode mirrors GATEWAY_EXEC_GATEWAY (default off, separate from GATEWAY_EXEC).
type GateMode string

const (
	GateOff   GateMode = "off"
	GateAdmin GateMode = "admin"
	GateAll   GateMode = "all"
)

// ToolClass classifies the privilege level of a pinned executor tool.
type ToolClass string

const (
	ClassReadOnly ToolClass = "read_only"
	ClassWrite    ToolClass = "write"
	ClassExec     ToolClass = "exec"
)

const (
	// NetworkModeNone is the CCR-6 mandatory no-network isolation mode.
	NetworkModeNone = "net.none"
	// SeccompDefault requires a standard seccomp filter (never unconfined).
	SeccompDefault = "default"

	// MaxIDBytes bounds tenant, run, key, job, and tool identifiers.
	MaxIDBytes = 128
	// MaxVersionBytes bounds tool version strings.
	MaxVersionBytes = 64
	// MaxImageRefBytes bounds pinned container image references.
	MaxImageRefBytes = 256
	// MaxPathBytes bounds staging mount paths.
	MaxPathBytes = 256
	// MaxArgvEntries caps fixed argv vector elements.
	MaxArgvEntries = 64
	// MaxArgBytes caps one argv element.
	MaxArgBytes = 4096
	// MaxEnvEntries caps environment variables passed into the unit.
	MaxEnvEntries = 32
	// MaxEnvKeyBytes caps environment variable names.
	MaxEnvKeyBytes = 64
	// MaxEnvValBytes caps environment variable values.
	MaxEnvValBytes = 1024

	// MaxArgPayloadBytes matches gateway tool argument cap (2 MiB).
	MaxArgPayloadBytes = 2 << 20
	// DefaultOutputCapBytes matches executor output proposal (256 KiB).
	DefaultOutputCapBytes = 256 << 10
	// MaxAllowedOutputCapBytes is the hard ceiling on executor output (256 KiB).
	MaxAllowedOutputCapBytes = 256 << 10
	// DefaultCPUMilli is the default CPU cap (1 vCPU).
	DefaultCPUMilli = 1000
	// MaxAllowedCPUMilli is the hard ceiling on CPU quota (4 vCPU).
	MaxAllowedCPUMilli = 4000
	// MinMemoryMiB is the lower bound on unit memory.
	MinMemoryMiB = 16
	// DefaultMemoryMiB matches the R-023 executor design cap (512 MiB).
	DefaultMemoryMiB = 512
	// MaxAllowedMemoryMiB is the hard ceiling on unit memory (4 GiB).
	MaxAllowedMemoryMiB = 4096
	// DefaultPIDsLimit matches the R-023 process-table cap.
	DefaultPIDsLimit = 128
	// MaxAllowedPIDsLimit is the hard ceiling on PIDs.
	MaxAllowedPIDsLimit = 512
	// MinWallTime is the minimum allowed job deadline.
	MinWallTime = 1 * time.Second
	// DefaultWallTime matches the R-023 design default (120 s).
	DefaultWallTime = 120 * time.Second
	// MaxAllowedWallTime matches the R-023 design max (300 s).
	MaxAllowedWallTime = 300 * time.Second
	// RequiredStagingDirMode is the mandatory owner-only staging directory mode.
	RequiredStagingDirMode uint32 = 0o700

	sha256HexLen = 64
)

var (
	// ErrInvalidPolicy indicates malformed executor policy bounds.
	ErrInvalidPolicy = errors.New("gatewayexec: invalid executor policy")
	// ErrExecDisabled indicates the executor gate mode is off.
	ErrExecDisabled = errors.New("gatewayexec: executor disabled (default off)")
	// ErrAccessDenied indicates caller role or MCP session may not run this class.
	ErrAccessDenied = errors.New("gatewayexec: access denied for tool class")
	// ErrInvalidTool indicates missing, unpinned, or mismatched manifest entry.
	ErrInvalidTool = errors.New("gatewayexec: invalid or unpinned tool")
	// ErrInvalidSandbox indicates CCR-6 isolation requirements were violated.
	ErrInvalidSandbox = errors.New("gatewayexec: sandbox isolation violation")
	// ErrShellRefused indicates shell invocation or shell binary in argv[0].
	ErrShellRefused = errors.New("gatewayexec: shell execution refused (argv-only)")
	// ErrInvalidArgv indicates malformed, oversized, or mismatched argv.
	ErrInvalidArgv = errors.New("gatewayexec: invalid argv")
	// ErrInvalidEnv indicates disallowed or oversized environment configuration.
	ErrInvalidEnv = errors.New("gatewayexec: invalid environment entry")
	// ErrResourceBoundExceeded indicates CPU, RAM, PID, wall-time, or byte cap breach.
	ErrResourceBoundExceeded = errors.New("gatewayexec: resource bound exceeded")
	// ErrTenantIsolation indicates cross-tenant or disallowed staging mount spec.
	ErrTenantIsolation = errors.New("gatewayexec: tenant isolation violation")
)

var shellExecutables = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ash": {},
	"ksh": {}, "csh": {}, "tcsh": {}, "fish": {},
	"cmd": {}, "cmd.exe": {},
	"powershell": {}, "powershell.exe": {}, "pwsh": {}, "pwsh.exe": {},
}

// ExecutorPolicy defines fail-closed limits for gateway tool execution specs.
type ExecutorPolicy struct {
	GateMode         GateMode
	RequireLandlock  bool
	MaxCPUMilli      int
	MaxMemoryMiB     int
	MaxPIDsLimit     int
	MaxWallTime      time.Duration
	MaxOutputBytes   int
	MaxArgPayload    int
	PinnedManifest   map[string]ManifestEntry
	AllowedImagePins map[string]struct{}
}

// DefaultExecutorPolicy returns the fail-closed default policy (GateOff).
func DefaultExecutorPolicy() ExecutorPolicy {
	return ExecutorPolicy{
		GateMode:        GateOff,
		RequireLandlock: true,
		MaxCPUMilli:     DefaultCPUMilli,
		MaxMemoryMiB:    DefaultMemoryMiB,
		MaxPIDsLimit:    DefaultPIDsLimit,
		MaxWallTime:     DefaultWallTime,
		MaxOutputBytes:  DefaultOutputCapBytes,
		MaxArgPayload:   MaxArgPayloadBytes,
	}
}

// ManifestEntry pins an allowed tool, its privilege class, digest, and fixed argv.
type ManifestEntry struct {
	ToolID         string
	Version        string
	Class          ToolClass
	ManifestDigest string
	FixedArgv      []string
}

// StagingSpec describes the optional per-tenant, per-run read-only staging mount.
type StagingSpec struct {
	Enabled      bool
	OwnerTenant  string
	OwnerKeyID   string
	OwnerRunID   string
	RelativePath string
	DirMode      uint32
	ReadOnly     bool
	Symlinked    bool
	DigestSHA256 string
}

// JobSpec describes one gateway-signed sandbox executor job request.
type JobSpec struct {
	JobID          string
	TenantID       string
	KeyID          string
	RunID          string
	CallerIsAdmin  bool
	FromMCP        bool
	ApprovalDigest string
	ToolID         string
	ToolVersion    string
	ToolClass      ToolClass
	ManifestDigest string
	ImageRef       string
	NetworkMode    string
	LoopbackOnly   bool
	AllowDNS       bool
	AllowProxy     bool
	CapDropAll     bool
	CapAdd         []string
	NoNewPrivs     bool
	ReadOnlyRootFS bool
	RunAsUID       int
	SeccompMode    string
	LandlockActive bool
	UseShell       bool
	Argv           []string
	Env            map[string]string
	ArgPayloadSize int
	CPUMilli       int
	MemoryMiB      int
	PIDsLimit      int
	WallTime       time.Duration
	OutputCapBytes int
	Staging        StagingSpec
}

// ValidationResult summarizes an admitted executor job spec.
type ValidationResult struct {
	JobID        string
	TenantID     string
	ToolID       string
	ToolClass    ToolClass
	NetworkMode  string
	StagingBound bool
}

// ValidateJobSpec enforces CCR-6 sandbox confinement, argv-only execution,
// manifest pinning, resource ceilings, and per-tenant staging isolation.
func ValidateJobSpec(policy ExecutorPolicy, spec JobSpec) (ValidationResult, error) {
	if err := validatePolicy(policy); err != nil {
		return ValidationResult{}, err
	}
	if policy.GateMode == GateOff {
		return ValidationResult{}, ErrExecDisabled
	}
	if !validID(spec.JobID) || !validID(spec.TenantID) || !validID(spec.KeyID) || !validID(spec.RunID) {
		return ValidationResult{}, ErrTenantIsolation
	}
	if err := checkAccess(policy.GateMode, spec); err != nil {
		return ValidationResult{}, err
	}
	if err := validateToolAndImage(policy, spec); err != nil {
		return ValidationResult{}, err
	}
	if err := validateSandbox(policy, spec); err != nil {
		return ValidationResult{}, err
	}
	if err := validateArgv(policy, spec); err != nil {
		return ValidationResult{}, err
	}
	if err := validateEnv(spec.Env); err != nil {
		return ValidationResult{}, err
	}
	if err := validateResources(policy, spec); err != nil {
		return ValidationResult{}, err
	}
	if err := CheckTenantIsolation(spec.TenantID, spec.KeyID, spec.RunID, spec.Staging); err != nil {
		return ValidationResult{}, err
	}

	return ValidationResult{
		JobID:        spec.JobID,
		TenantID:     spec.TenantID,
		ToolID:       spec.ToolID,
		ToolClass:    spec.ToolClass,
		NetworkMode:  spec.NetworkMode,
		StagingBound: spec.Staging.Enabled,
	}, nil
}

// CheckTenantIsolation verifies a staging mount belongs exclusively to the
// requesting tenant, key, and run, uses mode 0700, is read-only, has no symlink
// indirection, and carries a canonical relative path and SHA-256 digest.
func CheckTenantIsolation(tenantID, keyID, runID string, st StagingSpec) error {
	if !validID(tenantID) || !validID(keyID) || !validID(runID) {
		return ErrTenantIsolation
	}
	if !st.Enabled {
		return nil
	}
	if st.OwnerTenant != tenantID || st.OwnerKeyID != keyID || st.OwnerRunID != runID {
		return fmt.Errorf("%w: staging owner mismatch", ErrTenantIsolation)
	}
	if !st.ReadOnly {
		return fmt.Errorf("%w: staging mount must be read-only", ErrTenantIsolation)
	}
	if st.Symlinked {
		return fmt.Errorf("%w: symlinked staging mount refused", ErrTenantIsolation)
	}
	if st.DirMode != RequiredStagingDirMode {
		return fmt.Errorf("%w: staging dir mode must be 0700", ErrTenantIsolation)
	}
	if !validCanonicalRelPath(st.RelativePath) {
		return fmt.Errorf("%w: invalid staging path", ErrTenantIsolation)
	}
	if !validNonZeroHex64(st.DigestSHA256) {
		return fmt.Errorf("%w: invalid staging digest", ErrTenantIsolation)
	}
	return nil
}

func validatePolicy(p ExecutorPolicy) error {
	switch p.GateMode {
	case GateOff, GateAdmin, GateAll:
	default:
		return ErrInvalidPolicy
	}
	if p.MaxCPUMilli < 1 || p.MaxCPUMilli > MaxAllowedCPUMilli {
		return ErrInvalidPolicy
	}
	if p.MaxMemoryMiB < MinMemoryMiB || p.MaxMemoryMiB > MaxAllowedMemoryMiB {
		return ErrInvalidPolicy
	}
	if p.MaxPIDsLimit < 1 || p.MaxPIDsLimit > MaxAllowedPIDsLimit {
		return ErrInvalidPolicy
	}
	if p.MaxWallTime < MinWallTime || p.MaxWallTime > MaxAllowedWallTime {
		return ErrInvalidPolicy
	}
	if p.MaxOutputBytes < 1 || p.MaxOutputBytes > MaxAllowedOutputCapBytes {
		return ErrInvalidPolicy
	}
	if p.MaxArgPayload < 1 || p.MaxArgPayload > MaxArgPayloadBytes {
		return ErrInvalidPolicy
	}
	return nil
}

func checkAccess(mode GateMode, spec JobSpec) error {
	switch spec.ToolClass {
	case ClassReadOnly:
		if mode == GateAdmin && !spec.CallerIsAdmin {
			return ErrAccessDenied
		}
		return nil
	case ClassWrite, ClassExec:
		// SECURITY: MCP has no approval flow; block write/exec executor tools.
		if spec.FromMCP {
			return fmt.Errorf("%w: write/exec refused in MCP", ErrAccessDenied)
		}
		if mode == GateAdmin && !spec.CallerIsAdmin {
			return ErrAccessDenied
		}
		if !validNonZeroHex64(spec.ApprovalDigest) {
			return fmt.Errorf("%w: approval digest required", ErrAccessDenied)
		}
		return nil
	default:
		return ErrInvalidTool
	}
}

func validateToolAndImage(policy ExecutorPolicy, spec JobSpec) error {
	if !validID(spec.ToolID) || !validVersion(spec.ToolVersion) || !validNonZeroHex64(spec.ManifestDigest) {
		return ErrInvalidTool
	}
	if !validPinnedImageRef(spec.ImageRef) {
		return ErrInvalidTool
	}
	if len(policy.AllowedImagePins) > 0 {
		if _, ok := policy.AllowedImagePins[spec.ImageRef]; !ok {
			return fmt.Errorf("%w: image pin not allow-listed", ErrInvalidTool)
		}
	}
	if len(policy.PinnedManifest) == 0 {
		return fmt.Errorf("%w: empty pinned manifest", ErrInvalidTool)
	}
	entry, ok := policy.PinnedManifest[spec.ToolID]
	if !ok {
		return fmt.Errorf("%w: tool not in pinned manifest", ErrInvalidTool)
	}
	if entry.Version != spec.ToolVersion || entry.Class != spec.ToolClass || entry.ManifestDigest != spec.ManifestDigest {
		return fmt.Errorf("%w: manifest pin mismatch", ErrInvalidTool)
	}
	if len(entry.FixedArgv) == 0 || len(entry.FixedArgv) != len(spec.Argv) {
		return ErrInvalidArgv
	}
	for i := range entry.FixedArgv {
		if entry.FixedArgv[i] != spec.Argv[i] {
			return fmt.Errorf("%w: argv deviates from pinned manifest", ErrInvalidArgv)
		}
	}
	return nil
}

func validateSandbox(policy ExecutorPolicy, spec JobSpec) error {
	// SECURITY: CCR-6 mandates net.none with no DNS, proxy, or extra interfaces.
	if spec.NetworkMode != NetworkModeNone || !spec.LoopbackOnly || spec.AllowDNS || spec.AllowProxy {
		return fmt.Errorf("%w: net.none isolation required", ErrInvalidSandbox)
	}
	if !spec.CapDropAll || len(spec.CapAdd) > 0 {
		return fmt.Errorf("%w: capabilities must be dropped with empty cap_add", ErrInvalidSandbox)
	}
	if !spec.NoNewPrivs || !spec.ReadOnlyRootFS {
		return fmt.Errorf("%w: no-new-privileges and read-only rootfs required", ErrInvalidSandbox)
	}
	if spec.RunAsUID <= 0 {
		return fmt.Errorf("%w: non-root UID required", ErrInvalidSandbox)
	}
	if spec.SeccompMode != SeccompDefault {
		return fmt.Errorf("%w: seccomp must be default", ErrInvalidSandbox)
	}
	if policy.RequireLandlock && !spec.LandlockActive {
		return fmt.Errorf("%w: Landlock write confinement required", ErrInvalidSandbox)
	}
	return nil
}

func validateArgv(policy ExecutorPolicy, spec JobSpec) error {
	_ = policy
	// SECURITY: refuse shell execution and shell interpreter binaries (CWE-78).
	if spec.UseShell {
		return ErrShellRefused
	}
	if len(spec.Argv) == 0 || len(spec.Argv) > MaxArgvEntries {
		return ErrInvalidArgv
	}
	for i, arg := range spec.Argv {
		if arg == "" || len(arg) > MaxArgBytes {
			return ErrInvalidArgv
		}
		for j := 0; j < len(arg); j++ {
			if arg[j] < 0x20 || arg[j] == 0x7f {
				return ErrInvalidArgv
			}
		}
		if i == 0 {
			base := strings.ToLower(path.Base(strings.ReplaceAll(arg, "\\", "/")))
			if _, banned := shellExecutables[base]; banned {
				return ErrShellRefused
			}
		}
	}
	return nil
}

func validateEnv(env map[string]string) error {
	if len(env) > MaxEnvEntries {
		return ErrInvalidEnv
	}
	for k, v := range env {
		if k == "" || len(k) > MaxEnvKeyBytes || len(v) > MaxEnvValBytes {
			return ErrInvalidEnv
		}
		upper := strings.ToUpper(k)
		// Block dynamic linker injection and host environment overrides.
		if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") ||
			strings.HasPrefix(upper, "PYTHON") && strings.Contains(upper, "PATH") {
			return ErrInvalidEnv
		}
		if upper == "ENV" || upper == "BASH_ENV" || upper == "IFS" || upper == "PATH" {
			return ErrInvalidEnv
		}
		for i := 0; i < len(k); i++ {
			c := k[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return ErrInvalidEnv
			}
		}
		for i := 0; i < len(v); i++ {
			if v[i] == 0x00 || v[i] == '\n' || v[i] == '\r' {
				return ErrInvalidEnv
			}
		}
	}
	return nil
}

func validateResources(policy ExecutorPolicy, spec JobSpec) error {
	if spec.ArgPayloadSize < 0 || spec.ArgPayloadSize > policy.MaxArgPayload {
		return ErrResourceBoundExceeded
	}
	if spec.CPUMilli < 1 || spec.CPUMilli > policy.MaxCPUMilli {
		return ErrResourceBoundExceeded
	}
	if spec.MemoryMiB < MinMemoryMiB || spec.MemoryMiB > policy.MaxMemoryMiB {
		return ErrResourceBoundExceeded
	}
	if spec.PIDsLimit < 1 || spec.PIDsLimit > policy.MaxPIDsLimit {
		return ErrResourceBoundExceeded
	}
	if spec.WallTime < MinWallTime || spec.WallTime > policy.MaxWallTime {
		return ErrResourceBoundExceeded
	}
	if spec.OutputCapBytes < 1 || spec.OutputCapBytes > policy.MaxOutputBytes {
		return ErrResourceBoundExceeded
	}
	return nil
}

func validCanonicalRelPath(p string) bool {
	if p == "" || len(p) > MaxPathBytes {
		return false
	}
	if strings.Contains(p, "\\") || strings.HasPrefix(p, "/") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	segs := strings.Split(p, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return path.Clean(p) == p
}

func validPinnedImageRef(ref string) bool {
	if ref == "" || len(ref) > MaxImageRefBytes {
		return false
	}
	idx := strings.Index(ref, "@sha256:")
	if idx <= 0 {
		return false
	}
	repo := ref[:idx]
	digest := ref[idx+len("@sha256:"):]
	if !validNonZeroHex64(digest) {
		return false
	}
	for i := 0; i < len(repo); i++ {
		c := repo[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validVersion(s string) bool {
	if s == "" || len(s) > MaxVersionBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '+' {
			continue
		}
		return false
	}
	return true
}

func validID(s string) bool {
	if s == "" || len(s) > MaxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func validNonZeroHex64(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				allZero = false
			}
			continue
		}
		return false
	}
	return !allZero
}
