// =============================================================================
// File: P2P-AI-Gateways/Go/internal/secscan/secscan.go
// Purpose: Offline sec-scan toolkit contract normalizing static-analysis,
//          credential-leak, and dependency-audit findings into bounded
//          SARIF-shaped records, plus an argv-only ruff/eslint/shellcheck
//          command builder locked to net.none (tool-capability-plan.md:175).
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrInvalidDriver, ErrInvalidFinding, ErrTooManyFindings,
//            ErrReportTooLarge, ErrDisallowedTool, ErrNetworkForbidden,
//            ErrInvalidBundle, ErrDisallowedArg, ErrInvalidTarget
//   - provide: Category, Driver, Finding, Limits, DefaultLimits, SARIFReport,
//              NormalizeFindings, MarshalReportBounded, CommandSpec,
//              CommandPlan, BuildOfflineCommand
//
// Security:
//   - CWE-20 / CWE-22: rejects control chars, oversized fields, absolute paths,
//     drive letters, and parent-directory traversal in findings and targets.
//   - CWE-78 / CWE-88: argv-only builder for allow-listed ruff/eslint/shellcheck
//     rejects shell metacharacters, remote URL schemes, option-injecting targets,
//     and non-allow-listed flags. Never spawns a shell or subprocess.
//   - CWE-117: strips/rejects CR/LF/NUL control characters in emitted records.
//   - CWE-400: bounds input count, retained findings, field lengths, arg count,
//     target count, and serialized JSON report byte size.
//   - CWE-494 / CWE-918: requires OfflineOnly=true, pinned lowercase SHA-256
//     rule bundle digests, and net.none network isolation.
// =============================================================================

package secscan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
)

// Category classifies normalized offline security findings.
type Category string

const (
	// CategorySAST covers static-analysis findings.
	CategorySAST Category = "sast"
	// CategoryCredential covers offline credential-leak findings.
	CategoryCredential Category = "credential"
	// CategoryDepAudit covers offline dependency-audit findings.
	CategoryDepAudit Category = "dep_audit"
)

const (
	// SARIFVersion is the emitted SARIF schema version tag.
	SARIFVersion = "2.1.0"
	// SARIFOfflineSchema identifies the offline-only contract without remote URLs.
	SARIFOfflineSchema = "sarif-2.1.0-offline"
	// NetworkModeNone enforces network-isolated execution for tool commands.
	NetworkModeNone = "net.none"
	// DefaultMaxFindings caps retained SARIF results per report (CWE-400).
	DefaultMaxFindings = 500
	// MaxAllowedFindings is the hard ceiling on retained findings (CWE-400).
	MaxAllowedFindings = 2000
	// MaxInputFindings caps raw input slice size before sorting/truncation.
	MaxInputFindings = 10000
	// DefaultMaxReportBytes caps marshaled SARIF JSON output (512 KiB).
	DefaultMaxReportBytes = 512 << 10
	// MaxToolNameBytes bounds driver/tool names.
	MaxToolNameBytes = 64
	// MaxToolVersionBytes bounds driver/tool version strings.
	MaxToolVersionBytes = 64
	// MaxRuleIDBytes bounds rule identifiers.
	MaxRuleIDBytes = 128
	// MaxMessageBytes bounds finding messages.
	MaxMessageBytes = 512
	// MaxPathBytes bounds workspace-relative file paths.
	MaxPathBytes = 512
	// MaxLineOrCol bounds reported line and column coordinates.
	MaxLineOrCol = 10_000_000
	// MaxExtraArgs bounds extra allow-listed CLI arguments per tool plan.
	MaxExtraArgs = 24
	// MaxArgBytes bounds individual CLI argument strings.
	MaxArgBytes = 128
	// MaxTargets bounds target paths per command plan.
	MaxTargets = 64
)

var (
	// ErrInvalidDriver indicates missing name/version, online mode, or bad digest.
	ErrInvalidDriver = errors.New("secscan: invalid offline driver metadata")
	// ErrInvalidFinding indicates malformed category, severity, path, or bounds.
	ErrInvalidFinding = errors.New("secscan: invalid finding record")
	// ErrTooManyFindings indicates input slice exceeded MaxInputFindings.
	ErrTooManyFindings = errors.New("secscan: raw finding batch exceeds bound")
	// ErrReportTooLarge indicates serialized SARIF JSON exceeded MaxReportBytes.
	ErrReportTooLarge = errors.New("secscan: serialized SARIF report exceeds bound")
	// ErrDisallowedTool indicates a tool outside ruff/eslint/shellcheck.
	ErrDisallowedTool = errors.New("secscan: tool not in offline allow-list")
	// ErrNetworkForbidden indicates a network mode other than net.none.
	ErrNetworkForbidden = errors.New("secscan: network mode must be net.none")
	// ErrInvalidBundle indicates missing version or unpinned rule bundle digest.
	ErrInvalidBundle = errors.New("secscan: invalid offline rule bundle")
	// ErrDisallowedArg indicates metacharacters, remote URL, or disallowed flag.
	ErrDisallowedArg = errors.New("secscan: disallowed CLI argument")
	// ErrInvalidTarget indicates absolute, traversal, empty, or flag-like target path.
	ErrInvalidTarget = errors.New("secscan: invalid scan target path")
)

// Driver identifies the offline scanner producing a SARIF report.
type Driver struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	OfflineOnly      bool   `json:"offlineOnly"`
	RuleBundleSHA256 string `json:"ruleBundleSha256"`
}

// Finding is a normalized raw finding record submitted by a scanner.
type Finding struct {
	RuleID   string
	Category Category
	Severity string
	Message  string
	FilePath string
	Line     int
	Column   int
}

// Limits governs bounded SARIF normalization and JSON serialization.
type Limits struct {
	MaxFindings    int
	MaxReportBytes int
}

// DefaultLimits returns conservative defaults aligned with Corner 4 anti-bloat.
func DefaultLimits() Limits {
	return Limits{
		MaxFindings:    DefaultMaxFindings,
		MaxReportBytes: DefaultMaxReportBytes,
	}
}

// SARIFMessage holds a plain text diagnostic message.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFArtifactLocation holds a workspace-relative URI path.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion holds 1-based line and column offsets when available.
type SARIFRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// SARIFPhysicalLocation locates a finding within a workspace-relative file.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

// SARIFLocation wraps a physical location entry.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFProperties stores NEXUS category and deterministic dedup fingerprint.
type SARIFProperties struct {
	Category    Category `json:"category"`
	Fingerprint string   `json:"fingerprint"`
	NetworkMode string   `json:"networkMode"`
}

// SARIFResult represents one bounded SARIF 2.1.0 finding entry.
type SARIFResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    SARIFMessage    `json:"message"`
	Locations  []SARIFLocation `json:"locations"`
	Properties SARIFProperties `json:"properties"`
}

// SARIFTool wraps the offline driver metadata.
type SARIFTool struct {
	Driver Driver `json:"driver"`
}

// SARIFRun groups one tool run and its bounded, sorted results.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFReport is a bounded, offline-only SARIF-shaped envelope.
type SARIFReport struct {
	Schema       string     `json:"schema"`
	Version      string     `json:"version"`
	Runs         []SARIFRun `json:"runs"`
	Truncated    bool       `json:"truncated,omitempty"`
	DroppedCount int        `json:"droppedCount,omitempty"`
}

// CommandSpec describes an offline argv-only diagnostics invocation.
type CommandSpec struct {
	Tool             string
	Version          string
	RuleBundleSHA256 string
	NetworkMode      string
	Targets          []string
	ExtraArgs        []string
}

// CommandPlan holds the validated executable and argv slice without spawning it.
type CommandPlan struct {
	Executable       string
	Argv             []string
	NetworkMode      string
	OfflineOnly      bool
	RuleBundleSHA256 string
}

func isLowerSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func isSafeToken(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || hasControlChar(s) {
		return false
	}
	return !strings.ContainsAny(s, " \t\n\r;|&$`<>(){}[]!*?~\"'\\")
}

func normalizeSeverity(raw string) (string, int, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "error":
		return "error", 0, true
	case "medium", "warn", "warning":
		return "warning", 1, true
	case "low", "info", "note":
		return "note", 2, true
	default:
		return "", 9, false
	}
}

func validCategory(c Category) bool {
	return c == CategorySAST || c == CategoryCredential || c == CategoryDepAudit
}

func validateRelPath(p string) (string, error) {
	if p == "" || len(p) > MaxPathBytes || hasControlChar(p) {
		return "", fmt.Errorf("%w: empty, oversized, or control-char path", ErrInvalidTarget)
	}
	if strings.Contains(p, "://") || strings.Contains(p, "\\") {
		return "", fmt.Errorf("%w: URL or backslash path rejected", ErrInvalidTarget)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "-") {
		return "", fmt.Errorf("%w: absolute or option-like path rejected", ErrInvalidTarget)
	}
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return "", fmt.Errorf("%w: drive-letter path rejected", ErrInvalidTarget)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal rejected", ErrInvalidTarget)
		}
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: normalized path escapes workspace", ErrInvalidTarget)
	}
	return cleaned, nil
}

func validateDriver(d Driver) (Driver, error) {
	name := strings.TrimSpace(d.Name)
	version := strings.TrimSpace(d.Version)
	digest := strings.ToLower(strings.TrimSpace(d.RuleBundleSHA256))
	if !isSafeToken(name, MaxToolNameBytes) || !isSafeToken(version, MaxToolVersionBytes) {
		return Driver{}, fmt.Errorf("%w: invalid name or version", ErrInvalidDriver)
	}
	if !d.OfflineOnly {
		return Driver{}, fmt.Errorf("%w: driver must operate offline-only", ErrInvalidDriver)
	}
	if !isLowerSHA256(digest) {
		return Driver{}, fmt.Errorf("%w: ruleBundleSha256 must be 64 lowercase hex chars", ErrInvalidDriver)
	}
	return Driver{
		Name:             strings.ToLower(name),
		Version:          version,
		OfflineOnly:      true,
		RuleBundleSHA256: digest,
	}, nil
}

func fingerprint(tool string, f Finding, cleanPath, level string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d",
		tool, f.Category, level, f.RuleID, cleanPath, f.Line, f.Column)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

type rankedResult struct {
	rank int
	res  SARIFResult
}

// NormalizeFindings validates, sorts deterministically by severity then location,
// and bounds findings into a SARIF-shaped offline report.
func NormalizeFindings(driver Driver, findings []Finding, limits Limits) (SARIFReport, error) {
	cleanDriver, err := validateDriver(driver)
	if err != nil {
		return SARIFReport{}, err
	}
	if limits.MaxFindings <= 0 || limits.MaxFindings > MaxAllowedFindings {
		return SARIFReport{}, fmt.Errorf("%w: invalid MaxFindings bound", ErrInvalidFinding)
	}
	if limits.MaxReportBytes <= 0 || limits.MaxReportBytes > (4<<20) {
		return SARIFReport{}, fmt.Errorf("%w: invalid MaxReportBytes bound", ErrInvalidFinding)
	}
	if len(findings) > MaxInputFindings {
		return SARIFReport{}, fmt.Errorf("%w: %d > %d", ErrTooManyFindings, len(findings), MaxInputFindings)
	}

	ranked := make([]rankedResult, 0, len(findings))
	for i, f := range findings {
		ruleID := strings.TrimSpace(f.RuleID)
		if !isSafeToken(ruleID, MaxRuleIDBytes) {
			return SARIFReport{}, fmt.Errorf("%w: finding[%d] invalid ruleId", ErrInvalidFinding, i)
		}
		if !validCategory(f.Category) {
			return SARIFReport{}, fmt.Errorf("%w: finding[%d] invalid category %q", ErrInvalidFinding, i, f.Category)
		}
		level, rank, ok := normalizeSeverity(f.Severity)
		if !ok {
			return SARIFReport{}, fmt.Errorf("%w: finding[%d] invalid severity", ErrInvalidFinding, i)
		}
		msg := strings.TrimSpace(f.Message)
		if msg == "" || len(msg) > MaxMessageBytes || hasControlChar(msg) {
			return SARIFReport{}, fmt.Errorf("%w: finding[%d] invalid message", ErrInvalidFinding, i)
		}
		cleanPath, err := validateRelPath(f.FilePath)
		if err != nil {
			return SARIFReport{}, fmt.Errorf("%w: finding[%d]: %v", ErrInvalidFinding, i, err)
		}
		if f.Line < 0 || f.Column < 0 || f.Line > MaxLineOrCol || f.Column > MaxLineOrCol {
			return SARIFReport{}, fmt.Errorf("%w: finding[%d] coordinate out of bounds", ErrInvalidFinding, i)
		}
		loc := SARIFLocation{
			PhysicalLocation: SARIFPhysicalLocation{
				ArtifactLocation: SARIFArtifactLocation{URI: cleanPath},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &SARIFRegion{
				StartLine:   f.Line,
				StartColumn: f.Column,
			}
		}
		fp := fingerprint(cleanDriver.Name, Finding{
			RuleID:   ruleID,
			Category: f.Category,
			Line:     f.Line,
			Column:   f.Column,
		}, cleanPath, level)
		ranked = append(ranked, rankedResult{
			rank: rank,
			res: SARIFResult{
				RuleID:    ruleID,
				Level:     level,
				Message:   SARIFMessage{Text: msg},
				Locations: []SARIFLocation{loc},
				Properties: SARIFProperties{
					Category:    f.Category,
					Fingerprint: fp,
					NetworkMode: NetworkModeNone,
				},
			},
		})
	}

	sort.Slice(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.res.Properties.Category != b.res.Properties.Category {
			return a.res.Properties.Category < b.res.Properties.Category
		}
		ap := a.res.Locations[0].PhysicalLocation.ArtifactLocation.URI
		bp := b.res.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if ap != bp {
			return ap < bp
		}
		al, bl := 0, 0
		if a.res.Locations[0].PhysicalLocation.Region != nil {
			al = a.res.Locations[0].PhysicalLocation.Region.StartLine
		}
		if b.res.Locations[0].PhysicalLocation.Region != nil {
			bl = b.res.Locations[0].PhysicalLocation.Region.StartLine
		}
		if al != bl {
			return al < bl
		}
		if a.res.RuleID != b.res.RuleID {
			return a.res.RuleID < b.res.RuleID
		}
		return a.res.Properties.Fingerprint < b.res.Properties.Fingerprint
	})

	truncated := false
	dropped := 0
	if len(ranked) > limits.MaxFindings {
		truncated = true
		dropped = len(ranked) - limits.MaxFindings
		ranked = ranked[:limits.MaxFindings]
	}

	results := make([]SARIFResult, len(ranked))
	for i := range ranked {
		results[i] = ranked[i].res
	}

	return SARIFReport{
		Schema:  SARIFOfflineSchema,
		Version: SARIFVersion,
		Runs: []SARIFRun{
			{
				Tool:    SARIFTool{Driver: cleanDriver},
				Results: results,
			},
		},
		Truncated:    truncated,
		DroppedCount: dropped,
	}, nil
}

// MarshalReportBounded serializes report as JSON and fails closed if it exceeds maxBytes.
func MarshalReportBounded(report SARIFReport, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > (4<<20) {
		return nil, ErrReportTooLarge
	}
	data, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrReportTooLarge, len(data), maxBytes)
	}
	return data, nil
}

func checkShellSafeArg(arg string) error {
	if arg == "" || len(arg) > MaxArgBytes || hasControlChar(arg) {
		return fmt.Errorf("%w: empty, oversized, or control-char argument", ErrDisallowedArg)
	}
	if strings.ContainsAny(arg, ";|&$`<>(){}[]!*?~\"'\\") {
		return fmt.Errorf("%w: shell metacharacter rejected", ErrDisallowedArg)
	}
	if strings.Contains(arg, "://") {
		return fmt.Errorf("%w: remote URL scheme rejected", ErrDisallowedArg)
	}
	return nil
}

func validateToolFlag(tool, arg string) error {
	if err := checkShellSafeArg(arg); err != nil {
		return err
	}
	switch tool {
	case "ruff":
		if arg == "--no-cache" || arg == "--isolated" || arg == "--exit-zero" {
			return nil
		}
		for _, prefix := range []string{"--select=", "--ignore=", "--target-version=", "--config="} {
			if strings.HasPrefix(arg, prefix) {
				val := strings.TrimPrefix(arg, prefix)
				if val == "" {
					return fmt.Errorf("%w: empty flag value", ErrDisallowedArg)
				}
				if prefix == "--config=" {
					if _, err := validateRelPath(val); err != nil {
						return fmt.Errorf("%w: invalid config path", ErrDisallowedArg)
					}
				}
				return nil
			}
		}
	case "eslint":
		if arg == "--no-inline-config" || arg == "--quiet" {
			return nil
		}
		for _, prefix := range []string{"--config=", "--ext=", "--max-warnings="} {
			if strings.HasPrefix(arg, prefix) {
				val := strings.TrimPrefix(arg, prefix)
				if val == "" {
					return fmt.Errorf("%w: empty flag value", ErrDisallowedArg)
				}
				if prefix == "--config=" {
					if _, err := validateRelPath(val); err != nil {
						return fmt.Errorf("%w: invalid config path", ErrDisallowedArg)
					}
				}
				return nil
			}
		}
	case "shellcheck":
		if arg == "--external-sources=false" || arg == "--color=never" {
			return nil
		}
		if strings.HasPrefix(arg, "--severity=") {
			switch strings.TrimPrefix(arg, "--severity=") {
			case "error", "warning", "info", "style":
				return nil
			default:
				return fmt.Errorf("%w: invalid shellcheck severity", ErrDisallowedArg)
			}
		}
		if strings.HasPrefix(arg, "--shell=") {
			switch strings.TrimPrefix(arg, "--shell=") {
			case "sh", "bash", "dash", "ksh":
				return nil
			default:
				return fmt.Errorf("%w: invalid shell dialect", ErrDisallowedArg)
			}
		}
		if strings.HasPrefix(arg, "--exclude=") && len(arg) > len("--exclude=") {
			return nil
		}
	}
	return fmt.Errorf("%w: flag not allow-listed for %s", ErrDisallowedArg, tool)
}

// BuildOfflineCommand validates an offline diagnostics specification and returns
// an argv-only CommandPlan for ruff, eslint, or shellcheck locked to net.none.
// It never invokes a shell or spawns a process.
func BuildOfflineCommand(spec CommandSpec) (CommandPlan, error) {
	tool := strings.ToLower(strings.TrimSpace(spec.Tool))
	var baseArgs []string
	switch tool {
	case "ruff":
		baseArgs = []string{"check", "--output-format=json", "--no-cache", "--isolated"}
	case "eslint":
		baseArgs = []string{"--format=json", "--no-inline-config"}
	case "shellcheck":
		baseArgs = []string{"--format=json", "--color=never"}
	default:
		return CommandPlan{}, fmt.Errorf("%w: %q", ErrDisallowedTool, spec.Tool)
	}

	netMode := strings.TrimSpace(spec.NetworkMode)
	if netMode == "" {
		netMode = NetworkModeNone
	}
	if netMode != NetworkModeNone {
		return CommandPlan{}, fmt.Errorf("%w: got %q", ErrNetworkForbidden, netMode)
	}

	version := strings.TrimSpace(spec.Version)
	digest := strings.ToLower(strings.TrimSpace(spec.RuleBundleSHA256))
	if !isSafeToken(version, MaxToolVersionBytes) || !isLowerSHA256(digest) {
		return CommandPlan{}, fmt.Errorf("%w: version and 64-hex rule bundle digest required", ErrInvalidBundle)
	}

	if len(spec.ExtraArgs) > MaxExtraArgs {
		return CommandPlan{}, fmt.Errorf("%w: too many extra arguments", ErrDisallowedArg)
	}
	if len(spec.Targets) == 0 || len(spec.Targets) > MaxTargets {
		return CommandPlan{}, fmt.Errorf("%w: target count must be in 1..%d", ErrInvalidTarget, MaxTargets)
	}

	argv := make([]string, 0, len(baseArgs)+len(spec.ExtraArgs)+1+len(spec.Targets))
	argv = append(argv, baseArgs...)
	for _, arg := range spec.ExtraArgs {
		if err := validateToolFlag(tool, arg); err != nil {
			return CommandPlan{}, err
		}
		argv = append(argv, arg)
	}
	argv = append(argv, "--")
	for _, t := range spec.Targets {
		if err := checkShellSafeArg(t); err != nil {
			return CommandPlan{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
		}
		cleaned, err := validateRelPath(t)
		if err != nil {
			return CommandPlan{}, err
		}
		argv = append(argv, cleaned)
	}

	return CommandPlan{
		Executable:       tool,
		Argv:             argv,
		NetworkMode:      NetworkModeNone,
		OfflineOnly:      true,
		RuleBundleSHA256: digest,
	}, nil
}
