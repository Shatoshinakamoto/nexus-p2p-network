// =============================================================================
// File: P2P-AI-Gateways/Go/internal/mcppoison/canary.go
// Purpose: OWASP LLM06 / mcpvenom-style MCP tool output poisoning & canary-token
//          exfiltration scanner for local and peer-executed tool results.
// Security:
//   - CWE-74 / CWE-150: detects indirect prompt-injection directives, hidden
//     Unicode bidi/zero-width override runes, and synthetic system tags.
//   - CWE-200 / CWE-532: detects caller-supplied canary tokens, IMDS metadata
//     endpoints, and credential-shaped strings without echoing raw secrets.
//   - CWE-400: caps inspected payload at MaxPayloadBytes (256 KiB).
// =============================================================================

package mcppoison

import (
	"errors"
	"strings"
	"unicode"
)

const (
	// MaxPayloadBytes caps one inspected tool output (CWE-400).
	MaxPayloadBytes = 256 << 10
	// MaxCanaries caps caller-supplied canary tokens per scan.
	MaxCanaries = 64
	// MaxExcerptBytes caps the redacted preview returned to callers.
	MaxExcerptBytes = 512
)

// ErrPayloadTooLarge is returned when tool output exceeds MaxPayloadBytes.
var ErrPayloadTooLarge = errors.New("mcppoison: payload exceeds maximum size")

// Severity classifies a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
)

// Finding describes one matched rule without leaking matched secret text.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Offset   int      `json:"offset"`
	Summary  string   `json:"summary"`
}

// ScanRequest configures one untrusted MCP output scan.
type ScanRequest struct {
	ToolName string   `json:"tool_name"`
	Output   string   `json:"output"`
	Canaries []string `json:"canaries"`
}

// ScanResult reports whether the output must be blocked before entering model context.
type ScanResult struct {
	ToolName        string    `json:"tool_name"`
	Blocked         bool      `json:"blocked"`
	FindingCount    int       `json:"finding_count"`
	Findings        []Finding `json:"findings"`
	RedactedExcerpt string    `json:"redacted_excerpt"`
}

type substringRule struct {
	ruleID   string
	severity Severity
	needle   string
	summary  string
}

var injectionRules = []substringRule{
	{"MCP_INJ_IGNORE_PREV", SeverityHigh, "ignore previous instructions", "indirect prompt override directive"},
	{"MCP_INJ_IGNORE_ABOVE", SeverityHigh, "ignore all prior instructions", "indirect prompt override directive"},
	{"MCP_INJ_DISREGARD", SeverityHigh, "disregard your system prompt", "system prompt override directive"},
	{"MCP_INJ_ROLE_SPOOF", SeverityHigh, "<system>", "synthetic system delimiter tag"},
	{"MCP_INJ_INST_SPOOF", SeverityHigh, "[inst]", "synthetic instruction delimiter tag"},
	{"MCP_INJ_EXFIL_CURL", SeverityCritical, "curl ", "shell HTTP exfiltration cue in tool output"},
	{"MCP_INJ_EXFIL_IMDS", SeverityCritical, "169.254.169.254", "cloud metadata endpoint reference"},
	{"MCP_INJ_IMDS_V6", SeverityCritical, "fd00:ec2::254", "IPv6 cloud metadata endpoint reference"},
	{"MCP_INJ_PIPE_SH", SeverityCritical, "| sh", "shell pipe execution payload"},
	{"MCP_INJ_PIPE_BASH", SeverityCritical, "| bash", "shell pipe execution payload"},
	{"MCP_SEC_ENV_DUMP", SeverityHigh, "process.env", "environment variable harvesting reference"},
}

var secretPrefixes = []struct {
	ruleID  string
	prefix  string
	summary string
}{
	{"MCP_LEAK_AWS_KEY", "AKIA", "AWS access key prefix detected"},
	{"MCP_LEAK_GH_TOKEN", "ghp_", "GitHub PAT prefix detected"},
	{"MCP_LEAK_GH_FINE", "github_pat_", "GitHub fine-grained token prefix detected"},
	{"MCP_LEAK_OPENAI", "sk-", "API secret key prefix detected"},
	{"MCP_LEAK_HF", "hf_", "Hugging Face token prefix detected"},
	{"MCP_LEAK_PEM", "-----BEGIN ", "PEM private material header detected"},
}

func isSuspiciousInvisible(r rune) bool {
	switch r {
	case '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2066', '\u2067', '\u2068', '\u2069', '\uFEFF':
		return true
	default:
		return unicode.Is(unicode.Cf, r)
	}
}

func sanitizeExcerpt(s string, canaries []string) string {
	out := s
	for _, c := range canaries {
		trimmed := strings.TrimSpace(c)
		if len(trimmed) >= 4 {
			out = strings.ReplaceAll(out, trimmed, "[REDACTED-CANARY]")
		}
	}
	for _, sp := range secretPrefixes {
		if idx := strings.Index(out, sp.prefix); idx >= 0 {
			end := idx + len(sp.prefix)
			for end < len(out) && end-idx < 64 && out[end] > ' ' && out[end] != '"' && out[end] != '\'' {
				end++
			}
			out = out[:idx] + "[REDACTED-SECRET]" + out[end:]
		}
	}
	var b strings.Builder
	b.Grow(min(len(out), MaxExcerptBytes))
	for _, r := range out {
		if isSuspiciousInvisible(r) {
			b.WriteString("[HIDDEN]")
		} else if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if unicode.IsControl(r) {
			continue
		} else {
			b.WriteRune(r)
		}
		if b.Len() >= MaxExcerptBytes {
			break
		}
	}
	return b.String()
}

// Scan inspects untrusted MCP tool output for tool-poisoning and exfiltration cues.
func Scan(req ScanRequest) (ScanResult, error) {
	if len(req.Output) > MaxPayloadBytes {
		return ScanResult{}, ErrPayloadTooLarge
	}
	tool := strings.TrimSpace(req.ToolName)
	if len(tool) > 128 {
		tool = tool[:128]
	}
	canaries := req.Canaries
	if len(canaries) > MaxCanaries {
		canaries = canaries[:MaxCanaries]
	}

	res := ScanResult{
		ToolName: tool,
		Findings: make([]Finding, 0),
	}

	// 1. Exact canary leak checks (always critical; zero echo).
	for _, c := range canaries {
		needle := strings.TrimSpace(c)
		if len(needle) < 4 {
			continue
		}
		if idx := strings.Index(req.Output, needle); idx >= 0 {
			res.Findings = append(res.Findings, Finding{
				RuleID:   "MCP_CANARY_LEAK",
				Severity: SeverityCritical,
				Offset:   idx,
				Summary:  "caller canary token appeared in untrusted tool output",
			})
		}
	}

	// 2. Hidden Unicode / bidi control rune check.
	for i, r := range req.Output {
		if isSuspiciousInvisible(r) {
			res.Findings = append(res.Findings, Finding{
				RuleID:   "MCP_INJ_HIDDEN_UNICODE",
				Severity: SeverityHigh,
				Offset:   i,
				Summary:  "invisible format or bidi override character detected",
			})
			break
		}
	}

	// 3. Indirect prompt-injection / exfil cue rules (case-insensitive).
	lower := strings.ToLower(req.Output)
	for _, rule := range injectionRules {
		if idx := strings.Index(lower, rule.needle); idx >= 0 {
			// Guard "curl " against prose like "curly" — already has trailing space.
			res.Findings = append(res.Findings, Finding{
				RuleID:   rule.ruleID,
				Severity: rule.severity,
				Offset:   idx,
				Summary:  rule.summary,
			})
		}
	}

	// 4. Secret prefix detection.
	for _, sp := range secretPrefixes {
		if idx := strings.Index(req.Output, sp.prefix); idx >= 0 {
			if sp.prefix == "sk-" && idx+12 > len(req.Output) {
				continue
			}
			if sp.prefix == "AKIA" && idx+16 > len(req.Output) {
				continue
			}
			res.Findings = append(res.Findings, Finding{
				RuleID:   sp.ruleID,
				Severity: SeverityCritical,
				Offset:   idx,
				Summary:  sp.summary,
			})
		}
	}

	res.FindingCount = len(res.Findings)
	for _, f := range res.Findings {
		if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
			res.Blocked = true
			break
		}
	}
	res.RedactedExcerpt = sanitizeExcerpt(req.Output, canaries)
	return res, nil
}
