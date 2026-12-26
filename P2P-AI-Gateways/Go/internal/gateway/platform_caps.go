package gateway

// platform_caps.go -- capability record v1 (docs/platform-roadmap.md section 3, phase 2).
//
// Purpose: a node may add a "platform" object to its capabilities message (NODE-SPEC section 3,
// step 3) that says which OS its image runs and which programming languages and toolchains it
// has. The gateway validates and keeps that record, lists it at GET /v1/peers/capabilities, and
// lets a chat request ask for peers that have certain toolchains with a "requirements" object.
//
// Inputs / trust boundaries:
//   - The platform record comes from a node over the attachment listener: untrusted, and only as
//     honest as the node. It is a ROUTING HINT, never a permission (roadmap section 3): nothing
//     in this file grants a node or a request more access.
//   - The requirements object comes from an API client in a chat request: untrusted.
//
// Security controls:
//   - CWE-20 / OWASP ASVS V5.1.3: every string is matched against a tight allow-list pattern and
//     every list and number is bounded. An invalid record is dropped whole (the node still serves
//     plain chat, it just matches no requirements), so a malformed field cannot half-apply.
//   - CWE-770: at most 32 toolchains x 16 tools per node, 8 language constraints per request.
//   - CWE-1333 (ReDoS): only anchored, linear Go regexp (RE2) patterns; Go's regexp has no
//     backtracking.
//   - CWE-79 / CWE-117: values are restricted to [A-Za-z0-9._+-] style characters, so a record
//     cannot carry HTML, control characters or log-forging newlines into dashboards or logs.
//   - Honesty (roadmap section 3): every record is reported as "self_reported" until signed
//     image manifests and probe jobs (phase 4) can raise it.
//
// Dependencies: Go standard library only.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/registry"
)

const (
	platformVersion   = registry.PlatformVersion
	maxToolchains     = registry.MaxToolchains
	maxToolsPerChain  = registry.MaxToolsPerChain
	maxMCPToolkits    = registry.MaxMCPToolkits
	maxReqLanguages   = 8
	maxReqTools       = 16
	maxVersionParts   = 4
	verificationLevel = registry.VerificationLevel
)

var (
	// Forwarding aliases to internal/registry (ADR-051 R-3, PRC-F-28a).
	platLangRe     = registry.PlatLangRe
	platVersionRe  = registry.PlatVersionRe
	platWordRe     = registry.PlatWordRe
	platTagRe      = registry.PlatTagRe
	platDigestRe   = registry.PlatDigestRe
	platToolRe     = registry.PlatToolRe
	platOSFamilies = registry.PlatOSFamilies
	// A language constraint: name, then optionally an operator and a version ("python>=3.12").
	reqLangRe = regexp.MustCompile(`^([a-z][a-z0-9+#._-]{0,31})(?:(>=|<=|==|=|>|<)([0-9]{1,6}(?:\.[0-9]{1,6}){0,3}))?$`)
)

// PlatformOS, PlatformImage, Toolchain and PlatformCaps forward to internal/registry (ADR-051 R-3, PRC-F-28a).
type (
	PlatformOS    = registry.PlatformOS
	PlatformImage = registry.PlatformImage
	Toolchain     = registry.Toolchain
	PlatformCaps  = registry.PlatformCaps
)

// ParsePlatform forwards to registry.ParsePlatform.
func ParsePlatform(v any) (*PlatformCaps, error) {
	return registry.ParsePlatform(v)
}

// langConstraint is one parsed "language[op version]" requirement.
type langConstraint struct {
	Name, Op string
	Version  []int
	raw      string
}

// Requirements is what a chat request asks of the peer that serves it.
type Requirements struct {
	Languages []langConstraint
	OS        string
	Distro    string
	Arch      string
	Tools     []string
	Toolkit   string
	// Verification is the lowest level the record must have: "probed" or "manifest"
	// ("self_reported" asks for nothing). Empty = no minimum.
	Verification string
	// MinScore (NBS-45, bench_hosts.go) is a minimum benchmark score measured on the peer's own hardware. It is not
	// part of the platform record: only chat routing checks it (Gateway.eligible), every other caller refuses it.
	MinScore *scoreFloor
}

// platformAsks reports whether r asks anything of the platform record (all of r but MinScore).
func (r *Requirements) platformAsks() bool {
	return len(r.Languages) > 0 || len(r.Tools) > 0 || r.OS != "" || r.Distro != "" || r.Arch != "" || r.Toolkit != "" ||
		r.Verification != "" || r.MinScore == nil
}

// withoutMinScore refuses min_score where it is not enforced. SECURITY: a floor is never ignored silently (CWE-636).
func (r *Requirements) withoutMinScore() *apiErr {
	if r != nil && r.MinScore != nil {
		return newErr(400, "requirements.min_score works with chat requests only", "invalid_request")
	}
	return nil
}

// parseVersion turns "3.12.1" into [3 12 1]. The pattern already guaranteed digits and dots.
func parseVersion(s string) []int {
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, _ := strconv.Atoi(p) // at most 6 digits: cannot overflow (CWE-190)
		out = append(out, n)
	}
	return out
}

// compareVersions compares a and b part by part; missing parts count as 0.
func compareVersions(a, b []int) int {
	for i := 0; i < maxVersionParts; i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// ParseRequirements validates the "requirements" object of a chat request.
//
// Shape: {"languages": ["python>=3.12", "node"], "os": "linux", "distro": "debian",
// "arch": "amd64", "tools": ["pytest"], "mcp_toolkit": "dev-core", "min_score": {"benchmark": "gsm8k", "min": 0.7}};
// every key is optional.
// Returns (nil, nil) when v is nil.
//
// Security: unknown keys are refused, so a typo ("language") fails loudly instead of silently
// routing to any peer; every value is allow-listed and bounded (CWE-20, CWE-770).
func ParseRequirements(v any) (*Requirements, *apiErr) {
	if v == nil {
		return nil, nil
	}
	bad := func(msg string) (*Requirements, *apiErr) {
		return nil, newErr(400, "invalid requirements: "+msg, "invalid_request")
	}
	m, ok := v.(Map)
	if !ok {
		return bad("must be an object")
	}
	r := &Requirements{}
	for k, val := range m {
		switch k {
		case "languages":
			l, isList := val.([]any)
			if !isList || len(l) > maxReqLanguages {
				return bad(fmt.Sprintf("languages must be a list of at most %d", maxReqLanguages))
			}
			for _, x := range l {
				s, isStr := x.(string)
				mm := reqLangRe.FindStringSubmatch(s)
				if !isStr || mm == nil {
					return bad("languages entries look like \"python>=3.12\"")
				}
				c := langConstraint{Name: mm[1], Op: mm[2], raw: s}
				if c.Op != "" {
					c.Version = parseVersion(mm[3])
				}
				r.Languages = append(r.Languages, c)
			}
		case "tools":
			l, isList := val.([]any)
			if !isList || len(l) > maxReqTools {
				return bad(fmt.Sprintf("tools must be a list of at most %d", maxReqTools))
			}
			for _, x := range l {
				s, isStr := x.(string)
				if !isStr || !platToolRe.MatchString(s) {
					return bad("tools has an invalid entry")
				}
				r.Tools = append(r.Tools, s)
			}
		case "verification":
			// SECURITY: allow-list of level names (CWE-20); the rank compare in Meets never sees free text.
			s, isStr := val.(string)
			if !isStr || verificationRank(s) < 0 {
				return bad("verification must be self_reported, probed or manifest")
			}
			r.Verification = s
		case "min_score":
			f, err := parseScoreFloor(val)
			if err != nil {
				return bad(err.Error()) // fixed texts, no request content (CWE-117)
			}
			r.MinScore = f
		case "os", "distro", "arch", "mcp_toolkit":
			s, isStr := val.(string)
			if !isStr || !platWordRe.MatchString(s) {
				return bad(k + " is invalid")
			}
			switch k {
			case "os":
				r.OS = s
			case "distro":
				r.Distro = s
			case "arch":
				r.Arch = s
			default:
				r.Toolkit = s
			}
		default:
			// SECURITY: strict schema (CWE-20): unknown keys are refused, not ignored.
			return bad("unknown key")
		}
	}
	return r, nil
}

// matchesLang reports whether toolchain t satisfies constraint c. A constraint names either the
// language ("javascript") or the runtime ("node").
func (c langConstraint) matches(t Toolchain) bool {
	if t.Language != c.Name && t.Runtime != c.Name {
		return false
	}
	if c.Op == "" {
		return true
	}
	cmp := compareVersions(parseVersion(t.Version), c.Version)
	switch c.Op {
	case ">=":
		return cmp >= 0
	case ">":
		return cmp > 0
	case "<=":
		return cmp <= 0
	case "<":
		return cmp < 0
	default: // "=" and "=="
		return cmp == 0
	}
}

// Meets reports whether a node with platform p satisfies r. A nil r is always met; a nil p
// (the node sent no valid record) meets only a nil r.
//
// Security: this decides routing only. A node that lies here gets work it cannot do and fails
// it, which the evidence of phase 3 makes visible; it gains no access (roadmap section 3).
func (r *Requirements) Meets(p *PlatformCaps) bool {
	if r == nil {
		return true
	}
	if p == nil {
		return !r.platformAsks() // only a minimum score, which is checked elsewhere
	}
	if (r.OS != "" && p.OS.Family != r.OS) || (r.Distro != "" && p.OS.Distro != r.Distro) ||
		(r.Arch != "" && p.OS.Arch != r.Arch) {
		return false
	}
	if r.Toolkit != "" && !p.HasToolkit(r.Toolkit) {
		return false
	}
	// A record is only as verified as the level it carries; the node's own record is always
	// self_reported, so a minimum above that matches runner records only.
	if r.Verification != "" && verificationRank(p.Verification) < verificationRank(r.Verification) {
		return false
	}
	for _, c := range r.Languages {
		found := false
		for _, t := range p.Toolchains {
			if c.matches(t) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for _, want := range r.Tools {
		found := false
		for _, t := range p.Toolchains {
			for _, have := range t.Tools {
				found = found || have == want
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Describe renders r for error messages and logs; every part was allow-listed (CWE-117).
func (r *Requirements) Describe() string {
	if r == nil {
		return ""
	}
	parts := []string{}
	for _, c := range r.Languages {
		parts = append(parts, c.raw)
	}
	parts = append(parts, r.Tools...)
	for _, kv := range [][2]string{{"os", r.OS}, {"distro", r.Distro}, {"arch", r.Arch}, {"mcp_toolkit", r.Toolkit}, {"verification", r.Verification}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+"="+kv[1])
		}
	}
	if r.MinScore != nil {
		parts = append(parts, "min_score="+r.MinScore.raw)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}
