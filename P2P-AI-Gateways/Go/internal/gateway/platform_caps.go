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
)

const (
	platformVersion  = 1
	maxToolchains    = 32
	maxToolsPerChain = 16
	// maxMCPToolkits bounds the mcp_toolkits list (ADR-019, CWE-770).
	maxMCPToolkits    = 16
	maxReqLanguages   = 8
	maxReqTools       = 16
	maxVersionParts   = 4
	verificationLevel = "self_reported"
)

var (
	// SECURITY: allow-list patterns (CWE-20). Anchored; RE2 runs in linear time (CWE-1333).
	platLangRe    = regexp.MustCompile(`^[a-z][a-z0-9+#._-]{0,31}$`)
	platVersionRe = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$`)
	platWordRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	platTagRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	platDigestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platToolRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,31}$`)
	// A language constraint: name, then optionally an operator and a version ("python>=3.12").
	reqLangRe = regexp.MustCompile(`^([a-z][a-z0-9+#._-]{0,31})(?:(>=|<=|==|=|>|<)([0-9]{1,6}(?:\.[0-9]{1,6}){0,3}))?$`)
)

// PlatformOS is the operating system of the node's image.
type PlatformOS struct {
	Family  string `json:"family"`            // linux | windows | darwin | freebsd
	Distro  string `json:"distro,omitempty"`  // e.g. debian, ubuntu, rhel, alpine
	Version string `json:"version,omitempty"` // e.g. 12, 24.04, 9.5
	Arch    string `json:"arch"`              // amd64 | arm64 | ...
}

// PlatformImage names the container image the node says it runs.
type PlatformImage struct {
	Name   string `json:"name"`
	Tag    string `json:"tag,omitempty"`
	Digest string `json:"digest,omitempty"`
}

// Toolchain is one language runtime or compiler and the tools that come with it.
type Toolchain struct {
	Language string   `json:"language"`
	Runtime  string   `json:"runtime,omitempty"` // e.g. "node" for javascript
	Version  string   `json:"version"`
	Tools    []string `json:"tools,omitempty"`
}

// PlatformCaps is a validated capability record v1.
type PlatformCaps struct {
	Version      int            `json:"capabilities_version"`
	OS           PlatformOS     `json:"os"`
	Image        *PlatformImage `json:"image,omitempty"`
	NodeLanguage string         `json:"node_language,omitempty"`
	Toolchains   []Toolchain    `json:"toolchains"`
	MCPToolkit   *PlatformImage `json:"mcp_toolkit,omitempty"` // name + version (in Tag)
	// MCPToolkits lists every bundled toolkit (ADR-019; docs/files/mcp-toolkits.md), name + version
	// (in Tag). MCPToolkit is kept for older readers and is always one of them.
	MCPToolkits  []PlatformImage `json:"mcp_toolkits,omitempty"`
	Verification string          `json:"verification"`
}

var platOSFamilies = map[string]bool{"linux": true, "windows": true, "darwin": true, "freebsd": true}

// strField returns m[k] as a string when it is one and matches re ("" and ok=true when absent
// and optional). ok=false means the field is present but invalid, or required and missing.
func strField(m Map, k string, re *regexp.Regexp, required bool) (string, bool) {
	v, present := m[k]
	if !present || v == nil {
		return "", !required
	}
	s, isStr := v.(string)
	if !isStr || !re.MatchString(s) {
		return "", false
	}
	return s, true
}

// ParsePlatform validates a node's "platform" object.
//
// Parameters: v is the decoded JSON value (nil when the node sent none).
// Returns: (nil, nil) when v is nil; the validated record; or an error naming the first bad field.
//
// Security: unknown keys are ignored (forward compatibility), but every known key is checked
// against an allow-list and every collection is bounded (CWE-20, CWE-770). The result is always
// marked self_reported: a node cannot claim it was verified.
func ParsePlatform(v any) (*PlatformCaps, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(Map)
	if !ok {
		return nil, fmt.Errorf("platform must be an object")
	}
	if ver, _ := m["capabilities_version"].(float64); ver != platformVersion {
		return nil, fmt.Errorf("capabilities_version must be %d", platformVersion)
	}
	out := &PlatformCaps{Version: platformVersion, Verification: verificationLevel, Toolchains: []Toolchain{}}
	osm, ok := m["os"].(Map)
	if !ok {
		return nil, fmt.Errorf("os must be an object")
	}
	var good bool
	if out.OS.Family, good = strField(osm, "family", platWordRe, true); !good || !platOSFamilies[out.OS.Family] {
		return nil, fmt.Errorf("os.family is invalid")
	}
	if out.OS.Arch, good = strField(osm, "arch", platWordRe, true); !good {
		return nil, fmt.Errorf("os.arch is invalid")
	}
	if out.OS.Distro, good = strField(osm, "distro", platWordRe, false); !good {
		return nil, fmt.Errorf("os.distro is invalid")
	}
	if out.OS.Version, good = strField(osm, "version", platVersionRe, false); !good {
		return nil, fmt.Errorf("os.version is invalid")
	}
	if out.NodeLanguage, good = strField(m, "node_language", platLangRe, false); !good {
		return nil, fmt.Errorf("node_language is invalid")
	}
	if im, present := m["image"]; present && im != nil {
		imm, isMap := im.(Map)
		if !isMap {
			return nil, fmt.Errorf("image must be an object")
		}
		img := &PlatformImage{}
		if img.Name, good = strField(imm, "name", platTagRe, true); !good {
			return nil, fmt.Errorf("image.name is invalid")
		}
		if img.Tag, good = strField(imm, "tag", platTagRe, false); !good {
			return nil, fmt.Errorf("image.tag is invalid")
		}
		if img.Digest, good = strField(imm, "digest", platDigestRe, false); !good {
			return nil, fmt.Errorf("image.digest is invalid")
		}
		out.Image = img
	}
	if mt, present := m["mcp_toolkit"]; present && mt != nil {
		mtm, isMap := mt.(Map)
		if !isMap {
			return nil, fmt.Errorf("mcp_toolkit must be an object")
		}
		tk := &PlatformImage{}
		if tk.Name, good = strField(mtm, "name", platWordRe, true); !good {
			return nil, fmt.Errorf("mcp_toolkit.name is invalid")
		}
		if tk.Tag, good = strField(mtm, "version", platVersionRe, true); !good {
			return nil, fmt.Errorf("mcp_toolkit.version is invalid")
		}
		out.MCPToolkit = tk
	}
	if l, present := m["mcp_toolkits"]; present && l != nil {
		list, isList := l.([]any)
		// SECURITY: bounded list, allow-listed names and versions, no duplicates (CWE-20, CWE-770).
		if !isList || len(list) > maxMCPToolkits {
			return nil, fmt.Errorf("mcp_toolkits must be a list of at most %d", maxMCPToolkits)
		}
		seen := map[string]bool{}
		for i, x := range list {
			tm, isMap := x.(Map)
			if !isMap {
				return nil, fmt.Errorf("mcp_toolkits[%d] must be an object", i)
			}
			var tk PlatformImage
			if tk.Name, good = strField(tm, "name", platWordRe, true); !good {
				return nil, fmt.Errorf("mcp_toolkits[%d].name is invalid", i)
			}
			if tk.Tag, good = strField(tm, "version", platVersionRe, true); !good {
				return nil, fmt.Errorf("mcp_toolkits[%d].version is invalid", i)
			}
			if seen[tk.Name] {
				return nil, fmt.Errorf("mcp_toolkits[%d] repeats a name", i)
			}
			seen[tk.Name] = true
			out.MCPToolkits = append(out.MCPToolkits, tk)
		}
	}
	// Both spellings describe the same toolkits: a record with only the list gets the first entry
	// as mcp_toolkit for older readers, and a record with only mcp_toolkit gets a one-entry list.
	// A single toolkit that the list leaves out is added to it, so Meets checks one list.
	switch {
	case out.MCPToolkit == nil && len(out.MCPToolkits) > 0:
		first := out.MCPToolkits[0]
		out.MCPToolkit = &first
	case out.MCPToolkit != nil && !out.hasToolkit(out.MCPToolkit.Name):
		out.MCPToolkits = append(out.MCPToolkits, *out.MCPToolkit)
	}
	if tcs, present := m["toolchains"]; present && tcs != nil {
		l, isList := tcs.([]any)
		// SECURITY: bounded list (CWE-770).
		if !isList || len(l) > maxToolchains {
			return nil, fmt.Errorf("toolchains must be a list of at most %d", maxToolchains)
		}
		for i, x := range l {
			tm, isMap := x.(Map)
			if !isMap {
				return nil, fmt.Errorf("toolchains[%d] must be an object", i)
			}
			var tc Toolchain
			if tc.Language, good = strField(tm, "language", platLangRe, true); !good {
				return nil, fmt.Errorf("toolchains[%d].language is invalid", i)
			}
			if tc.Version, good = strField(tm, "version", platVersionRe, true); !good {
				return nil, fmt.Errorf("toolchains[%d].version is invalid", i)
			}
			if tc.Runtime, good = strField(tm, "runtime", platLangRe, false); !good {
				return nil, fmt.Errorf("toolchains[%d].runtime is invalid", i)
			}
			if tools, present := tm["tools"]; present && tools != nil {
				tl, isList := tools.([]any)
				if !isList || len(tl) > maxToolsPerChain {
					return nil, fmt.Errorf("toolchains[%d].tools must be a list of at most %d", i, maxToolsPerChain)
				}
				for _, t := range tl {
					s, isStr := t.(string)
					if !isStr || !platToolRe.MatchString(s) {
						return nil, fmt.Errorf("toolchains[%d].tools has an invalid entry", i)
					}
					tc.Tools = append(tc.Tools, s)
				}
			}
			out.Toolchains = append(out.Toolchains, tc)
		}
	}
	return out, nil
}

// hasToolkit reports whether the record lists the toolkit name (in mcp_toolkits, which after
// ParsePlatform also holds mcp_toolkit). A nil record lists nothing.
func (p *PlatformCaps) hasToolkit(name string) bool {
	if p == nil {
		return false
	}
	for _, tk := range p.MCPToolkits {
		if tk.Name == name {
			return true
		}
	}
	return false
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
	if r.Toolkit != "" && !p.hasToolkit(r.Toolkit) {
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
