package registry

// platform.go -- capability record v1 value types and strict parser (moved from package gateway by ADR-051 R-3,
// PRC-F-28a, 2026-12-25; no behaviour change; package gateway keeps forwarding aliases so every caller stays
// unchanged).
//
// Security controls:
//   - CWE-20 / OWASP ASVS V5.1.3: every string matches an anchored RE2 allow-list and every list is bounded.
//     An invalid record is dropped whole (fail closed).
//   - CWE-770: at most 32 toolchains x 16 tools per node, 16 MCP toolkits.
//   - CWE-1333 (ReDoS): anchored Go regexp (RE2, linear time).
//   - Honesty: ParsePlatform always stamps Verification = "self_reported"; a node cannot claim it was verified.
//
// Dependencies: Go standard library only.

import (
	"fmt"
	"regexp"
)

const (
	PlatformVersion   = 1
	MaxToolchains     = 32
	MaxToolsPerChain  = 16
	MaxMCPToolkits    = 16
	VerificationLevel = "self_reported"
)

var (
	// Anchored allow-list patterns (CWE-20, CWE-1333).
	PlatLangRe     = regexp.MustCompile(`^[a-z][a-z0-9+#._-]{0,31}$`)
	PlatVersionRe  = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$`)
	PlatWordRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	PlatTagRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	PlatDigestRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	PlatToolRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,31}$`)
	PlatOSFamilies = map[string]bool{"linux": true, "windows": true, "darwin": true, "freebsd": true}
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
	Version      int             `json:"capabilities_version"`
	OS           PlatformOS      `json:"os"`
	Image        *PlatformImage  `json:"image,omitempty"`
	NodeLanguage string          `json:"node_language,omitempty"`
	Toolchains   []Toolchain     `json:"toolchains"`
	MCPToolkit   *PlatformImage  `json:"mcp_toolkit,omitempty"`
	MCPToolkits  []PlatformImage `json:"mcp_toolkits,omitempty"`
	Verification string          `json:"verification"`
}

// HasToolkit reports whether the record lists the toolkit name (a nil record lists nothing).
func (p *PlatformCaps) HasToolkit(name string) bool {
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

func strField(m map[string]any, k string, re *regexp.Regexp, required bool) (string, bool) {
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
// Returns (nil, nil) when v is nil; the validated record; or an error naming the first bad field.
func ParsePlatform(v any) (*PlatformCaps, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("platform must be an object")
	}
	if ver, _ := m["capabilities_version"].(float64); ver != PlatformVersion {
		return nil, fmt.Errorf("capabilities_version must be %d", PlatformVersion)
	}
	out := &PlatformCaps{Version: PlatformVersion, Verification: VerificationLevel, Toolchains: []Toolchain{}}
	osm, ok := m["os"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("os must be an object")
	}
	var good bool
	if out.OS.Family, good = strField(osm, "family", PlatWordRe, true); !good || !PlatOSFamilies[out.OS.Family] {
		return nil, fmt.Errorf("os.family is invalid")
	}
	if out.OS.Arch, good = strField(osm, "arch", PlatWordRe, true); !good {
		return nil, fmt.Errorf("os.arch is invalid")
	}
	if out.OS.Distro, good = strField(osm, "distro", PlatWordRe, false); !good {
		return nil, fmt.Errorf("os.distro is invalid")
	}
	if out.OS.Version, good = strField(osm, "version", PlatVersionRe, false); !good {
		return nil, fmt.Errorf("os.version is invalid")
	}
	if out.NodeLanguage, good = strField(m, "node_language", PlatLangRe, false); !good {
		return nil, fmt.Errorf("node_language is invalid")
	}
	if im, present := m["image"]; present && im != nil {
		imm, isMap := im.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("image must be an object")
		}
		img := &PlatformImage{}
		if img.Name, good = strField(imm, "name", PlatTagRe, true); !good {
			return nil, fmt.Errorf("image.name is invalid")
		}
		if img.Tag, good = strField(imm, "tag", PlatTagRe, false); !good {
			return nil, fmt.Errorf("image.tag is invalid")
		}
		if img.Digest, good = strField(imm, "digest", PlatDigestRe, false); !good {
			return nil, fmt.Errorf("image.digest is invalid")
		}
		out.Image = img
	}
	if mt, present := m["mcp_toolkit"]; present && mt != nil {
		mtm, isMap := mt.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("mcp_toolkit must be an object")
		}
		tk := &PlatformImage{}
		if tk.Name, good = strField(mtm, "name", PlatWordRe, true); !good {
			return nil, fmt.Errorf("mcp_toolkit.name is invalid")
		}
		if tk.Tag, good = strField(mtm, "version", PlatVersionRe, true); !good {
			return nil, fmt.Errorf("mcp_toolkit.version is invalid")
		}
		out.MCPToolkit = tk
	}
	if l, present := m["mcp_toolkits"]; present && l != nil {
		list, isList := l.([]any)
		if !isList || len(list) > MaxMCPToolkits {
			return nil, fmt.Errorf("mcp_toolkits must be a list of at most %d", MaxMCPToolkits)
		}
		seen := map[string]bool{}
		for i, x := range list {
			tm, isMap := x.(map[string]any)
			if !isMap {
				return nil, fmt.Errorf("mcp_toolkits[%d] must be an object", i)
			}
			var tk PlatformImage
			if tk.Name, good = strField(tm, "name", PlatWordRe, true); !good {
				return nil, fmt.Errorf("mcp_toolkits[%d].name is invalid", i)
			}
			if tk.Tag, good = strField(tm, "version", PlatVersionRe, true); !good {
				return nil, fmt.Errorf("mcp_toolkits[%d].version is invalid", i)
			}
			if seen[tk.Name] {
				return nil, fmt.Errorf("mcp_toolkits[%d] repeats a name", i)
			}
			seen[tk.Name] = true
			out.MCPToolkits = append(out.MCPToolkits, tk)
		}
	}
	switch {
	case out.MCPToolkit == nil && len(out.MCPToolkits) > 0:
		first := out.MCPToolkits[0]
		out.MCPToolkit = &first
	case out.MCPToolkit != nil && !out.HasToolkit(out.MCPToolkit.Name):
		out.MCPToolkits = append(out.MCPToolkits, *out.MCPToolkit)
	}
	if tcs, present := m["toolchains"]; present && tcs != nil {
		l, isList := tcs.([]any)
		if !isList || len(l) > MaxToolchains {
			return nil, fmt.Errorf("toolchains must be a list of at most %d", MaxToolchains)
		}
		for i, x := range l {
			tm, isMap := x.(map[string]any)
			if !isMap {
				return nil, fmt.Errorf("toolchains[%d] must be an object", i)
			}
			var tc Toolchain
			if tc.Language, good = strField(tm, "language", PlatLangRe, true); !good {
				return nil, fmt.Errorf("toolchains[%d].language is invalid", i)
			}
			if tc.Version, good = strField(tm, "version", PlatVersionRe, true); !good {
				return nil, fmt.Errorf("toolchains[%d].version is invalid", i)
			}
			if tc.Runtime, good = strField(tm, "runtime", PlatLangRe, false); !good {
				return nil, fmt.Errorf("toolchains[%d].runtime is invalid", i)
			}
			if tools, present := tm["tools"]; present && tools != nil {
				tl, isList := tools.([]any)
				if !isList || len(tl) > MaxToolsPerChain {
					return nil, fmt.Errorf("toolchains[%d].tools must be a list of at most %d", i, MaxToolsPerChain)
				}
				for _, t := range tl {
					s, isStr := t.(string)
					if !isStr || !PlatToolRe.MatchString(s) {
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
