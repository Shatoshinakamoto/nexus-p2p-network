package registry

import "testing"

func TestParsePlatformLeafValidation(t *testing.T) {
	p, err := ParsePlatform(map[string]any{
		"capabilities_version": float64(1),
		"os":                   map[string]any{"family": "linux", "distro": "debian", "version": "12", "arch": "amd64"},
		"mcp_toolkits":         []any{map[string]any{"name": "sec-scan", "version": "0.1.0"}},
		"toolchains": []any{
			map[string]any{"language": "go", "version": "1.24.0", "tools": []any{"gofmt", "go-vet"}},
		},
		"verification": "manifest", // must be ignored; always self_reported
	})
	if err != nil || p == nil {
		t.Fatalf("ParsePlatform valid failed: %v", err)
	}
	if p.Verification != VerificationLevel {
		t.Fatalf("expected self_reported, got %q", p.Verification)
	}
	if !p.HasToolkit("sec-scan") || p.MCPToolkit == nil || p.MCPToolkit.Name != "sec-scan" {
		t.Fatalf("toolkit alias mismatch: %+v", p)
	}
	if nilRec := (*PlatformCaps)(nil); nilRec.HasToolkit("sec-scan") {
		t.Fatalf("nil PlatformCaps must report false")
	}
	// Hostile/invalid inputs fail closed.
	for _, bad := range []map[string]any{
		{"capabilities_version": float64(2), "os": map[string]any{"family": "linux", "arch": "amd64"}},
		{"capabilities_version": float64(1), "os": map[string]any{"family": "solaris", "arch": "amd64"}},
		{"capabilities_version": float64(1), "os": map[string]any{"family": "linux", "arch": "amd64"}, "mcp_toolkits": []any{
			map[string]any{"name": "dup", "version": "1.0"},
			map[string]any{"name": "dup", "version": "1.0"},
		}},
	} {
		if _, err := ParsePlatform(bad); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
}
