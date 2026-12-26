package gateway

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSecScanDetectsRedactsSecretsSASTAndDeps(t *testing.T) {
	// Built at runtime so secret scanners do not flag a synthetic test fixture.
	fakeSecret := "ghp_" + strings.Repeat("1234567890abcdef", 2) + "1234"
	findings := scanTextContent("app.py", "api_key = \""+fakeSecret+"\"\nos.system(cmd)\n", true)
	raw, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), fakeSecret) {
		t.Fatalf("secret leaked in sec_scan findings: %s", string(raw))
	}
	gotRules := map[string]bool{}
	for _, f := range findings {
		gotRules[f.Rule] = true
	}
	for _, want := range []string{"SEC-KEY-003", "SEC-KEY-005", "SAST-EXEC-001"} {
		if !gotRules[want] {
			t.Fatalf("expected rule %s in %+v", want, findings)
		}
	}

	// Placeholder passwords are ignored to cut false positives.
	placeholder := scanTextContent("config.py", `password = "your_placeholder_value"`, true)
	for _, f := range placeholder {
		if f.Rule == "SEC-KEY-005" {
			t.Fatalf("placeholder should not trigger SEC-KEY-005: %+v", placeholder)
		}
	}

	// Dependency manifests: unpinned npm/pip and plain http:// URLs.
	npmFindings := scanTextContent("package.json", "{\n  \"dependencies\": {\n    \"foo\": \"latest\"\n  }\n}\n", true)
	if len(npmFindings) != 1 || npmFindings[0].Rule != "DEP-PIN-001" {
		t.Fatalf("expected DEP-PIN-001 for package.json, got %+v", npmFindings)
	}
	reqFindings := scanTextContent("requirements.txt", "requests>=2.0\nhttp://evil.example/pkg.whl\n", true)
	reqRules := map[string]bool{}
	for _, f := range reqFindings {
		reqRules[f.Rule] = true
	}
	if !reqRules["DEP-PIN-001"] || !reqRules["DEP-HTTP-001"] {
		t.Fatalf("expected DEP-PIN-001 and DEP-HTTP-001, got %+v", reqFindings)
	}

	// include_deps=false skips manifest dependency rules.
	noDeps := scanTextContent("package.json", "{\n  \"dependencies\": {\"foo\": \"*\"}\n}\n", false)
	if len(noDeps) != 0 {
		t.Fatalf("expected no dependency findings when include_deps=false, got %+v", noDeps)
	}

	// Lockfile hints.
	hints := secScanLockfileHints(map[string]bool{"package.json": true, "sub/Cargo.toml": true, "sub/Cargo.lock": true})
	if len(hints) != 1 || hints[0].Path != "package.json" || hints[0].Rule != "DEP-LOCK-001" {
		t.Fatalf("unexpected lockfile hints: %+v", hints)
	}
}

func TestSecScanRejectsInvalidArgumentsAndSkipsVendorDirs(t *testing.T) {
	if out, isErr, e := secScanTool(nil, &toolCall{args: Map{"bogus": 1}}); e != nil || !isErr || out["error"].(Map)["code"] != "invalid_argument" {
		t.Fatalf("expected invalid_argument tool error for unknown arg, got out=%+v isErr=%v e=%+v", out, isErr, e)
	}
	if out, isErr, e := secScanTool(nil, &toolCall{args: Map{"max_findings": float64(500)}}); e != nil || !isErr || out["error"].(Map)["code"] != "invalid_argument" {
		t.Fatalf("expected invalid_argument tool error for out-of-range max_findings, got out=%+v isErr=%v e=%+v", out, isErr, e)
	}
	files, _, _ := secScanSelectFiles([]any{
		Map{"path": "node_modules/a/index.js", "is_dir": false},
		Map{"path": "src/main.go", "is_dir": false},
		Map{"path": "../escape.go", "is_dir": false},
		Map{"path": "src", "is_dir": true},
	})
	if len(files) != 1 || files[0] != "src/main.go" {
		t.Fatalf("expected only src/main.go, got %v", files)
	}
}
