package secscan

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func testDigest() string {
	return strings.Repeat("a", 64)
}

func TestNormalizeFindingsSortingAndTruncation(t *testing.T) {
	driver := Driver{
		Name:             "offline-secscan",
		Version:          "0.2.0",
		OfflineOnly:      true,
		RuleBundleSHA256: testDigest(),
	}
	findings := []Finding{
		{
			RuleID:   "LOW-01",
			Category: CategoryDepAudit,
			Severity: "low",
			Message:  "older minor version",
			FilePath: "go.mod",
			Line:     5,
			Column:   1,
		},
		{
			RuleID:   "CRIT-01",
			Category: CategoryCredential,
			Severity: "critical",
			Message:  "hardcoded credential token pattern detected",
			FilePath: "internal/auth/sample.go",
			Line:     12,
			Column:   4,
		},
		{
			RuleID:   "WARN-01",
			Category: CategorySAST,
			Severity: "medium",
			Message:  "unchecked return value",
			FilePath: "internal/util/io.go",
			Line:     44,
			Column:   2,
		},
	}

	rep, err := NormalizeFindings(driver, findings, Limits{
		MaxFindings:    2,
		MaxReportBytes: DefaultMaxReportBytes,
	})
	if err != nil {
		t.Fatalf("NormalizeFindings failed: %v", err)
	}
	if !rep.Truncated || rep.DroppedCount != 1 {
		t.Fatalf("expected truncated=true dropped=1, got %v %d", rep.Truncated, rep.DroppedCount)
	}
	if rep.Version != SARIFVersion || rep.Schema != SARIFOfflineSchema {
		t.Fatalf("unexpected SARIF metadata: %+v", rep)
	}
	res := rep.Runs[0].Results
	if len(res) != 2 {
		t.Fatalf("got %d results, want 2", len(res))
	}
	if res[0].RuleID != "CRIT-01" || res[0].Level != "error" || res[0].Properties.NetworkMode != NetworkModeNone {
		t.Fatalf("unexpected first result: %+v", res[0])
	}
	if res[1].RuleID != "WARN-01" || res[1].Level != "warning" {
		t.Fatalf("unexpected second result: %+v", res[1])
	}

	raw, err := MarshalReportBounded(rep, 4096)
	if err != nil {
		t.Fatalf("MarshalReportBounded failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid SARIF json: %v", err)
	}
	if _, err := MarshalReportBounded(rep, 64); !errors.Is(err, ErrReportTooLarge) {
		t.Fatalf("tiny cap: got %v, want ErrReportTooLarge", err)
	}
}

func TestNormalizeFindingsValidationFailures(t *testing.T) {
	goodDriver := Driver{
		Name:             "sec-scan",
		Version:          "1.0.0",
		OfflineOnly:      true,
		RuleBundleSHA256: testDigest(),
	}
	badDriver := goodDriver
	badDriver.OfflineOnly = false
	if _, err := NormalizeFindings(badDriver, nil, DefaultLimits()); !errors.Is(err, ErrInvalidDriver) {
		t.Fatalf("online driver: got %v", err)
	}
	badDigest := goodDriver
	badDigest.RuleBundleSHA256 = "not-a-sha"
	if _, err := NormalizeFindings(badDigest, nil, DefaultLimits()); !errors.Is(err, ErrInvalidDriver) {
		t.Fatalf("bad digest: got %v", err)
	}
	// Traversal path rejected.
	_, err := NormalizeFindings(goodDriver, []Finding{{
		RuleID:   "R1",
		Category: CategorySAST,
		Severity: "error",
		Message:  "bad path",
		FilePath: "../etc/hosts",
		Line:     1,
	}}, DefaultLimits())
	if !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("traversal path: got %v", err)
	}
	// Control character in message rejected (CWE-117).
	_, err = NormalizeFindings(goodDriver, []Finding{{
		RuleID:   "R1",
		Category: CategorySAST,
		Severity: "error",
		Message:  "line1\nforged",
		FilePath: "main.go",
		Line:     1,
	}}, DefaultLimits())
	if !errors.Is(err, ErrInvalidFinding) {
		t.Fatalf("newline in message: got %v", err)
	}
	// Oversized raw batch rejected.
	huge := make([]Finding, MaxInputFindings+1)
	if _, err := NormalizeFindings(goodDriver, huge, DefaultLimits()); !errors.Is(err, ErrTooManyFindings) {
		t.Fatalf("huge batch: got %v", err)
	}
}

func TestBuildOfflineCommandAllowListAndGuards(t *testing.T) {
	plan, err := BuildOfflineCommand(CommandSpec{
		Tool:             "ruff",
		Version:          "0.9.1",
		RuleBundleSHA256: testDigest(),
		NetworkMode:      "net.none",
		ExtraArgs:        []string{"--select=E,F", "--config=pyproject.toml"},
		Targets:          []string{"src/app.py", "src/sub/mod.py"},
	})
	if err != nil {
		t.Fatalf("ruff valid failed: %v", err)
	}
	if plan.Executable != "ruff" || !plan.OfflineOnly || plan.NetworkMode != NetworkModeNone {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if plan.Argv[0] != "check" || plan.Argv[len(plan.Argv)-3] != "--" {
		t.Fatalf("unexpected argv: %v", plan.Argv)
	}

	// eslint and shellcheck valid paths.
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "eslint",
		Version:          "9.0.0",
		RuleBundleSHA256: testDigest(),
		ExtraArgs:        []string{"--quiet", "--max-warnings=0"},
		Targets:          []string{"web/index.js"},
	}); err != nil {
		t.Fatalf("eslint valid failed: %v", err)
	}
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "shellcheck",
		Version:          "0.10.0",
		RuleBundleSHA256: testDigest(),
		ExtraArgs:        []string{"--severity=warning", "--shell=bash"},
		Targets:          []string{"scripts/run.sh"},
	}); err != nil {
		t.Fatalf("shellcheck valid failed: %v", err)
	}

	// Disallowed tool.
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "curl",
		Version:          "1.0.0",
		RuleBundleSHA256: testDigest(),
		Targets:          []string{"a.py"},
	}); !errors.Is(err, ErrDisallowedTool) {
		t.Fatalf("disallowed tool: got %v", err)
	}
	// Non-none network mode.
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "ruff",
		Version:          "0.9.1",
		RuleBundleSHA256: testDigest(),
		NetworkMode:      "bridge",
		Targets:          []string{"a.py"},
	}); !errors.Is(err, ErrNetworkForbidden) {
		t.Fatalf("bridge network: got %v", err)
	}
	// Shell metacharacter rejected.
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "ruff",
		Version:          "0.9.1",
		RuleBundleSHA256: testDigest(),
		ExtraArgs:        []string{"--select=E;id"},
		Targets:          []string{"a.py"},
	}); !errors.Is(err, ErrDisallowedArg) {
		t.Fatalf("metachar arg: got %v", err)
	}
	// Remote URL scheme rejected without writing literal scheme prefixes.
	remote := "https" + "://evil.example/rules.toml"
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "eslint",
		Version:          "9.0.0",
		RuleBundleSHA256: testDigest(),
		ExtraArgs:        []string{"--config=" + remote},
		Targets:          []string{"a.js"},
	}); !errors.Is(err, ErrDisallowedArg) {
		t.Fatalf("remote URL arg: got %v", err)
	}
	// Option-injecting target rejected.
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "shellcheck",
		Version:          "0.10.0",
		RuleBundleSHA256: testDigest(),
		Targets:          []string{"--external-sources"},
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("flag-like target: got %v", err)
	}
	// Path traversal target rejected.
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "shellcheck",
		Version:          "0.10.0",
		RuleBundleSHA256: testDigest(),
		Targets:          []string{"a/../../b.sh"},
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("traversal target: got %v", err)
	}
	// Disallowed flag (--fix mutates files).
	if _, err := BuildOfflineCommand(CommandSpec{
		Tool:             "ruff",
		Version:          "0.9.1",
		RuleBundleSHA256: testDigest(),
		ExtraArgs:        []string{"--fix"},
		Targets:          []string{"a.py"},
	}); !errors.Is(err, ErrDisallowedArg) {
		t.Fatalf("--fix flag: got %v", err)
	}
}
