package gateway

// import_boundary_test.go -- ADR-051 R-3: the trust-line import rule for the gateway sub-packages.
//
// Purpose: R-3 splits package gateway along trust lines (registry, sched, attach, api, agent, federation, master).
// The split only protects anything if the arrows stay one way, so this test parses the imports of every package
// under internal/ and fails when a lower-trust package imports a higher-trust one.
// Inputs / trust boundaries: reads this repository's own Go source only (go/parser, ImportsOnly); no network.
// Security controls: least privilege by construction (NIST AC-6, SC-3 isolation of security functions; CWE-1057
// data access outside the intended layer): the public binary must not be able to reach master-only code
// (ADR-051 item 3), and api/attach (reachable by unauthenticated or lightly authenticated callers) must not reach
// federation or master internals.
// Dependencies: standard library only.

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const gatewayModule = "github.com/p2p-network-gpu/p2p-ai-gateway/internal/"

// forbiddenImports maps a sub-package to the sub-packages it must never import (directly). Leaves (sched, registry)
// may import nothing of the gateway at all; lower-trust packages may not import master or federation.
var forbiddenImports = map[string][]string{
	"sched":      {"*"},
	"registry":   {"master", "federation", "api", "attach", "agent", "sched", "accounts", "sharedindex", "syncfabric", "flow", "guardrail", "uploads", "contextpool", "backupcrypt"}, // may import only the leaf internal/licence (catalog licence gate); never a sibling R-3 package or any gateway-state package
	"federation": {"master", "api", "attach", "agent"},
	"master":     {"api", "attach", "agent"},
	"attach":     {"master", "federation", "api", "agent"},
	"api":        {"master", "federation", "agent"},
	"agent":      {"master", "federation", "api", "attach", "registry", "sched", "accounts", "sharedindex", "syncfabric", "flow", "guardrail", "uploads", "contextpool", "backupcrypt", "licence"}, // leaf slice: parses model-written tool arguments, so it imports nothing of the gateway
}

// subPackages are the R-3 targets; a directory that does not exist yet is simply skipped.
func TestImportBoundaries(t *testing.T) {
	for pkg, banned := range forbiddenImports {
		dir := filepath.Join("..", pkg)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue // tests may use fixtures; the shipped code is what matters
			}
			af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", f, err)
			}
			for _, imp := range af.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				if !strings.HasPrefix(path, gatewayModule) {
					continue
				}
				dep := strings.SplitN(strings.TrimPrefix(path, gatewayModule), "/", 2)[0]
				if dep == pkg {
					continue
				}
				for _, b := range banned {
					if b == "*" || b == dep {
						t.Errorf("%s imports %s: internal/%s may not import internal/%s (ADR-051 R-3 trust lines)", f, path, pkg, dep)
					}
				}
			}
		}
	}
}

// TestSubPackagesDoNotImportGateway stops the cycle that would undo the split: no sub-package may import package
// gateway itself (it would also make a cycle the compiler rejects, but the message here names the rule).
func TestSubPackagesDoNotImportGateway(t *testing.T) {
	for pkg := range forbiddenImports {
		files, _ := filepath.Glob(filepath.Join("..", pkg, "*.go"))
		for _, f := range files {
			af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", f, err)
			}
			for _, imp := range af.Imports {
				if path, _ := strconv.Unquote(imp.Path.Value); path == gatewayModule+"gateway" {
					t.Errorf("%s imports package gateway", f)
				}
			}
		}
	}
}
