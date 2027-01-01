package gitcommitguard

import (
	"errors"
	"testing"
)

func baseRequest() CommitRequest {
	return CommitRequest{
		RepoRootLabel: "nexus-local",
		Branch:        "feat/local-commit-guard",
		AuthorName:    "Alice Dev",
		AuthorEmail:   "alice@example.org",
		Subject:       "feat: add validated local commit plan",
		Body:          "Implements guarded local staging.\n\nSigned-off-by: Alice Dev <alice@example.org>",
		Files: []FileChange{
			{Path: "src/b.go", DiffBytes: 1200},
			{Path: "src/a.go", DiffBytes: 800},
		},
	}
}

func TestValidateAndPlan_HappyPathAndDeterminism(t *testing.T) {
	pol := DefaultPolicy()
	pol.AllowedBranchPrefixes = []string{"feat/", "fix/"}
	req1 := baseRequest()
	req2 := baseRequest()
	req2.Files = []FileChange{req1.Files[1], req1.Files[0]}

	p1, err := ValidateAndPlan(req1, pol)
	if err != nil {
		t.Fatalf("ValidateAndPlan(req1) failed: %v", err)
	}
	p2, err := ValidateAndPlan(req2, pol)
	if err != nil {
		t.Fatalf("ValidateAndPlan(req2) failed: %v", err)
	}
	if p1.PlanDigest != p2.PlanDigest {
		t.Fatalf("plan digest not order-invariant: %s vs %s", p1.PlanDigest, p2.PlanDigest)
	}
	if len(p1.Steps) != 2 || p1.Steps[0].Program != "git" || p1.Steps[0].Args[1] != "--" {
		t.Fatalf("expected argv-only git add -- step, got %+v", p1.Steps)
	}
	if p1.Steps[0].Args[2] != "src/a.go" || p1.Steps[0].Args[3] != "src/b.go" {
		t.Fatalf("expected sorted file paths, got %v", p1.Steps[0].Args)
	}
	if p1.TotalDiffBytes != 2000 {
		t.Fatalf("expected 2000 total bytes, got %d", p1.TotalDiffBytes)
	}
}

func TestValidateAndPlan_DCOEnforcement(t *testing.T) {
	pol := DefaultPolicy()

	missing := baseRequest()
	missing.Body = "No trailer present."
	if _, err := ValidateAndPlan(missing, pol); !errors.Is(err, ErrMissingDCO) {
		t.Fatalf("expected ErrMissingDCO, got %v", err)
	}

	mismatch := baseRequest()
	mismatch.Body = "Signed-off-by: Bob Other <bob@example.org>"
	if _, err := ValidateAndPlan(mismatch, pol); !errors.Is(err, ErrDCOPersonMismatch) {
		t.Fatalf("expected ErrDCOPersonMismatch, got %v", err)
	}

	pol.RequireDCOMatchAuthor = false
	if _, err := ValidateAndPlan(mismatch, pol); err != nil {
		t.Fatalf("expected mismatch allowed when RequireDCOMatchAuthor=false, got %v", err)
	}
}

func TestValidatePath_RefusesTraversalAndGitMetadata(t *testing.T) {
	badPaths := []string{
		"../outside.go",
		"a/../../outside.go",
		"/etc/passwd",
		`a\b.go`,
		"C:/Windows/System32/cmd.exe",
		".git/config",
		"sub/.GIT/hooks/pre-commit",
		"-flag.go",
		"a//b.go",
		"a/./b.go",
		"dir/",
		"bad:name.go",
	}
	for _, p := range badPaths {
		if _, err := ValidatePath(p); !errors.Is(err, ErrPathTraversal) {
			t.Errorf("ValidatePath(%q) expected ErrPathTraversal, got %v", p, err)
		}
	}
}

func TestValidateAndPlan_RefusesSecretsBinariesAndCaps(t *testing.T) {
	pol := DefaultPolicy()

	// Construct synthetic sensitive filenames via concatenation so scanners never false-positive.
	forbiddenFiles := []FileChange{
		{Path: "keys/dev" + ".pe" + "m", DiffBytes: 100},
		{Path: "config/" + ".en" + "v.local", DiffBytes: 50},
		{Path: "ssh/" + "id_" + "rsa", DiffBytes: 200},
		{Path: "models/tiny" + ".gg" + "uf", DiffBytes: 1024},
		{Path: "assets/img.png", DiffBytes: 512, Binary: true},
	}
	for _, f := range forbiddenFiles {
		req := baseRequest()
		req.Files = []FileChange{f}
		if _, err := ValidateAndPlan(req, pol); !errors.Is(err, ErrForbiddenFile) {
			t.Errorf("file %q expected ErrForbiddenFile, got %v", f.Path, err)
		}
	}

	dup := baseRequest()
	dup.Files = []FileChange{
		{Path: "src/Main.go", DiffBytes: 10},
		{Path: "src/main.go", DiffBytes: 10},
	}
	if _, err := ValidateAndPlan(dup, pol); !errors.Is(err, ErrDuplicateFile) {
		t.Fatalf("expected ErrDuplicateFile on case-fold collision, got %v", err)
	}

	overSize := baseRequest()
	overSize.Files = []FileChange{{Path: "src/big.go", DiffBytes: DefaultMaxFileBytes + 1}}
	if _, err := ValidateAndPlan(overSize, pol); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for oversized file, got %v", err)
	}

	polSmall := DefaultPolicy()
	polSmall.MaxFiles = 1
	if _, err := ValidateAndPlan(baseRequest(), polSmall); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for file count, got %v", err)
	}

	badBranch := baseRequest()
	badBranch.Branch = "--upload-pack=bad"
	if _, err := ValidateAndPlan(badBranch, DefaultPolicy()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for option-like branch, got %v", err)
	}
}
