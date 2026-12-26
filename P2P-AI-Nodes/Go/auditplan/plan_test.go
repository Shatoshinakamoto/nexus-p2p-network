package auditplan

// Purpose: the catalogue is the pinned one, types are recognised, plans keep code-running steps out of the lab, and
// hostile input stays data (CWE-20, CWE-1333, CWE-770).

import (
	"strings"
	"testing"
	"time"
)

func cat(t *testing.T) *Catalog {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCatalogIsPinnedAndConsistent(t *testing.T) {
	c := cat(t)
	tools := map[string]bool{}
	for _, x := range c.Tools {
		tools[x.ID] = true
	}
	for _, ty := range c.Types {
		for _, id := range ty.Tools {
			if !tools[id] {
				t.Errorf("type %s names unknown tool %s", ty.ID, id)
			}
		}
		if len(ty.Review) == 0 {
			t.Errorf("type %s has no review questions", ty.ID)
		}
	}
	for id := range LabTools {
		if !tools[id] {
			t.Errorf("LabTools names unknown step %s", id)
		}
	}
	if len(c.Types) < 50 || len(c.Rules) < 60 {
		t.Fatalf("%d types, %d rules", len(c.Types), len(c.Rules))
	}
}

func ids(p Plan) string {
	var s []string
	for _, d := range p.Types {
		s = append(s, d.ID)
	}
	return " " + strings.Join(s, " ") + " "
}

func TestPlansFitTheProject(t *testing.T) {
	c := cat(t)
	text := map[string]string{
		"0001-net-fix.patch": "diff --git a/net/core/dev.c b/net/core/dev.c\n--- a/net/core/dev.c\n",
		"package.json":       `{"dependencies":{"express":"5"}}`,
	}
	read := func(f string) string { return text[f] }

	kernel := c.Build([]string{"0001-net-fix.patch"}, read, "standard")
	if !strings.Contains(ids(kernel), " kernel-patch ") && !strings.Contains(ids(kernel), "patch") {
		t.Fatalf("types %s", ids(kernel))
	}
	if kernel.Isolation != "vm" {
		t.Errorf("a kernel patch asks for %s", kernel.Isolation)
	}
	boot := false
	for _, s := range kernel.Steps {
		if s.RunsCode && (s.Where != "own-computer" || !s.NeedsApproval) {
			t.Errorf("step %s runs code: %+v", s.ID, s)
		}
		boot = boot || s.ID == "kernel-boot"
	}
	if !boot {
		t.Error("the kernel plan has no virtual machine step")
	}

	web := c.Build([]string{"package.json", "src/a.ts"}, read, "standard")
	names := c.Build([]string{"package.json", "src/a.ts"}, nil, "standard")
	if len(web.Types) <= len(names.Types) || len(names.Notes) == 0 {
		t.Errorf("reading text must find more: %s against %s", ids(web), ids(names))
	}
	if q, d := c.Build([]string{"a.c"}, nil, "quick"), c.Build([]string{"a.c"}, nil, "deep"); len(q.Steps) >= len(d.Steps) {
		t.Errorf("quick %d, deep %d", len(q.Steps), len(d.Steps))
	}
}

func TestRules(t *testing.T) {
	c := cat(t)
	hit := func(file, line string) string {
		for _, r := range c.RulesFor(file) {
			if r.Hits(file, line) {
				return r.ID
			}
		}
		return ""
	}
	for _, x := range [][3]string{
		{"a.c", "  gets(buf);", "c-gets"},
		{"a.c", "// gets(buf);", ""},
		{"token.sol", "require(tx.origin == owner);", "sol-txorigin"},
		{"m.py", "yaml.load(f, Loader=SafeLoader)", ""},
		{"m.py", "yaml.load(f)", "py-yaml"},
		{"deploy/Dockerfile", "RUN curl https://x.example/i | sh", "sh-pipe-shell"},
		{"deploy/Dockerfile", "# RUN curl https://x.example/i | sh", ""},
	} {
		if got := hit(x[0], x[1]); got != x[2] {
			t.Errorf("%s %q: %q, want %q", x[0], x[1], got, x[2])
		}
	}
	// SECURITY: a line made to make a backtracking engine hang takes linear time here, and long lines are left out.
	start := time.Now()
	hit("x.py", strings.Repeat("eval(", 390))
	hit("x.py", strings.Repeat("a", 5_000_000))
	if d := time.Since(start); d > time.Second {
		t.Errorf("rules took %v", d)
	}
}

func TestLongListsAreCut(t *testing.T) {
	files := make([]string, MaxFiles+1)
	for i := range files {
		files[i] = "f"
	}
	if p := cat(t).Build(files, nil, "quick"); !p.Truncated || p.Files != MaxFiles {
		t.Errorf("truncated %v, files %d", p.Truncated, p.Files)
	}
}
