package monorepo

import "testing"

func TestValidateManifestAndPlanUnity(t *testing.T) {
	m := Manifest{
		Repositories: []RepoEntry{
			{ID: "nexus-engine", URL: "https://github.com/org/nexus-engine.git", Prefix: "projects/nexus-engine", DefaultBranch: "main", Role: "first-party", PushAllowed: true},
			{ID: "nexus-p2p-network", URL: "ssh://git@github.com/org/nexus-p2p-network.git", Prefix: "projects/nexus-p2p-network", DefaultBranch: "main", Role: "first-party", PushAllowed: false},
			{ID: "upstream-ref", URL: "https://github.com/org/ref.git", Prefix: "refs/upstream-ref", DefaultBranch: "main", Role: "upstream", PushAllowed: false},
			{ID: "old-archive", URL: "https://github.com/org/old.git", Prefix: "archive/old", DefaultBranch: "main", Role: "archived", PushAllowed: false},
		},
	}
	if err := ValidateManifest(m); err != nil {
		t.Fatalf("expected valid manifest, got: %v", err)
	}
	targets, err := PlanUnityTargets(m, "nexus-engine")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(targets) != 2 || targets[0] != "nexus-p2p-network" || targets[1] != "upstream-ref" {
		t.Fatalf("unexpected unity targets: %v", targets)
	}
}

func TestValidateManifestRejectsUnsafeEntries(t *testing.T) {
	cases := []struct {
		name string
		r    RepoEntry
	}{
		{"traversal", RepoEntry{ID: "a1", URL: "https://example.com/a.git", Prefix: "../escape", DefaultBranch: "main", Role: "first-party"}},
		{"drive_letter", RepoEntry{ID: "a1", URL: "https://example.com/a.git", Prefix: "C:/escape", DefaultBranch: "main", Role: "first-party"}},
		{"file_url", RepoEntry{ID: "a1", URL: "file:///etc/passwd", Prefix: "projects/a", DefaultBranch: "main", Role: "first-party"}},
		{"dash_branch", RepoEntry{ID: "a1", URL: "https://example.com/a.git", Prefix: "projects/a", DefaultBranch: "--exec", Role: "first-party"}},
		{"ro_push", RepoEntry{ID: "a1", URL: "https://example.com/a.git", Prefix: "projects/a", DefaultBranch: "main", Role: "read-only", PushAllowed: true}},
		{"bad_id", RepoEntry{ID: "../evil", URL: "https://example.com/a.git", Prefix: "projects/a", DefaultBranch: "main", Role: "first-party"}},
	}
	for _, tc := range cases {
		if err := ValidateManifest(Manifest{Repositories: []RepoEntry{tc.r}}); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}
}
