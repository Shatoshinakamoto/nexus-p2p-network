package agent

import "testing"

func TestParsePatchAndLocateHunkLeaf(t *testing.T) {
	allowAllRel := func(p string, _ bool) bool { return p != "" && p[0] != '/' && p != ".." }
	files, msg := ParsePatch("--- a/main.go\n+++ b/main.go\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n", allowAllRel)
	if msg != "" || len(files) != 1 || files[0].Path() != "main.go" || files[0].Action() != "modify" {
		t.Fatalf("unexpected parse: %q %+v", msg, files)
	}
	at, msg := LocateHunk([]string{"x", "a", "b", "z"}, 0, &files[0].Hunks[0])
	if msg != "" || at != 1 {
		t.Fatalf("unexpected locate: at=%d msg=%q", at, msg)
	}
	// Path callback rejects traversal.
	if _, msg := ParsePatch("--- a/../secret\n+++ b/../secret\n@@\n-1\n+2\n", func(p string, _ bool) bool { return false }); msg == "" {
		t.Fatalf("expected path rejection")
	}
	// Rename and binary patches refused.
	if _, msg := ParsePatch("--- a/x\n+++ b/y\n@@\n-1\n+2\n", allowAllRel); msg == "" {
		t.Fatalf("expected rename refusal")
	}
	if _, msg := ParsePatch("Binary files a/x and b/x differ\n", allowAllRel); msg == "" {
		t.Fatalf("expected binary refusal")
	}
}
