package teleport

// ci_test.go -- what internal/fleetci takes from this package: a pack of the commit alone, and logs without keys.

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCommitOnly(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	repo := small(t, a.dir) // one commit, README.md changed since
	put(t, repo, "new.txt", "not committed\n")
	put(t, repo, "id_rsa", "looks like a key file, and stays behind\n")
	o := options(a, b, repo)
	o.CommitOnly = true
	before := snapshot(t, repo, false)
	p, raw := pack(t, a, o)
	if len(p.Manifest.Files) != 0 || len(p.Manifest.LeftOut) != 0 || strings.Contains(string(raw), "not committed") {
		t.Fatalf("uncommitted changes travel: %+v", p.Manifest)
	}
	mustUnpack(t, b.receiver(), raw)
	there := filepath.Join(b.into, "project")
	if got := tgit(t, there, "status", "--porcelain"); got != "" || tgit(t, there, "show", "HEAD:README.md") != "one" {
		t.Fatalf("on the other machine: %q", got)
	}
	if snapshot(t, repo, false) != before {
		t.Error("the checkout was changed")
	}
	// A key inside the commit still stops it.
	put(t, repo, "settings.txt", "token = ghp_"+strings.Repeat("aB3dE6gH9k", 3)+"Zz19qX\n")
	commit(t, repo, "a key")
	if _, err := Prepare(t.Context(), o); Word(err) != RefusedSecret {
		t.Fatalf("a key in a commit: %v", err)
	}
}

func TestRedactAndExplain(t *testing.T) {
	token := "ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "Zz19qX"
	end := "-----END RSA PRIVATE " + "KEY-----"
	for in, want := range map[string]string{
		"":                          "",
		"ok 12 tests":               "ok 12 tests",
		"MADEUP\n" + end + "\nrest": "[a private key]\nrest",
		"x\n-----BEGIN RSA PRIVATE " + "KEY-----\nMADEUP\nMADEUP": "x\n[a private key]",
	} {
		if got := string(Redact([]byte(in))); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
	if got := string(Redact([]byte("a " + token + " b " + token + "tail c"))); strings.Contains(got, "ghp_") || strings.Contains(got, "tail") || !strings.HasPrefix(got, "a [") || !strings.HasSuffix(got, "] c") {
		t.Errorf("two tokens: %q", got)
	}
	if s, ok := Explain(RefusedNotMember); !ok || s == "" {
		t.Error("a known word has no sentence")
	}
	if s, ok := Explain("\x1b[2J"); ok || s != "" {
		t.Error("an unknown word was explained")
	}
}
