package accounts

// perms_test.go — OwnFile on every system: only a regular file of the current user counts.

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOwnFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !OwnFile(file) {
		t.Error("the user's own file is refused")
	}
	if OwnFile(dir) {
		t.Error("a folder is accepted")
	}
	if OwnFile(filepath.Join(dir, "missing")) {
		t.Error("a missing file is accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Logf("no links here: %v", err) // Windows needs a privilege for them
	} else if OwnFile(link) {
		t.Error("a link is accepted")
	}
	// Files of the system belong to somebody else, unless the tests run as root.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if OwnFile("/etc/passwd") {
			t.Error("another user's file is accepted")
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		if err := os.Chown(file, 65534, 65534); err != nil {
			t.Skipf("cannot give a file away: %v", err)
		}
		if OwnFile(file) {
			t.Error("another user's file is accepted")
		}
	}
}
