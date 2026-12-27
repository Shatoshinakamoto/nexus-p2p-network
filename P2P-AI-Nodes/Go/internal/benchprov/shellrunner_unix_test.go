//go:build !windows

package benchprov

// shellrunner_unix_test.go — a runner written as a shell script, for the tests that need what only a POSIX shell does
// (background children, niceness, waiting on files). The script text is written by the test itself, never taken from
// input (CWE-78), into the test's own temporary folder with mode 0700. The other tests use standin_test.go.

import (
	"os"
	"path/filepath"
	"testing"
)

// script is the argv of a shell runner with this body.
func script(t *testing.T, body string) []string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "runner.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return []string{"/bin/sh", p}
}
