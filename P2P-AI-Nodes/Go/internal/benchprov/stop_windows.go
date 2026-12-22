//go:build windows

package benchprov

// stop_windows.go — the Windows half of stop_unix.go: `taskkill /T` ends the runner and the processes it started.
//
// SECURITY: the program is called by its full path in the Windows folder and gets only a number as input (CWE-426,
// CWE-78). Not run on Windows yet (2026-12-22): it compiles; see docs/commands/p2pbench.md, open checks.
// Dependencies: Go standard library, golang.org/x/sys/windows (the system folder).

import (
	"os/exec"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
)

func ownGroup(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		dir, err := windows.GetSystemDirectory()
		if err == nil {
			err = exec.Command(filepath.Join(dir, "taskkill.exe"), "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		}
		if err != nil {
			return cmd.Process.Kill() // at least the runner itself
		}
		return nil
	}
}

// endGroup has nothing to do: a finished runner's children can't be found by its id any more on Windows.
func endGroup(*exec.Cmd) {}
