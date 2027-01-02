//go:build !windows

package benchprov

// stop_unix.go — stops a runner together with everything it started. A runner is usually a script; ending only the
// script would leave its model server or Python harness running after the job (CWE-404; owner rule: providers keep
// nothing). The runner gets its own process group: first SIGTERM so that it can clean up, then SIGKILL.
//
// Dependencies: Go standard library.

import (
	"os/exec"
	"syscall"
)

// lowNice is how far a runner with low priority steps back: it gets what the computer's other programs leave over.
const lowNice = 10

// startGroup starts cmd in its own process group; a cancelled context sends SIGTERM to the whole group. low also lowers
// the group's priority. The caller calls end after Wait: it kills whatever is left of the group.
func startGroup(cmd *exec.Cmd, low bool) (end func(), err error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	start := cmd.Start
	if low { // nice_linux.go and nice_other.go; the runner's children inherit the priority
		start = func() error { return startLow(cmd) }
	}
	if err := start(); err != nil {
		return nil, err
	}
	return func() {
		if cmd.Process.Pid > 1 { // SECURITY: never signal group 0 or 1 (our own, or everybody)
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}, nil
}
