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

// ownGroup puts cmd in its own process group and makes a cancelled context send SIGTERM to the whole group. Call
// before Start.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
}

// endGroup kills whatever is left of the group. Call after Wait.
func endGroup(cmd *exec.Cmd) {
	if cmd.Process != nil && cmd.Process.Pid > 1 { // SECURITY: never signal group 0 or 1 (our own, or everybody)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
