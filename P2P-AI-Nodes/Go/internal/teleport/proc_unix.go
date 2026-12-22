//go:build !windows

package teleport

// proc_unix.go -- the POSIX half of running git and of making a finished folder visible.
//
// Security controls: CWE-404 (git and the programs it starts are ended together), CWE-367 / CWE-59 (a folder is made
// visible by a rename onto an empty folder this program has just created, so nothing that exists is ever replaced).
// Dependencies: Go standard library, golang.org/x/sys/unix (already used by this module).

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// haveExec says that files on this system carry a mark for "may be run as a program".
const haveExec = true

// mine reports whether a file belongs to this account.
func mine(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Geteuid()
}

// systemEnv is what a program needs from the system to run at all.
func systemEnv(gitDir string) []string { return []string{"PATH=" + gitDir + ":/usr/bin:/bin"} }

// ownGroup puts cmd in its own process group, which a cancelled context ends as a whole. Call before Start.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// endGroup ends whatever is left of the group. Call after Wait.
func endGroup(cmd *exec.Cmd) {
	if cmd.Process != nil && cmd.Process.Pid > 1 { // SECURITY: never signal group 0 or 1 (our own, or everybody)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// replace renames the file src over dst; a reader sees the old file or the new one.
func replace(src, dst string) error { return os.Rename(src, dst) }

// publish gives the finished folder src its final name dst. Something that is there already is left alone.
//
// Security: Mkdir fails when anything has the name, also a link (CWE-59). Rename replaces only an empty folder, so if
// another program puts a file into it in between, the rename fails and that file stays.
func publish(src, dst string) error {
	if err := os.Mkdir(dst, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return refuse(RefusedExists, "a file or folder with that name is there already")
		}
		return refuse(RefusedFailed, "cannot create the new folder")
	}
	if err := unix.Rename(src, dst); err != nil { // os.Rename refuses every existing folder, also an empty one
		_ = os.Remove(dst) // removes an empty folder only
		return refuse(RefusedFailed, "cannot give the new folder its name")
	}
	return nil
}
