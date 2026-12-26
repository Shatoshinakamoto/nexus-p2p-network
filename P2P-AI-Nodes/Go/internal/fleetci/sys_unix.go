//go:build !windows

package fleetci

// sys_unix.go -- what differs between systems, on Linux, macOS and others.
//
// Security controls: CWE-404 (process groups, and on Linux the mark every process of a job inherits), CWE-400 (size of one
// file, no core files, low priority). Dependencies: Go standard library, golang.org/x/sys/unix (already used by this module).

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// ownGroup puts cmd in a process group of its own. Call before Start.
func ownGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// endGroup ends what is left of the group.
func endGroup(cmd *exec.Cmd) {
	if cmd.Process != nil && cmd.Process.Pid > 1 { // SECURITY: never signal group 0 or 1 (our own, or everybody)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// endMarked ends every process of this account that still carries the mark of the job (Linux). It looks a few times,
// because a process can make another one while it is being ended.
//
// Limit: a program that clears its own environment is not found here. The supervisor's tree is the first line.
func endMarked(id string) {
	if runtime.GOOS != "linux" || !isHex(id, 32) {
		return
	}
	mark := []byte(jobMark + "=" + id + "\x00")
	for range 20 {
		found := false
		dirs, _ := filepath.Glob("/proc/[0-9]*")
		for _, d := range dirs {
			pid, err := strconv.Atoi(filepath.Base(d))
			if err != nil || pid <= 1 || pid == os.Getpid() {
				continue
			}
			// #nosec G304 -- /proc/<number>/environ; empty for a process that has ended
			env, err := os.ReadFile(filepath.Join(d, "environ"))
			if err == nil && bytes.Contains(append(env, 0), mark) {
				found = syscall.Kill(pid, syscall.SIGKILL) == nil || found
			}
		}
		if !found {
			return
		}
	}
}

// limitFiles bounds one file of the step and turns core files off. The step inherits both.
func limitFiles(size int64) error {
	n := uint64(max(size, 0)) // #nosec G115 -- not negative
	return errors.Join(syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}), syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: n, Max: n}))
}

// lowPriority lets the person at this machine go first. An error only means that it does not.
func lowPriority() { _ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) }

// systemEnv is what programs need from the system besides the usual variables.
func systemEnv(string) []string { return nil }

func programNames(n string) []string { return []string{n} }

func runnable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// freeDisk is the space on the disk of dir that this account can still use.
func freeDisk(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil // #nosec G115 -- a disk has fewer than 2^63 bytes
}

// onDisk is what a file takes on the disk: a file with holes takes less than its size.
func onDisk(st fs.FileInfo) int64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Blocks * 512
	}
	return st.Size()
}
