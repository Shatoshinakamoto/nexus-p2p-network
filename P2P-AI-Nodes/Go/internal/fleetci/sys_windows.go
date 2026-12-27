//go:build windows

package fleetci

// sys_windows.go -- the Windows half of sys_unix.go. It compiles; it was not run on a Windows PC yet (plan check SHP-PC-N14).
//
// Security controls: CWE-404 (the supervisor is a member of a job object that ends with it, internal/sandbox
// jobtree_windows.go), CWE-426 (the system folder comes from Windows, not from a variable). Dependencies: Go standard
// library, golang.org/x/sys/windows (already used by this module).

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// ownGroup gives cmd a console group of its own, no window, and lets the person's programs go first.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW | windows.BELOW_NORMAL_PRIORITY_CLASS}
}

// endGroup ends the process. For a supervisor that closes its job object, which ends the whole tree.
func endGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// endMarked has nothing to do: the job object holds every process.
func endMarked(string) {}

// limitFiles: Windows has no limit for one file; the folder is measured.
func limitFiles(int64) error { return nil }

func lowPriority() {}

// systemEnv is what Windows programs need to start at all, with the person's folders replaced by the job's.
func systemEnv(home string) []string {
	env := []string{"USERPROFILE=" + home, "APPDATA=" + filepath.Join(home, "AppData", "Roaming"), "LOCALAPPDATA=" + filepath.Join(home, "AppData", "Local"),
		"PATHEXT=.COM;.EXE;.BAT;.CMD"}
	if sys, err := windows.GetSystemDirectory(); err == nil {
		env = append(env, "SystemRoot="+filepath.Dir(sys), "windir="+filepath.Dir(sys), "ComSpec="+filepath.Join(sys, "cmd.exe"))
	}
	return env
}

// programNames are the file names a program can have. npm, for one, is npm.cmd.
func programNames(n string) []string {
	switch strings.ToLower(filepath.Ext(n)) {
	case ".exe", ".com", ".cmd", ".bat":
		return []string{n}
	}
	return []string{n + ".exe", n + ".com", n + ".cmd", n + ".bat"}
}

func runnable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func freeDisk(dir string) (int64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, nil, nil); err != nil {
		return 0, err
	}
	return int64(free), nil // #nosec G115 -- a disk has fewer than 2^63 bytes
}

func onDisk(st fs.FileInfo) int64 { return st.Size() }
