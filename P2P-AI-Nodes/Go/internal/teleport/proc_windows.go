//go:build windows

package teleport

// proc_windows.go -- the Windows half of proc_unix.go.
//
// SECURITY: taskkill is called by its full path in the Windows folder and gets only a number as input (CWE-426, CWE-78).
// Not run on a Windows PC yet (plan check SHP-PC-N7): it compiles.
// Dependencies: Go standard library, golang.org/x/sys/windows (the system folder).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

// haveExec: Windows keeps no mark for "may be run as a program" on a file.
const haveExec = false

// mine: on Windows every account has its own folder for temporary files, and the target folder is the person's own.
func mine(os.FileInfo) bool { return true }

func systemEnv(gitDir string) []string {
	env := []string{"PATH=" + gitDir}
	if sys, err := windows.GetSystemDirectory(); err == nil {
		env = []string{"PATH=" + gitDir + ";" + sys, "SystemRoot=" + filepath.Dir(sys), "windir=" + filepath.Dir(sys)}
	}
	return append(env, "TEMP="+os.TempDir(), "TMP="+os.TempDir())
}

func ownGroup(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		sys, err := windows.GetSystemDirectory()
		if err == nil {
			// #nosec G204 -- fixed arguments and the number of a process this package started
			kill := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
			// SECURITY: the system's own program by its full path, not what the PATH or the current folder has (CWE-426).
			kill.Path, kill.Err = filepath.Join(sys, "taskkill.exe"), nil
			err = kill.Run()
		}
		if err != nil {
			return cmd.Process.Kill() // at least git itself
		}
		return nil
	}
}

// endGroup has nothing to do: a finished program's children cannot be found by its number any more on Windows.
func endGroup(*exec.Cmd) {}

// replace renames the file src over dst. A virus scanner or a backup that has dst open blocks that for a moment, so it is
// tried again for a few seconds.
func replace(src, dst string) error {
	for try := 0; ; try++ {
		err := os.Rename(src, dst)
		if err == nil || try == 20 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// publish gives the finished folder src its final name dst. Something that is there already is left alone.
//
// Security: on Windows a folder is never renamed over an existing one. A virus scanner or an indexer that has a new file
// open blocks the rename for a moment, so it is tried again for a few seconds.
func publish(src, dst string) error {
	for try := 0; ; try++ {
		if _, err := os.Lstat(dst); err == nil {
			return refuse(RefusedExists, "a file or folder with that name is there already")
		} else if !errors.Is(err, os.ErrNotExist) {
			return refuse(RefusedFailed, "cannot look at the target folder")
		}
		err := os.Rename(src, dst)
		if err == nil {
			return nil
		}
		if try == 20 {
			return refuse(RefusedFailed, "cannot give the new folder its name: another program may have a file in it open")
		}
		time.Sleep(250 * time.Millisecond)
	}
}
