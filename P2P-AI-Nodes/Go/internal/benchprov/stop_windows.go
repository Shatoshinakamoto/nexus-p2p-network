//go:build windows

package benchprov

// stop_windows.go — the Windows half of stop_unix.go. The runner goes into a job object that Windows ends as a whole
// when its last handle is closed: after every run, and also when p2pbench itself is ended from outside, because Windows
// then closes its handles. `taskkill /T` stays for a cancelled context, and for a system that refuses the job object.
//
// SECURITY: taskkill is called by its full path in the Windows folder and gets only a number as input (CWE-426,
// CWE-78). A runner that started a program in the instant before it was put into the job object would leave that one
// program to taskkill. Not run on Windows yet (2026-12-26): it compiles; see docs/commands/p2pbench.md, open checks.
// Dependencies: Go standard library, golang.org/x/sys/windows.

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// startGroup starts cmd in its own job object; a cancelled context ends the runner and the processes it started. low
// starts it below normal priority, which its children inherit. The caller calls end after Wait.
func startGroup(cmd *exec.Cmd, low bool) (end func(), err error) {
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
	if low {
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.BELOW_NORMAL_PRIORITY_CLASS}
	}
	job := newJob()
	end = func() {
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
	}
	if err := cmd.Start(); err != nil {
		end()
		return nil, err
	}
	if job != 0 {
		h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)) // #nosec G115 -- a Windows process id is 32 bits
		if err == nil {
			_ = windows.AssignProcessToJobObject(job, h)
			_ = windows.CloseHandle(h)
		}
	}
	return end, nil
}

// newJob makes a job object whose processes end with its last handle, or returns 0.
func newJob() windows.Handle {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil { // #nosec G115 -- a constant struct size
		_ = windows.CloseHandle(job)
		return 0
	}
	return job
}
