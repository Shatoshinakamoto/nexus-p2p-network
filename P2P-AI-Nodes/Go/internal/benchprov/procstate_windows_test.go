//go:build windows

package benchprov

// procstate_windows_test.go — what the tests ask Windows about a process: whether it still runs, and its priority class
// (stop_windows.go; CWE-404, CWE-400). Only process ids that the tests' own stand-ins reported are opened, with query
// and wait rights. Dependencies: Go standard library, golang.org/x/sys/windows.

import (
	"time"

	"golang.org/x/sys/windows"
)

// gone waits a moment for the end of process pid.
func gone(pid int) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid)) // #nosec G115 -- a Windows process id is 32 bits
	if err != nil {
		return err == windows.ERROR_INVALID_PARAMETER // no such process
	}
	defer func() { _ = windows.CloseHandle(h) }()
	ev, err := windows.WaitForSingleObject(h, uint32((5 * time.Second).Milliseconds()))
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// lowPriority reports whether this process runs below normal priority.
func lowPriority() bool {
	c, err := windows.GetPriorityClass(windows.CurrentProcess())
	return err == nil && c == windows.BELOW_NORMAL_PRIORITY_CLASS
}
