//go:build windows

package sandbox

// jobtree_windows.go -- jobtree.go on Windows: the process is a member of a job object of its own, whose only handle it
// holds. When it ends, however it ends, Windows ends every process in the job (KILL_ON_JOB_CLOSE, confine_windows.go).
// Compiles; not run on a Windows PC yet. Security controls: CWE-404, CWE-770 (number of processes, memory), NIST SC-4.
// Dependencies: Go standard library, confine_windows.go.

import (
	"errors"
	"syscall"
)

// treeJob keeps the job object open as long as this process lives.
var treeJob syscall.Handle

// JoinTree puts this process, and with it everything it starts, into a job object with at most procs processes and memMB
// of memory (0: no limit).
func JoinTree(procs, memMB int) error {
	if procs < 1 || procs > maxJobProcs || memMB < 0 || memMB > maxJobMemoryMB {
		return errors.New("the job limits are out of range")
	}
	job, err := newJob(procs, memMB)
	if err != nil {
		return err
	}
	cur, _ := syscall.GetCurrentProcess()
	if r, _, err := procAssignProcessToJobObject.Call(uintptr(job), uintptr(cur)); r == 0 {
		_ = syscall.CloseHandle(job)
		return err
	}
	treeJob = job
	return nil
}

// TreeSize is not counted here: the job object holds the limit itself.
func TreeSize() int { return 0 }

// KillTree has nothing to do: the end of this process ends the tree.
func KillTree() {}
