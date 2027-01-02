package benchprov

// nice_linux.go — starts a runner that is at low priority from its first instruction (--low-priority, CWE-400). Lowering
// it after the start left a moment in which the runner, and anything it had already started, ran at normal priority.
// Linux keeps the nice value per thread and a child takes the one of the thread that forks it, so the runner is forked
// from a thread that was lowered first. The file name limits it to Linux.
//
// Dependencies: Go standard library, golang.org/x/sys/unix (priority of one thread).

import (
	"os/exec"
	"runtime"

	"golang.org/x/sys/unix"
)

// startLow starts cmd from a thread with the nice value lowNice. The error is the one of cmd.Start; a system that refuses
// the priority runs the job at normal priority.
//
// SECURITY: the lowered thread must never do other work of the provider, and an unprivileged process cannot raise it
// again. Its goroutine therefore ends while still locked to it, which makes Go end the thread.
func startLow(cmd *exec.Cmd) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// The process's first thread cannot be ended, and its nice value is what tools show for the whole
			// provider: keep it busy and use another one.
			done <- startLow(cmd)
			runtime.UnlockOSThread()
			return
		}
		_ = unix.Setpriority(unix.PRIO_PROCESS, unix.Gettid(), lowNice)
		done <- cmd.Start()
	}()
	return <-done
}
