//go:build !linux && !windows

package benchprov

// nice_other.go — low priority for a runner on systems other than Linux and Windows. Their nice value belongs to the
// whole process, so the provider cannot start a child lower than itself without staying low: the runner is lowered right
// after its start and runs at normal priority for that moment (--low-priority, CWE-400).
//
// Dependencies: Go standard library, golang.org/x/sys/unix (priority of a process group).

import (
	"os/exec"

	"golang.org/x/sys/unix"
)

// startLow starts cmd and lowers its process group. The error is the one of cmd.Start; a system that refuses the
// priority runs the job at normal priority.
func startLow(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = unix.Setpriority(unix.PRIO_PGRP, cmd.Process.Pid, lowNice)
	return nil
}
