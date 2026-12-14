//go:build linux

// cleanup_linux.go -- final process sweep for the ARTEX lab driver.
//
// Purpose: this command is PID 1 inside the sealed ARTEX lab container. ARTEX's workers may start
// background helpers (e.g. a target app via `python app.py &`) that INHERIT the job's stdout/stderr
// pipe. After the driver has written the report and is ready to exit, such a lingering grandchild keeps
// that pipe open, so the lab runner never sees EOF, waits, then force-kills the job and records a
// spurious exit code (-1) even though the assessment finished cleanly.
//
// Inputs/outputs: no inputs; sends signals to other processes in this PID namespace. No report or
// network I/O. Trust boundary: only ever runs inside the no-network lab container.
//
// Security controls: the sweep is GATED on this process being PID 1 (os.Getpid()==1), i.e. the sole
// init of a dedicated container PID namespace, so it can never signal a developer's unrelated processes
// during a local mode-B run (CWE-250/CWE-269, NIST AC-6, fail-safe). syscall.Kill(-1, …) from PID 1
// targets every other process in the namespace but never PID 1 itself. SIGTERM first, a short grace,
// then SIGKILL (CWE-404 resource cleanup). Dependencies: Go standard library only.
package main

import (
	"os"
	"syscall"
	"time"
)

// reapLeftovers terminates every other process in this PID namespace, but ONLY when this process is the
// namespace init (PID 1) — the shipped lab image. In any other context (a developer's local mode-B run)
// it does nothing, so it cannot touch unrelated processes.
//
// Security: gated on PID 1 so the broad kill(-1) is confined to the container (NIST AC-6). It is called
// just before the driver exits, after the report has been written, so nothing still needed is killed.
func reapLeftovers() {
	// SECURITY: do nothing unless we are the container's init process (CWE-250 guard).
	if os.Getpid() != 1 {
		return
	}
	// Polite stop first: SIGTERM to all other processes in the namespace (kill(-1) never hits PID 1).
	_ = syscall.Kill(-1, syscall.SIGTERM)
	// Brief, bounded grace so a process can flush and close its copy of the job pipe (CWE-400: fixed).
	time.Sleep(500 * time.Millisecond)
	// Then force: SIGKILL anything still alive so no descendant can hold the job's output pipe open.
	_ = syscall.Kill(-1, syscall.SIGKILL)
	// Reap any zombies we just created, bounded, so the runner sees a clean teardown. Wait4(-1, …) with
	// WNOHANG returns 0 when none remain; the loop is capped so it can never spin.
	for i := 0; i < 1024; i++ {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			break
		}
	}
}
