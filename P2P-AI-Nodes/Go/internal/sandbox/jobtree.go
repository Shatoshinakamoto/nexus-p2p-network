package sandbox

// jobtree.go -- the parts of the sandbox runner that the local-CI runner of a fleet (internal/fleetci, SHP-N14) shares: a
// command inside one of the existing confinements, and a process that owns everything it starts.
//
// How it fits: fleetci starts a small process per step (its supervisor), which calls JoinTree first, starts the step with
// ConfinedCommand and calls KillTree at the end. One file per system does the work: jobtree_linux.go (child subreaper),
// jobtree_windows.go (job object), jobtree_other.go (the caller's process group only).
//
// Security controls: CWE-404 and NIST SC-4 (nothing a job started outlives it), CWE-284 and NIST AC-6 (Landlock or
// p2p-nativebox, fail closed: confine.go, native.go). Dependencies: Go standard library.

import "os/exec"

// ConfinedCommand is the command that runs bin with argv and env in the folder ws, inside the confinement r names
// (ConfineExe, NativeBox). Without one it is the plain command. bin must be absolute.
//
// Security: with a confinement the command never runs outside of it; the helper ends with 126 when it cannot be set up.
func ConfinedCommand(r *Runner, ws, bin string, argv, env []string) *exec.Cmd {
	return r.jobCommand(ws, bin, argv, env)
}
