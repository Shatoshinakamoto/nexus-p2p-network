package sandbox

// confine.go -- the platform-independent part of job confinement (confine_linux.go): the helper
// mode names, the start-up dispatch and how the runner wraps a job command.
//
// Security: a job command is started through the helper only when the runner was given a helper
// binary (Runner.ConfineExe), and the helper fails closed (confine_linux.go). See
// docs/features/sandbox-runner.md, "Job confinement" (CWE-284, NIST AC-6).

import (
	"os"
	"os/exec"
)

// ConfineArgv0 is argv[0] of the helper mode that confines and then execs a job command.
const ConfineArgv0 = "p2psandbox-confine"

// ConfineCheckArgv0 is argv[0] of the start-up self check: the helper execs the runner binary
// again with this name, which exits 0 at once.
const ConfineCheckArgv0 = "p2psandbox-confine-check"

// ConfineMain handles the two helper modes. Call it first thing in main (and in TestMain): it
// returns handled=false for a normal start.
func ConfineMain() (code int, handled bool) {
	switch base(os.Args[0]) {
	case ConfineArgv0:
		return ConfineExec(os.Args[1:]), true
	case ConfineCheckArgv0:
		return 0, true
	case CodexArgv0:
		// The Codex backend's step helper (codex_windows.go; refuses on other systems).
		return CodexExec(os.Args[1:]), true
	}
	return 0, false
}

func base(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

// jobCommand returns the command that runs bin with argv and environment env in workspace ws: directly, or
// through the confinement helper when the runner confines jobs (confineArgv is per platform:
// confine_linux.go, confine_windows.go). It sets the environment itself, so that no caller can leave
// out the step that keeps a job's variables apart from the helper's settings (jobenv.go).
//
// SECURITY: with ConfineExe set, the command only ever starts inside the Landlock ruleset (Linux) or
// the job object (Windows); the helper exits 126 without running it if that cannot be set up. The
// helper gets the job's variables under a prefix and never as settings of its own (CWE-15, CWE-454).
func (r *Runner) jobCommand(ws, bin string, argv, env []string) *exec.Cmd {
	if r.ConfineExe == "" {
		cmd := exec.Command(bin)
		cmd.Args, cmd.Env = argv, env
		return cmd
	}
	cmd := exec.Command(r.ConfineExe)
	cmd.Args, cmd.Env = r.confineArgv(ws, bin, argv), packJobEnv(env)
	if r.NativeBox != "" {
		// A program of its own, not one of the runner's helper modes: it does not know the prefix.
		cmd.Env = nativeEnv(env)
	}
	return cmd
}

// maxShmEntries bounds the work clearShm does after one job (CWE-400); a job that filled /dev/shm
// with more entries than this is bounded by the tmpfs size anyway, and the rest goes next time.
const maxShmEntries = 10000

// clearShm removes everything in ShmDir that belongs to the runner's UID, so no file a job wrote
// there reaches the next job. It runs only after reap, when no job process is left, so nothing
// can race it. Errors are ignored: the next job's cleanup tries again.
//
// SECURITY: closes the last cross-job channel that Landlock confinement leaves open (NIST SC-4,
// CWE-212); os.RemoveAll removes a symlink itself and never follows it (CWE-59); entries of other
// UIDs are left alone.
func (r *Runner) clearShm() {
	if r.ShmDir == "" {
		return
	}
	d, err := os.Open(r.ShmDir)
	if err != nil {
		return
	}
	ents, _ := d.ReadDir(maxShmEntries)
	_ = d.Close()
	uid := os.Geteuid()
	for _, e := range ents {
		p := r.ShmDir + "/" + e.Name()
		if fi, err := os.Lstat(p); err == nil && ownedBy(fi, uid) {
			_ = os.RemoveAll(p)
		}
	}
}

// Confinement names the job confinement for the info record: "landlock" (Linux), "job_object" (Windows),
// the helper backend ("codex-elevated", "windows-mxc", "linux-native", "codex-linux") or "none".
func (r *Runner) Confinement() string {
	if r.ConfineExe != "" && r.CodexHelper != "" {
		return HelperBackend(r.CodexHelper)
	}
	if r.ConfineExe != "" && r.NativeBox != "" {
		if r.NativeBackend != "" {
			return r.NativeBackend
		}
		return BackendLinuxNative
	}
	if r.ConfineExe != "" {
		return confinementName
	}
	return "none"
}
