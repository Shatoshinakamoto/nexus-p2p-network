//go:build linux

package sandbox

// confine_linux.go -- per-job filesystem confinement with Landlock (docs/features/sandbox-runner.md,
// "Job confinement").
//
// Purpose: every job process runs as the runner's own UID, because the runner has no capability to
// switch UIDs (cap_drop ALL, no-new-privileges). Without more, a job could therefore change any
// file the runner can: replace the runner's socket, or leave files in /work or /tmp for a later
// job. Landlock is the Linux security module that lets an unprivileged process restrict itself and
// everything it starts, with no capability and no setuid helper. Each job command is started
// through this binary in helper mode (argv[0] ConfineArgv0): the helper sets no_new_privs on its
// thread, applies a Landlock ruleset that allows writes only beneath the job's workspace (plus
// writing to existing files under /dev, such as /dev/null, and /dev/shm), and execs the command.
// The ruleset is inherited by every process the job starts and cannot be lifted.
//
// Inputs / trust boundaries: the helper's arguments come from the runner (the workspace it made and
// a command it resolved), never from the job directly. A job may run the helper itself; that only
// adds restrictions to the job.
//
// Security controls:
//   - CWE-284, CWE-732, NIST AC-6, AC-3: write access (create, remove, rename, link, truncate,
//     write) is denied everywhere except the job workspace; reads and execution are unchanged.
//   - CWE-693: the runner's socket directory is outside the workspace, so a job can no longer
//     replace the socket (the runner's after-job check stays as a second line).
//   - NIST SC-4: nothing a job writes survives outside its workspace, which is deleted after it;
//     /dev/shm, the one other writable place, is emptied after every job (Runner.clearShm).
//   - CWE-250: no_new_privs is set on the helper's thread before the ruleset (Landlock requires it).
//   - Landlock ABI 6+ also scopes signals and abstract Unix sockets to the job's own domain, so a
//     job cannot signal the runner or connect to an abstract socket outside it.
//   - Fail closed: if the ruleset cannot be applied, the helper exits 126 and the command never
//     runs unconfined. The runner checks the whole path once at start-up (ConfineCheck).
//
// Dependencies: Go standard library only (syscall, unsafe for the kernel's structs). The syscall
// numbers 444-446 are the same on every Linux architecture.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1
	landlockRulePathBeneath      = 1

	// Landlock filesystem access rights (uapi linux/landlock.h).
	llWriteFile  = 1 << 1
	llRemoveDir  = 1 << 4
	llRemoveFile = 1 << 5
	llMakeChar   = 1 << 6
	llMakeDir    = 1 << 7
	llMakeReg    = 1 << 8
	llMakeSock   = 1 << 9
	llMakeFifo   = 1 << 10
	llMakeBlock  = 1 << 11
	llMakeSym    = 1 << 12
	llRefer      = 1 << 13 // ABI 2
	llTruncate   = 1 << 14 // ABI 3

	// Landlock scopes (ABI 6).
	llScopeAbstractUnix = 1 << 0
	llScopeSignal       = 1 << 1
)

// LandlockABI returns the kernel's Landlock ABI version, or 0 when Landlock is not available
// (kernel older than 5.13, not enabled, or blocked by seccomp).
func LandlockABI() int {
	r, _, e := syscall.RawSyscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if e != 0 || int(r) < 1 {
		return 0
	}
	return int(r)
}

// writeRights is every write-type right the ABI knows; reads and execution are not handled, so
// they stay allowed everywhere.
func writeRights(abi int) uint64 {
	r := uint64(llWriteFile | llRemoveDir | llRemoveFile | llMakeChar | llMakeDir | llMakeReg | llMakeSock |
		llMakeFifo | llMakeBlock | llMakeSym)
	if abi >= 2 {
		r |= llRefer
	}
	if abi >= 3 {
		r |= llTruncate
	}
	return r
}

// rulesetAttr is struct landlock_ruleset_attr; the size passed tells the kernel which fields exist.
type rulesetAttr struct {
	handledFS  uint64
	handledNet uint64
	scoped     uint64
}

// pathBeneathAttr is struct landlock_path_beneath_attr (packed: the kernel reads 12 bytes, the
// fields sit at offsets 0 and 8 here too).
type pathBeneathAttr struct {
	allowed uint64
	fd      int32
}

// confineSelf applies the job ruleset to the calling thread. The caller must have locked the
// goroutine to its OS thread and must exec on that thread.
func confineSelf(abi int, workspace string) error {
	handled := writeRights(abi)
	attr := rulesetAttr{handledFS: handled}
	size := uintptr(8)
	if abi >= 6 {
		// SECURITY: no signals to, and no abstract Unix sockets of, processes outside the job.
		attr.scoped, size = llScopeAbstractUnix|llScopeSignal, 24
	}
	fd, _, e := syscall.RawSyscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), size, 0)
	if e != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", e)
	}
	defer syscall.Close(int(fd))
	add := func(path string, rights uint64, optional bool) error {
		pfd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			if optional {
				return nil
			}
			return fmt.Errorf("open %s: %w", path, err)
		}
		defer syscall.Close(pfd)
		pb := pathBeneathAttr{allowed: rights, fd: int32(pfd)}
		if _, _, e := syscall.RawSyscall6(sysLandlockAddRule, fd, landlockRulePathBeneath,
			uintptr(unsafe.Pointer(&pb)), 0, 0, 0); e != 0 {
			return fmt.Errorf("landlock_add_rule %s: %w", path, e)
		}
		return nil
	}
	// SECURITY: the workspace is the only tree a job may change.
	if err := add(workspace, handled, false); err != nil {
		return err
	}
	// Writing to existing device files (/dev/null, /dev/tty), not creating or removing any.
	dev := uint64(llWriteFile)
	if abi >= 3 {
		dev |= llTruncate
	}
	if err := add("/dev", dev, true); err != nil {
		return err
	}
	// POSIX shared memory and semaphores (Python multiprocessing, for one) live in /dev/shm.
	if err := add("/dev/shm", handled, true); err != nil {
		return err
	}
	// SECURITY: Landlock needs no_new_privs (or CAP_SYS_ADMIN); set it on this thread (CWE-250).
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", e)
	}
	if _, _, e := syscall.RawSyscall(sysLandlockRestrictSelf, fd, 0, 0); e != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", e)
	}
	return nil
}

// confinementName is reported in the runner's info record.
const confinementName = "landlock"

// confineArgv is the helper's argv for one step: the workspace, the resolved command and the command's argv.
func (r *Runner) confineArgv(ws, bin string, argv []string) []string {
	if r.NativeBox != "" {
		// The native backend's helper (native.go): it confines and execs the step itself.
		return r.nativeArgv(ws, bin, argv)
	}
	return append([]string{ConfineArgv0, ws, bin}, argv...)
}

// ConfineExec is the helper mode: args are the workspace, the resolved command path and the
// command's argv. It applies the ruleset and execs the command; it returns only on failure, with
// 126 (could not confine, the command did not run) or 127 (the command could not be started).
//
// SECURITY: fail closed; the messages are fixed and echo no argument (CWE-209, CWE-117).
func ConfineExec(args []string) int {
	// SECURITY: Landlock and no_new_privs are per thread; the exec below must run on this one.
	runtime.LockOSThread()
	if len(args) < 3 || args[0] == "" || args[0][0] != '/' || args[1] == "" || args[1][0] != '/' {
		fmt.Fprintln(os.Stderr, "p2psandbox: confinement helper: bad arguments")
		return 126
	}
	abi := LandlockABI()
	if abi < 1 {
		fmt.Fprintln(os.Stderr, "p2psandbox: confinement helper: Landlock is not available")
		return 126
	}
	if err := confineSelf(abi, args[0]); err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: confinement helper: the job could not be confined")
		return 126
	}
	// The job's variables arrived under a prefix (jobCommand); the command gets them under their own names.
	_ = syscall.Exec(args[1], args[2:], unpackJobEnv(os.Environ())) // returns only on failure
	fmt.Fprintln(os.Stderr, "p2psandbox: confinement helper: the command could not be started")
	return 127
}

// ConfineCheck runs the helper once, end to end, from the runner binary exe with workspace ws: it
// confines itself and execs exe as ConfineCheckArgv0. It reports whether jobs can be confined here.
func ConfineCheck(exe, ws string) error {
	cmd := exec.Command(exe)
	// The helper's arguments, then the exec'd binary's argv: the check name only.
	cmd.Args = []string{ConfineArgv0, ws, exe, ConfineCheckArgv0}
	cmd.Env = []string{}
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("confinement self check failed (exit %d): %s", ee.ExitCode(), trimOut(out))
		}
		return fmt.Errorf("confinement self check could not start: %w", err)
	}
	return nil
}

func trimOut(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return string(b)
}
