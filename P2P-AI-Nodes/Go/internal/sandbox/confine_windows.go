//go:build windows

package sandbox

// confine_windows.go -- the job helper: how the runner bounds a job step on Windows (docs/features/sandbox-runner.md
// section "Windows").
//
// Purpose: Windows has no process groups that a kill reaches reliably and no rlimits. A job object does both: every
// process started by a member of a job is in the job too (no breakaway is allowed), the job can cap the number of
// processes and their memory, and KILL_ON_JOB_CLOSE ends every member when the job's last handle closes.
//
// How it works: the runner starts each step as its own binary under the helper name (ConfineArgv0) with the limits,
// the resolved command and its argv. The helper creates a job object, sets the limits, assigns ITSELF to the job and
// only then starts the command, so the command and all its descendants are members from their first instruction
// (no race between start and assignment). The helper holds the job's only handle. When the step ends, times out or
// is killed (killGroup terminates the helper), that handle closes and Windows ends every process left in the job.
//
// The command runs at low integrity (a copy of the helper's token with the low mandatory label, S-1-16-4096), while
// the runner and the helper stay at medium. Windows' mandatory integrity control then gives the same guarantee
// Landlock gives on Linux: a job can write only where the label is low, which is its workspace (labelWorkspace,
// called by the runner on the fresh, empty workspace), and it cannot open the runner or the helper for anything but
// a status query (no memory read or write, no handle duplication, no thread injection, no termination), so it cannot
// take the job object's handle, lift the limits, or tamper with the runner and through it with later jobs.
//
// Security controls (CWE-400, CWE-404, CWE-770, NIST SC-4, SC-6):
//   - JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: nothing in the job outlives the step.
//   - JOB_OBJECT_LIMIT_ACTIVE_PROCESS: at most MaxProcs job processes (plus the helper): no process bomb.
//   - JOB_OBJECT_LIMIT_JOB_MEMORY: the whole tree's committed memory is capped.
//   - JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: a crash ends the process instead of waiting on a dialog.
//   - No JOB_OBJECT_LIMIT_BREAKAWAY_OK / SILENT_BREAKAWAY: a job process cannot start a child outside the job.
//   - UI restrictions: no access to other processes' window handles, the clipboard, global atoms, system parameters,
//     display settings, desktops, or ExitWindows.
//   - Low integrity (CWE-284, CWE-269, NIST AC-6, SC-39): no write to anything not labelled low, no write or read
//     access to medium processes (the runner, the helper); window messages to medium windows are blocked (UIPI).
//   - Fail closed: if any step of the setup fails the command is not started (exit 126); fixed messages that echo no
//     argument (CWE-209, CWE-117).
//   - The job's environment is the runner's: the command gets the environment the runner built explicitly, never the
//     token's default user environment (CWE-526, CWE-427; fixed 2026-11-12). The helper itself gets the job's own
//     variables under a prefix, so none of them is a setting of the helper (CWE-15; jobenv.go, 2026-12-22).
//
// Dependencies: Go standard library only (kernel32.dll and advapi32.dll through syscall.NewLazyDLL).

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// Job object constants (winnt.h).
const (
	jobObjectLimitActiveProcess           = 0x00000008
	jobObjectLimitJobMemory               = 0x00000200
	jobObjectLimitDieOnUnhandledException = 0x00000400
	jobObjectLimitKillOnJobClose          = 0x00002000

	jobObjectBasicUIRestrictionsClass = 4 // JobObjectBasicUIRestrictions
	jobObjectExtendedLimitInfoClass   = 9 // JobObjectExtendedLimitInformation
	jobObjectUILimitHandles           = 0x0001
	jobObjectUILimitReadClipboard     = 0x0002
	jobObjectUILimitWriteClipboard    = 0x0004
	jobObjectUILimitSystemParameters  = 0x0008
	jobObjectUILimitDisplaySettings   = 0x0010
	jobObjectUILimitGlobalAtoms       = 0x0020
	jobObjectUILimitDesktop           = 0x0040
	jobObjectUILimitExitWindows       = 0x0080
	jobObjectUILimitAll               = 0x00FF
	maxJobProcs                       = 65536
	maxJobMemoryMB                    = 1 << 20 // 1 TiB, far above any VM

	// Mandatory integrity control (winnt.h, aclapi.h, sddl.h).
	lowIntegritySID          = "S-1-16-4096" // SECURITY_MANDATORY_LOW_RID
	seGroupIntegrity         = 0x00000020    // SE_GROUP_INTEGRITY
	tokenIntegrityLevelClass = 25            // TOKEN_INFORMATION_CLASS TokenIntegrityLevel
	tokenPrimary             = 1             // TOKEN_TYPE TokenPrimary
	securityImpersonation    = 2             // SECURITY_IMPERSONATION_LEVEL SecurityImpersonation
	seFileObject             = 1             // SE_OBJECT_TYPE SE_FILE_OBJECT
	labelSecurityInformation = 0x00000010    // LABEL_SECURITY_INFORMATION
	sddlRevision1            = 1             // SDDL_REVISION_1
	seKernelObject           = 6             // SE_OBJECT_TYPE SE_KERNEL_OBJECT
	daclSecurityInformation  = 0x00000004    // DACL_SECURITY_INFORMATION
	protectedDACLInformation = 0x80000000    // PROTECTED_DACL_SECURITY_INFORMATION
	processAllButTerminate   = 0x001FFFFE    // PROCESS_ALL_ACCESS without PROCESS_TERMINATE
	// lowLabelSDDL is a low mandatory label with the no-write-up policy, inherited by every file and folder created
	// inside (OICI): what a low-integrity job may write.
	lowLabelSDDL = "S:(ML;OICI;NW;;;LW)"
)

// jobBasicLimit is JOBOBJECT_BASIC_LIMIT_INFORMATION. On amd64 and arm64 Go lays the fields out as the C structure
// does (TestJobStructSizes checks the sizes). On 386 Go aligns int64 to 4 bytes and C to 8, so the sizes differ,
// SetInformationJobObject refuses the call and the helper fails closed (exit 126); no release builds windows/386.
type jobBasicLimit struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

// ioCounters is IO_COUNTERS.
type ioCounters struct {
	ReadOperationCount, WriteOperationCount, OtherOperationCount uint64
	ReadTransferCount, WriteTransferCount, OtherTransferCount    uint64
}

// jobExtendedLimit is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type jobExtendedLimit struct {
	BasicLimitInformation jobBasicLimit
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// jobUIRestrictions is JOBOBJECT_BASIC_UI_RESTRICTIONS.
type jobUIRestrictions struct {
	UIRestrictionsClass uint32
}

// sidAndAttributes is SID_AND_ATTRIBUTES; tokenMandatoryLabel is TOKEN_MANDATORY_LABEL.
type sidAndAttributes struct {
	Sid        *syscall.SID
	Attributes uint32
}

type tokenMandatoryLabel struct {
	Label sidAndAttributes
}

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procCreateJobObjectW          = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject   = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject  = kernel32.NewProc("AssignProcessToJobObject")
	procDuplicateTokenEx          = advapi32.NewProc("DuplicateTokenEx")
	procSetTokenInformation       = advapi32.NewProc("SetTokenInformation")
	procConvertSDDLToSD           = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorSacl = advapi32.NewProc("GetSecurityDescriptorSacl")
	procSetNamedSecurityInfoW     = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetSecurityDescriptorDacl = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetSecurityInfo           = advapi32.NewProc("SetSecurityInfo")
)

// confinementName is reported in the runner's info record.
const confinementName = "job_object"

// confineArgv is the helper's argv for one step: the limits, the resolved command and the command's argv. The
// workspace is not needed on Windows (the step's directory is the helper's working directory).
func (r *Runner) confineArgv(ws, bin string, argv []string) []string {
	if r.CodexHelper != "" {
		// SECURITY: with the Codex backend every step goes through p2p-winbox-codex.exe instead of the
		// low-integrity job helper; the step's wall limit is the runner's per-step limit, so the helper
		// ends the command even if runStep's own kill only reaches this helper process (CWE-400).
		return append([]string{CodexArgv0, r.CodexHelper, strconv.Itoa(r.Limits.MaxOutputBytes),
			strconv.Itoa(r.Limits.MaxStepS), r.CodexHome, r.CodexProfile, r.HelperLog, ws, bin}, argv...)
	}
	return append([]string{ConfineArgv0, strconv.Itoa(r.JobProcs), strconv.Itoa(r.JobMemoryMB), bin}, argv...)
}

// newJob creates a job object with the step limits and returns its handle.
func newJob(procs, memMB int) (syscall.Handle, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return 0, fmt.Errorf("CreateJobObject: %w", err)
	}
	job := syscall.Handle(h)
	var lim jobExtendedLimit
	lim.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose | jobObjectLimitDieOnUnhandledException | jobObjectLimitActiveProcess
	// The helper itself is a member too.
	lim.BasicLimitInformation.ActiveProcessLimit = uint32(procs + 1)
	if memMB > 0 {
		lim.BasicLimitInformation.LimitFlags |= jobObjectLimitJobMemory
		lim.JobMemoryLimit = uintptr(memMB) << 20
	}
	if r, _, err := procSetInformationJobObject.Call(uintptr(job), jobObjectExtendedLimitInfoClass,
		uintptr(unsafe.Pointer(&lim)), unsafe.Sizeof(lim)); r == 0 {
		syscall.CloseHandle(job)
		return 0, fmt.Errorf("SetInformationJobObject(limits): %w", err)
	}
	ui := jobUIRestrictions{UIRestrictionsClass: jobObjectUILimitAll}
	if r, _, err := procSetInformationJobObject.Call(uintptr(job), jobObjectBasicUIRestrictionsClass,
		uintptr(unsafe.Pointer(&ui)), unsafe.Sizeof(ui)); r == 0 {
		syscall.CloseHandle(job)
		return 0, fmt.Errorf("SetInformationJobObject(UI): %w", err)
	}
	return job, nil
}

// lowIntegrityToken returns a primary token for starting a job command: a copy of this process's token with the low
// mandatory label. The caller closes it.
//
// SECURITY: lowering one's own integrity level needs no privilege, and CreateProcessAsUser accepts such a copy of
// the caller's token without SeAssignPrimaryTokenPrivilege (the documented way to start a low-integrity process).
// Raising it again would need SeTcbPrivilege, which a standard account does not hold (CWE-269).
func lowIntegrityToken() (syscall.Token, error) {
	cur, _ := syscall.GetCurrentProcess()
	var self syscall.Token
	if err := syscall.OpenProcessToken(cur, syscall.TOKEN_DUPLICATE|syscall.TOKEN_QUERY, &self); err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer self.Close()
	var dup syscall.Token
	access := uintptr(syscall.TOKEN_QUERY | syscall.TOKEN_DUPLICATE | syscall.TOKEN_ASSIGN_PRIMARY | syscall.TOKEN_ADJUST_DEFAULT)
	if r, _, err := procDuplicateTokenEx.Call(uintptr(self), access, 0, securityImpersonation, tokenPrimary,
		uintptr(unsafe.Pointer(&dup))); r == 0 {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	sid, err := syscall.StringToSid(lowIntegritySID)
	if err != nil {
		dup.Close()
		return 0, err
	}
	tml := tokenMandatoryLabel{Label: sidAndAttributes{Sid: sid, Attributes: seGroupIntegrity}}
	size := uint32(unsafe.Sizeof(tml)) + uint32(sid.Len())
	r, _, err := procSetTokenInformation.Call(uintptr(dup), tokenIntegrityLevelClass, uintptr(unsafe.Pointer(&tml)), uintptr(size))
	runtime.KeepAlive(sid)
	if r == 0 {
		dup.Close()
		return 0, fmt.Errorf("SetTokenInformation(integrity): %w", err)
	}
	return dup, nil
}

// labelWorkspace gives the folder dir the low mandatory label, inherited by everything later created inside it, so
// a low-integrity job can write there and nowhere else. Call it on a fresh, empty folder: the label is not pushed
// down to files that already exist.
//
// SECURITY: the runner calls it on each new workspace before any file is written (runner.go prepareWorkspace); a
// failure fails the job (fail closed). The rest of the work root stays at medium, so a job cannot reach another
// workspace or the runner's files (CWE-284, NIST AC-6).
func labelWorkspace(dir string) error {
	name, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return withSecurityDescriptor(lowLabelSDDL, func(sd uintptr) error {
		var present, defaulted int32
		var sacl uintptr
		if r, _, err := procGetSecurityDescriptorSacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&sacl)),
			uintptr(unsafe.Pointer(&defaulted))); r == 0 || present == 0 || sacl == 0 {
			return fmt.Errorf("GetSecurityDescriptorSacl: %w", err)
		}
		// SetNamedSecurityInfo returns a Win32 error code, not a BOOL.
		if rc, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(name)), seFileObject, labelSecurityInformation,
			0, 0, 0, sacl); rc != 0 {
			return labelError(syscall.Errno(rc))
		}
		return nil
	})
}

// errLabelNoRights is the answer when the account may not label a workspace. A folder on a second drive often gives
// normal accounts only "Modify"; Windows lets an account set a label only with "Full control" (the right to change
// the owner), so the person who set the runner up has to grant it.
var errLabelNoRights = errors.New("this account needs full control of the runner's work folder, \"Modify\" is not enough " +
	"(docs/features/sandbox-runner.md, Troubleshooting)")

// labelError turns the Win32 error of a refused label into an error that says what to do. code is the answer of
// SetNamedSecurityInfo and stays in the chain (errors.Is).
//
// SECURITY: the text names no path, because it can reach the requester of a job (CWE-209). The job still fails: a
// missing right is never worked around by running without the label (fail closed, CWE-636).
func labelError(code syscall.Errno) error {
	if code == syscall.ERROR_ACCESS_DENIED {
		return fmt.Errorf("SetNamedSecurityInfo(label): %w: %w", code, errLabelNoRights)
	}
	return fmt.Errorf("SetNamedSecurityInfo(label): %w", code)
}

// protectProcess replaces this process's DACL so that its own account may do everything to it except end it, while
// SYSTEM and Administrators keep full access (the VM's scheduled task stops and restarts the runner as SYSTEM).
//
// SECURITY: mandatory integrity control already keeps a low-integrity job from reading, writing, suspending or
// injecting into the runner, but Windows lets a lower integrity level end a process (PROCESS_TERMINATE is not in the
// process type's write mapping; the PC test found it, HistoryTest area sandbox-windows). A job that ends the runner
// would leave its own processes running while a restarted runner takes the next job. Without PROCESS_TERMINATE in
// the DACL, and with no WRITE_DAC for a low process (no write up), a job cannot end the runner (CWE-284, NIST SC-6).
func protectProcess() error {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("OpenProcessToken: %w", err)
	}
	u, err := tok.GetTokenUser()
	if err != nil {
		tok.Close()
		return fmt.Errorf("GetTokenUser: %w", err)
	}
	sid, err := u.User.Sid.String()
	tok.Close()
	if err != nil {
		return err
	}
	sddl := fmt.Sprintf("D:P(A;;0x%08X;;;%s)(A;;GA;;;SY)(A;;GA;;;BA)", processAllButTerminate, sid)
	return withSecurityDescriptor(sddl, func(sd uintptr) error {
		var present, defaulted int32
		var dacl uintptr
		if r, _, err := procGetSecurityDescriptorDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)),
			uintptr(unsafe.Pointer(&defaulted))); r == 0 || present == 0 || dacl == 0 {
			return fmt.Errorf("GetSecurityDescriptorDacl: %w", err)
		}
		cur, _ := syscall.GetCurrentProcess()
		if rc, _, _ := procSetSecurityInfo.Call(uintptr(cur), seKernelObject, daclSecurityInformation|protectedDACLInformation,
			0, 0, dacl, 0); rc != 0 {
			return fmt.Errorf("SetSecurityInfo(process DACL): %w", syscall.Errno(rc))
		}
		return nil
	})
}

// withSecurityDescriptor converts an SDDL string to a security descriptor, passes it to fn and frees it.
func withSecurityDescriptor(sddl string, fn func(sd uintptr) error) error {
	p, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	if r, _, err := procConvertSDDLToSD.Call(uintptr(unsafe.Pointer(p)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptor: %w", err)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	return fn(sd)
}

// ConfineExec is the helper mode: args are the process limit, the memory limit in MB (0 = none), the resolved
// command path and the command's argv. It returns the command's exit code, 126 when the job object could not be set
// up (the command did not run) or 127 when the command could not be started.
func ConfineExec(args []string) int {
	if len(args) < 4 || args[2] == "" {
		fmt.Fprintln(os.Stderr, "p2psandbox: job helper: bad arguments")
		return 126
	}
	procs, err1 := strconv.Atoi(args[0])
	memMB, err2 := strconv.Atoi(args[1])
	if err1 != nil || err2 != nil || procs < 1 || procs > maxJobProcs || memMB < 0 || memMB > maxJobMemoryMB {
		fmt.Fprintln(os.Stderr, "p2psandbox: job helper: bad limits")
		return 126
	}
	job, err := newJob(procs, memMB)
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: job helper: the job object could not be created")
		return 126
	}
	// SECURITY: the job's only handle; it closes when this process ends, however it ends (KILL_ON_JOB_CLOSE).
	cur, _ := syscall.GetCurrentProcess()
	if r, _, _ := procAssignProcessToJobObject.Call(uintptr(job), uintptr(cur)); r == 0 {
		fmt.Fprintln(os.Stderr, "p2psandbox: job helper: could not join the job object")
		return 126
	}
	// SECURITY: the command and everything it starts run at low integrity (see the file header); no low token, no run.
	low, err := lowIntegrityToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: job helper: the low-integrity token could not be made")
		return 126
	}
	cmd := exec.Command(args[2])
	cmd.Args = args[3:]
	// SECURITY: pass on exactly the environment the runner built for the job (runner.go environ: the fixed PATH, TEMP
	// and profile folders in the workspace, plus the job's env, which reached this helper under a prefix, jobenv.go).
	// Left nil, os/exec would build the child's environment from the token (CreateEnvironmentBlock), i.e. the
	// account's own registry variables and PATH, dropping the fixed entries and the job's env and showing the job
	// whatever the account keeps in its environment (CWE-526, CWE-427). Found by the PC test of part 3d (rd39,
	// 2026-11-12).
	cmd.Env = unpackJobEnv(os.Environ())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow, Token: low}
	err = cmd.Start()
	low.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: job helper: the command could not be started")
		return 127
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitCode()
	default:
		return 127
	}
}

// ConfineCheck runs the helper once, end to end, from the runner binary exe: it sets up a job object, joins it and
// starts exe at low integrity as ConfineCheckArgv0, which exits 0 at once. It also labels a fresh folder under the
// work root ws as a workspace would be. It reports whether jobs can be bounded here.
func ConfineCheck(exe, ws string) error {
	probe, err := os.MkdirTemp(ws, "check-")
	if err != nil {
		return fmt.Errorf("job helper self check: cannot make a folder in the work root: %w", err)
	}
	lerr := labelWorkspace(probe)
	_ = os.RemoveAll(probe)
	if lerr != nil {
		return fmt.Errorf("job helper self check: cannot give a workspace the low integrity label: %w", lerr)
	}
	cmd := exec.Command(exe)
	cmd.Args = []string{ConfineArgv0, "4", "0", exe, ConfineCheckArgv0}
	cmd.Env = []string{"SystemRoot=" + systemRoot()}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("job helper self check failed (exit %d): %s", ee.ExitCode(), trimOut(out))
		}
		return fmt.Errorf("job helper self check could not start: %w", err)
	}
	return nil
}

// trimOut shortens helper output for an error message.
func trimOut(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return string(b)
}
