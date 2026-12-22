//go:build windows

package sandbox

// sys_windows.go -- process isolation helpers for the sandbox runner on Windows (the "with Windows" release's VM,
// docs/features/volunteer-windows-vm.md; docs/features/sandbox-runner.md section "Windows").
//
// Purpose: the Linux runner relies on process groups, rlimits, prctl and a network namespace (sys_linux.go). Windows
// has none of these, so this file gives the runner the Windows equivalents:
//   - Every job step runs through the job helper (confine_windows.go), which puts itself and everything it starts
//     into a Windows job object with KILL_ON_JOB_CLOSE, a process count limit, a memory limit and UI restrictions.
//     Killing the helper closes the job's only handle, so the whole tree goes with it (CWE-400, CWE-404).
//   - The job command runs at low integrity and each workspace gets the low integrity label before anything is
//     written (prepareWorkspace), so a job writes only in its workspace and cannot open the runner (CWE-284).
//   - After a job, with KillAll (the runner's own dedicated Windows account, as in the VM), every other process of
//     that account is terminated, so a process a job started outside the job object (for example through WMI)
//     does not survive into the next job (CWE-404), and the account's low-integrity profile stores are emptied.
//   - CheckNoNetwork() refuses to start unless Windows Firewall is on with outbound connections blocked by
//     default in every profile and no outbound allow rule is enabled but the DHCP client's, since a rule that lets
//     a program out lets a job that starts it out too (NIST SC-7: jobs get no network; the runner's own port is an
//     inbound rule).
//   - Harden() turns off Windows error dialogs, which would otherwise hold a crashed job open.
//
// Trust boundary: job processes run as the runner's account and are untrusted. Nothing here reads job output.
// Dependencies: Go standard library only (syscall, kernel32.dll and advapi32.dll through syscall.NewLazyDLL); no
// x/sys module, so the node module keeps no third-party dependency.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// oNoFollow is 0: Windows has no O_NOFOLLOW. Files are opened only after Lstat showed a regular file and after
// reap, when no job process is left to swap it (runner.go collect, CWE-59).
const oNoFollow = 0

// Windows API constants (winbase.h, winnt.h, tlhelp32.h). Not all are exported by package syscall.
const (
	createNewProcessGroup = 0x00000200 // CREATE_NEW_PROCESS_GROUP
	createNoWindow        = 0x08000000 // CREATE_NO_WINDOW

	semFailCriticalErrors = 0x0001 // SEM_FAILCRITICALERRORS
	semNoGPFaultErrorBox  = 0x0002 // SEM_NOGPFAULTERRORBOX
	semNoOpenFileErrorBox = 0x8000 // SEM_NOOPENFILEERRORBOX

	processTerminate               = 0x0001 // PROCESS_TERMINATE
	processQueryLimitedInformation = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
	tokenElevationClass            = 20     // TOKEN_INFORMATION_CLASS TokenElevation
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procSetErrorMode   = kernel32.NewProc("SetErrorMode")
	procRegDeleteTreeW = advapi32.NewProc("RegDeleteTreeW")
)

// setProcAttrs starts a step in its own process group and without a console window. The tree is bounded by the job
// object of the helper the step runs in (confine_windows.go), not by the group.
func setProcAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNewProcessGroup | createNoWindow}
}

// killGroup terminates the step's process. When the step runs through the job helper (always, in the runner),
// that closes the job object's only handle, and KILL_ON_JOB_CLOSE ends every process in the job.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// termGroup is killGroup on Windows: a console process group cannot be asked to stop without a shared console.
func termGroup(cmd *exec.Cmd) { killGroup(cmd) }

// reap removes every process the job left behind. With KillAll it terminates every process that belongs to the
// runner's own account, except the runner and the console host it was given. Only safe on a dedicated account
// (the VM's runner account): on a desktop account it would end the user's programs, so KillAll is off unless the
// operator turns it on (cmd/p2psandbox, P2P_SANDBOX_KILL_ALL).
//
// SECURITY: a job can start processes outside its job object (WMI, the Task Scheduler); this ends them before the
// next job sees its workspace (CWE-404, NIST SC-4).
func (r *Runner) reap() {
	if !r.KillAll {
		return
	}
	self := uint32(os.Getpid())
	mine, err := processUserSID(self)
	if err != nil {
		return
	}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		pid := pe.ProcessID
		if pid == self || pid == 0 {
			continue
		}
		// The runner's own console host (conhost.exe) is started for it by the system; ending it would break the
		// runner's standard handles. A job's console hosts are children of the job's processes, not of the runner.
		if pe.ParentProcessID == self && strings.EqualFold(syscall.UTF16ToString(pe.ExeFile[:]), "conhost.exe") {
			continue
		}
		if sid, err := processUserSID(pid); err != nil || sid != mine {
			continue
		}
		if h, err := syscall.OpenProcess(processTerminate, false, pid); err == nil {
			_ = syscall.TerminateProcess(h, 1)
			_ = syscall.CloseHandle(h)
		}
	}
	clearLowStores()
}

// maxLowEntries bounds the work clearLowStores does after one job (CWE-400), as maxShmEntries does on Linux.
const maxLowEntries = 10000

// clearLowStores empties the places in the runner account's profile that a low-integrity process may write by
// default: AppData\LocalLow, AppData\Local\Temp\Low and the registry key HKCU\Software\AppDataLow. Only with KillAll
// (a dedicated account), after every job process is gone, so nothing can race it. Errors are ignored: the next
// job's cleanup tries again.
//
// SECURITY: these are the cross-job channels the low integrity label leaves open (NIST SC-4, CWE-212); os.RemoveAll
// removes a junction itself and never follows it (CWE-59). Other low-labelled folders that programs may create in the
// profile are not cleared here; the VM's runner account never logs on interactively, so it has none of them
// (docs/features/sandbox-runner.md, "Windows", limitations).
func clearLowStores() {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return
	}
	home, err := tok.GetUserProfileDirectory()
	tok.Close()
	if err != nil || !filepath.IsAbs(home) {
		return
	}
	for _, dir := range []string{filepath.Join(home, `AppData\LocalLow`), filepath.Join(home, `AppData\Local\Temp\Low`)} {
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(maxLowEntries)
		_ = d.Close()
		for _, n := range names {
			_ = os.RemoveAll(filepath.Join(dir, n))
		}
	}
	sub, err := syscall.UTF16PtrFromString(`Software\AppDataLow`)
	if err != nil {
		return
	}
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, sub, 0, syscall.KEY_ALL_ACCESS, &key) != nil {
		return
	}
	// RegDeleteTree with no subkey name deletes every subkey and value and keeps the key itself.
	procRegDeleteTreeW.Call(uintptr(key), 0)
	_ = syscall.RegCloseKey(key)
}

// processUserSID returns the string SID of the account a process runs as.
func processUserSID(pid uint32) (string, error) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var tok syscall.Token
	if err := syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

// HardenOptions are the limits the runner applies. On Windows MaxProcs and MaxJobMemoryMB are applied per job by
// the job helper (confine_windows.go); MaxOpenFiles and MaxFileBytes have no per-process equivalent and are not used
// (the VM's disk size bounds what a job can write).
type HardenOptions struct {
	MaxOpenFiles   uint64
	MaxFileBytes   uint64
	MaxProcs       uint64
	MaxJobMemoryMB uint64
}

// Harden turns off Windows error dialogs for the runner and every process it starts (the mode is inherited), so a
// crashing job ends instead of waiting for a click on a desktop nobody sees (CWE-400), and takes PROCESS_TERMINATE
// out of the runner's own DACL (protectProcess). It fails closed.
func Harden(o HardenOptions) error {
	if o.MaxProcs < 1 {
		return errors.New("MaxProcs must be at least 1")
	}
	procSetErrorMode.Call(uintptr(semFailCriticalErrors | semNoGPFaultErrorBox | semNoOpenFileErrorBox))
	// SECURITY: a job may not end the runner (confine_windows.go protectProcess). Fails closed.
	if err := protectProcess(); err != nil {
		return fmt.Errorf("cannot protect the runner process: %w", err)
	}
	return nil
}

// CleanStart ends what an earlier run of the runner may have left behind, before the runner serves: with KillAll,
// every other process of its account (a job's processes outlive a runner that stopped mid-job, since the job objects
// belong to the helpers), and then every workspace left in the work root. Errors are ignored; what cannot be removed
// now is tried again at the next start.
//
// SECURITY: a leftover low-integrity process could otherwise write into the next job's workspace, which is labelled
// low too (CWE-668, NIST SC-4).
func (r *Runner) CleanStart() {
	r.reap()
	d, err := os.Open(r.WorkRoot)
	if err != nil {
		return
	}
	names, _ := d.Readdirnames(maxLowEntries)
	_ = d.Close()
	for _, n := range names {
		if strings.HasPrefix(n, "job-") || strings.HasPrefix(n, "session-") || strings.HasPrefix(n, "check-") {
			_ = os.RemoveAll(filepath.Join(r.WorkRoot, n))
		}
	}
}

// firewallLineRe is a profile line of the firewall query below: profile name, Enabled, DefaultOutboundAction;
// firewallAllowRe is an enabled outbound allow rule, by its Name (not its display name); firewallEnd ends the output.
// The values are PowerShell enum names and rule names, the same in every display language.
var (
	firewallLineRe  = regexp.MustCompile(`^(Domain|Private|Public) (True|False) ([A-Za-z]+)$`)
	firewallAllowRe = regexp.MustCompile(`^OutboundAllow (.{1,256})$`)
)

const firewallEnd = "End"

// firewallAllowedOutbound are the only enabled outbound allow rules a runner host may have: the built-in DHCP
// client rule, which matches the DHCP service alone (its service SID), not a program a job can start.
var firewallAllowedOutbound = map[string]bool{"CoreNet-DHCP-Out": true}

// firewallQuery prints the effective profile settings, then the Name of every enabled outbound allow rule in the
// local store and in group policy, then End. Rules by program are the reason the rules are checked: a rule that
// lets some program out (a browser, a tool) would let a job that starts that program out too.
const firewallQuery = `Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { '{0} {1} {2}' -f $_.Name, $_.Enabled, $_.DefaultOutboundAction }; ` +
	`@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue) + ` +
	`@(Get-NetFirewallRule -PolicyStore RSOP -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue) | ` +
	`ForEach-Object { 'OutboundAllow ' + $_.Name }; 'End'`

// systemRootRe is the only form of %SystemRoot% that is used (systemRoot).
var systemRootRe = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9 ._\\-]{1,200}$`)

// systemRoot is Windows' own folder: %SystemRoot% of the runner when it has the usual form, else C:\Windows.
//
// SECURITY: the runner starts Windows' own programs (PowerShell, curl, whoami, cmd) by their full path below this
// folder and never through a search path (CWE-426, CWE-427).
func systemRoot() string {
	if root := os.Getenv("SystemRoot"); systemRootRe.MatchString(root) {
		return root
	}
	return `C:\Windows`
}

// CheckNoNetwork returns an error unless Windows Firewall is on in the domain, private and public profiles with
// outbound connections blocked by default, and no outbound allow rule is enabled (in the local store or group
// policy) except the DHCP client's. Jobs then cannot open connections. The runner needs no outbound rule; its own
// port is an inbound rule (deploy/volunteer/windows/oem/install.bat).
//
// SECURITY: fail closed: any error, a missing profile or end line, or an unexpected line is a refusal (NIST SC-7,
// CWE-636). PowerShell runs from its absolute path under %SystemRoot%, with no profile, a fixed command and a 30 s
// limit.
func CheckNoNetwork() error {
	ps := filepath.Join(systemRoot(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", firewallQuery)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cannot read the Windows Firewall settings (Get-NetFirewallProfile, Get-NetFirewallRule): %w", err)
	}
	return checkFirewall(out.Bytes())
}

// maxFirewallOutput bounds the query's output (a desktop with every default rule prints a few KiB).
const maxFirewallOutput = 256 << 10

// checkFirewall checks the query's output: each of the three profiles exactly once, enabled, outbound Block; no
// outbound allow rule outside firewallAllowedOutbound; the end line last.
func checkFirewall(out []byte) error {
	if len(out) > maxFirewallOutput {
		return errors.New("unexpected output from the Windows Firewall query")
	}
	seen := map[string]bool{}
	var extra []string
	ended := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if ended {
			return errors.New("unexpected output from the Windows Firewall query")
		}
		if line == firewallEnd {
			ended = true
			continue
		}
		if m := firewallAllowRe.FindStringSubmatch(line); m != nil {
			if !firewallAllowedOutbound[m[1]] {
				extra = append(extra, m[1])
			}
			continue
		}
		m := firewallLineRe.FindStringSubmatch(line)
		if m == nil || seen[m[1]] {
			return errors.New("unexpected output from the Windows Firewall query")
		}
		seen[m[1]] = true
		if m[2] != "True" || m[3] != "Block" {
			return fmt.Errorf("Windows Firewall profile %s must be on with outbound connections blocked (netsh advfirewall set allprofiles state on; netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound)", m[1])
		}
	}
	if sc.Err() != nil || !ended {
		return errors.New("the Windows Firewall query did not finish")
	}
	for _, p := range []string{"Domain", "Private", "Public"} {
		if !seen[p] {
			return fmt.Errorf("Windows Firewall profile %s is missing from Get-NetFirewallProfile", p)
		}
	}
	if len(extra) > 0 {
		// The first name only: rule names come from the machine's operator, and the count tells the rest.
		return fmt.Errorf("Windows Firewall has %d enabled outbound allow rule(s), such as %q; a job could start the program a rule lets out. Disable them (Get-NetFirewallRule -Direction Outbound -Action Allow | Disable-NetFirewallRule)", len(extra), extra[0])
	}
	return nil
}

// CheckNotElevated returns an error when the runner runs with an elevated (administrator) token or as one of the
// service accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE), which hold privileges such as impersonation that let a
// job become SYSTEM (CWE-250, NIST AC-6). The runner must run as a dedicated standard account.
func CheckNotElevated() error {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("cannot open the process token: %w", err)
	}
	defer tok.Close()
	var elevated uint32
	var n uint32
	if err := syscall.GetTokenInformation(tok, tokenElevationClass, (*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &n); err != nil {
		return fmt.Errorf("cannot read the token's elevation: %w", err)
	}
	if elevated != 0 {
		return errors.New("refusing to run elevated; run as a dedicated standard (non-administrator) account")
	}
	u, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("cannot read the token's user: %w", err)
	}
	sid, err := u.User.Sid.String()
	if err != nil {
		return fmt.Errorf("cannot read the token's user: %w", err)
	}
	switch sid {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20":
		return errors.New("refusing to run as a service account (SYSTEM, LOCAL SERVICE, NETWORK SERVICE); use a dedicated standard account")
	}
	return nil
}

// Supported reports whether this platform can run the sandbox.
func Supported() bool { return true }

// LandlockABI is 0 on Windows: confinement is the job object (confine_windows.go).
func LandlockABI() int { return 0 }

// ownedBy is false on Windows (there is no /dev/shm to clear), so clearShm removes nothing.
func ownedBy(os.FileInfo, int) bool { return false }

// isExecutable reports whether a file found on PATH may be started: on Windows a regular .exe or .com file (no exec
// bit exists). Batch files are not started directly: a job runs them through cmd.exe /c itself.
func isExecutable(fi os.FileInfo, name string) bool {
	if !fi.Mode().IsRegular() {
		return false
	}
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".exe" || ext == ".com"
}

// lookCandidates are the names lookPath tries for name: as given when it has an extension, else with .exe and .com.
func lookCandidates(name string) []string {
	if filepath.Ext(name) != "" {
		return []string{name}
	}
	return []string{name + ".exe", name + ".com"}
}

// hasPathSeparator reports whether argv[0] names a path rather than a command to find on PATH.
func hasPathSeparator(s string) bool { return strings.ContainsAny(s, `/\`) }

// DefaultWindowsPath is the job PATH on Windows when the operator sets none (cmd/p2psandbox P2P_SANDBOX_PATH).
const DefaultWindowsPath = `C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0`

// platformEnv is what Windows programs expect to find: the system folders, and a home, temp and app-data folders
// inside the workspace, so a job writes nowhere else by default.
func platformEnv(ws string) []string {
	root := systemRoot()
	tmp := filepath.Join(ws, ".tmp")
	return []string{"SystemRoot=" + root, "windir=" + root, "ComSpec=" + filepath.Join(root, `System32\cmd.exe`),
		"PATHEXT=.COM;.EXE;.BAT;.CMD", "TEMP=" + tmp, "TMP=" + tmp, "USERPROFILE=" + ws,
		"APPDATA=" + filepath.Join(tmp, "AppData"), "LOCALAPPDATA=" + filepath.Join(tmp, "LocalAppData")}
}

// platformReservedEnv reports whether a job's environment entry would replace a fixed one (jobenv.go
// windowsReservedEnv; names are compared without case).
func platformReservedEnv(k string) bool { return windowsReservedEnv[strings.ToUpper(k)] }

// prepareWorkspace gives a new, empty workspace the low integrity label (confine_windows.go labelWorkspace), so a
// job, which runs at low integrity, can write inside it and nowhere else.
func prepareWorkspace(ws string) error { return labelWorkspace(ws) }
