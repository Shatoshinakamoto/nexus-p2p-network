package sandbox

// jobenv.go -- keeps a job's environment variables apart from the settings of the programs that start the job's
// commands (docs/features/sandbox-runner.md "Job environment", docs/features/codex-windows-sandbox.md section 3).
//
// Why: up to two programs of ours stand between the runner and a job's command: the runner binary in a helper mode
// (confine.go) and, for the Windows helper backends, p2p-winbox-codex.exe or p2p-nativebox.exe. They are not confined
// yet when they start, and they, their language runtimes and their libraries can take settings from environment
// variables. A job chooses its own variables, so none of them may arrive there as a setting.
//
// How it works:
//  1. The runner starts its own helper modes with packJobEnv: the names the runner itself sets for every job stay as
//     they are, every other name travels under jobEnvPrefix. The helper mode takes the prefix off again
//     (unpackJobEnv) only to build the command's environment, so the command sees exactly what the runner built.
//  2. A backend's helper program gets helperEnv: an allow-list of the runner's own names and nothing of the job.
//  3. The command's variables reach a helper program only inside its request, as data. Names that the sandbox library
//     behind the helper would read as its own settings are left out there (sandboxSetting); the helper applies the
//     same rule again (winbox-codex contract.rs), and both sides are tested with one list of names
//     (winbox-codex/testdata/env-names.json).
//
// Trust boundaries: names and values of a job come from a gateway-signed job and are untrusted.
//
// Security controls: untrusted names travel in a channel of their own (CWE-15, CWE-454, CWE-20); allow-list for the
// helper programs (NIST AC-6, CM-7); names are compared without case, as Windows compares them (CWE-178); a helper's
// temporary folder is never one that a job can write (CWE-379).
//
// Dependencies: Go standard library only. No build tag: the rules are the same everywhere and are tested on Linux too.

import "strings"

// jobEnvPrefix marks a job's own variable while it passes through one of the runner's helper modes.
const jobEnvPrefix = "P2PJOB_"

// runnerEnvNames are the names the runner sets itself for every job (runner.go environ, sys_windows.go platformEnv),
// in upper case.
var runnerEnvNames = map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true,
	"P2P_SANDBOX": true, "SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true, "TEMP": true, "TMP": true,
	"USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true}

// windowsReservedEnv are the names a job cannot set on Windows, in upper case: the runner's own (runnerEnvNames) and
// three that Unix tools take from the system. Windows compares names without case, and of two entries that differ only
// in case the last one wins.
var windowsReservedEnv = func() map[string]bool {
	m := map[string]bool{"PWD": true, "SHELL": true, "USER": true}
	for k := range runnerEnvNames {
		m[k] = true
	}
	return m
}()

// packJobEnv is env (KEY=value lines, as Runner.environ builds them) for one of the runner's own helper modes: the
// runner's names unchanged, every other name under jobEnvPrefix. The order stays.
//
// SECURITY: this is what the helper process is started with, so its runtime and libraries see no name that a job chose
// (CWE-15, CWE-454).
func packJobEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue // environ never builds such a line
		}
		if !runnerEnvNames[strings.ToUpper(k)] {
			kv = jobEnvPrefix + kv
		}
		out = append(out, kv)
	}
	return out
}

// unpackJobEnv turns the environment a helper mode was started with (packJobEnv) back into the one the runner built
// for the command. The prefix comes off once, so a job's name that starts with it stays as the job wrote it.
//
// SECURITY: fail closed (CWE-454): a line that is neither the runner's nor under the prefix is dropped, and a name
// under the prefix can never stand in for one of the runner's own.
func unpackJobEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		rest, fromJob := strings.CutPrefix(kv, jobEnvPrefix)
		k, _, ok := strings.Cut(rest, "=")
		if !ok || k == "" {
			continue // Windows keeps per-drive folders in lines such as "=C:=C:\x"
		}
		if runnerName := runnerEnvNames[strings.ToUpper(k)]; runnerName != fromJob {
			out = append(out, rest) // the runner's own name as it is, or a job's name from under the prefix
		}
	}
	return out
}

// helperEnv is the environment of a backend's helper program (p2p-winbox-codex.exe, p2p-nativebox.exe), made from the
// one its helper mode got (packed: packJobEnv). home and profile are the runner's own %LOCALAPPDATA% and %USERPROFILE%
// (Runner.CodexHome, CodexProfile): the helper keeps its one-time set-up under the first, and its library protects the
// second as the user's profile.
//
// SECURITY: an allow-list (NIST AC-6, CM-7): the search path and Windows' own folders, all set by the runner. The
// folders that point into the job's workspace (HOME, TEMP, APPDATA and the like) are left out or replaced by the
// runner's own, because the helper is not confined and a job may write in its workspace (CWE-379).
func helperEnv(environ []string, home, profile string) []string {
	out := make([]string, 0, 9)
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT":
			out = append(out, kv)
		}
	}
	tmp := strings.TrimRight(home, `\/`) + `\Temp` // where Windows keeps an account's temporary files
	return append(out, "TEMP="+tmp, "TMP="+tmp, "LOCALAPPDATA="+home, "USERPROFILE="+profile)
}

// nativeEnv is env for the native Linux helpers (native.go, codex_linux.go), which are programs of their own and hand
// their environment to the command unchanged.
//
// SECURITY: the names glibc takes tuning from are left out, because these helpers, and a system bubblewrap they may
// start, are not confined yet (CWE-15). LD_ names are refused with the job already (spec.go). A command that needs
// such a setting can still get it through env(1).
func nativeEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, "GLIBC_") {
			out = append(out, kv)
		}
	}
	return out
}

// sandboxSetting reports whether the sandbox library behind a Windows helper backend would read name as a setting of
// its own: its own names (CODEX_..., SBX_...) and proxy names (..._PROXY). Jobs have no network there, so a proxy is
// of no use to them either way.
//
// SECURITY: matched by family instead of by a list of today's names, so that a name a later version adds is covered
// too, and without case (CWE-178). winbox-codex/src/contract.rs is_library_setting is the same rule.
func sandboxSetting(name string) bool {
	n := strings.ToUpper(name)
	return strings.HasPrefix(n, "CODEX_") || strings.HasPrefix(n, "SBX_") || strings.HasSuffix(n, "_PROXY")
}
