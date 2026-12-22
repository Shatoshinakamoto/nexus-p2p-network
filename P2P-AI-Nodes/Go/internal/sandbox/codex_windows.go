//go:build windows

package sandbox

// codex_windows.go -- the Windows half of the Codex backend (ADR-036): the "p2psandbox-codex"
// helper mode that runs one job step through p2p-winbox-codex.exe, and the start-up check.
//
// How a step runs: runStep starts the runner binary as CodexArgv0 (confineArgv), with the step's
// environment (the job's own variables under a prefix, jobenv.go) and folder. That helper builds the
// request (codex.go), runs p2p-winbox-codex.exe with it on stdin, then writes the command's decoded
// stdout and stderr to its own and exits with the command's exit code, so runStep's capture, caps and
// timing work exactly as for the job helper.
//
// Security controls:
//   - The helper program is the operator's absolute path, checked at start-up (cmd/p2psandbox);
//     it is started with an argument list, no shell (CWE-78), in its own folder and with an
//     environment that holds nothing of the job (helperEnv; CWE-15, CWE-427, CWE-454): it runs as the
//     desktop user outside the sandbox.
//   - Its answer is read with a size bound (CWE-400) and only the documented fields are used.
//   - A refusal or failure of the helper is exit 126 ("the command did not run"), never a pass. The step's
//     output gets a fixed text and the stable code; the helper's own words go to the runner's log
//     (CWE-209).
//   - The start-up check proves the backend works end to end before any job: setup is complete,
//     and a probe command really runs as a different account than the runner's (fail closed).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// codexResponseMax bounds the helper's answer: two base64 streams of at most maxOut bytes plus JSON.
func codexResponseMax(maxOut int64) int64 { return maxOut*3 + (64 << 10) }

// CodexExec is the helper mode: args are the helper path, the per-stream cap, the wall time in
// seconds, the runner's own %LOCALAPPDATA% and %USERPROFILE% (Runner.CodexHome, CodexProfile), the runner's log
// file or "" (Runner.HelperLog), the workspace, the resolved command and the command's argv (argv[0] included, as
// confineArgv passes it).
// Exit codes: the command's own, 126 when the helper refused or failed (the reason code goes to
// stderr), 127 when the program is not an .exe or the helper could not be started.
func CodexExec(args []string) int {
	if len(args) < 9 {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper: bad arguments")
		return 126
	}
	helper, home, profile, logFile, ws, bin := args[0], args[3], args[4], args[5], args[6], args[7]
	// SECURITY: both folders come from the runner (confineArgv), not from the job; still only plain
	// absolute paths are accepted, so a bad value fails closed instead of pointing elsewhere.
	if !plainAbs(home) || !plainAbs(profile) {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper: bad home folder")
		return 126
	}
	maxOut, err1 := strconv.ParseInt(args[1], 10, 64)
	wallS, err2 := strconv.ParseInt(args[2], 10, 64)
	if err1 != nil || err2 != nil || maxOut < 1 || wallS < 1 {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper: bad limits")
		return 126
	}
	// SECURITY: .bat/.cmd would be re-parsed by cmd.exe (CWE-78, CWE-88); the helper refuses them too.
	if !strings.EqualFold(filepath.Ext(bin), ".exe") {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex backend runs .exe programs only")
		return 127
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper: no working folder")
		return 126
	}
	// args[8:] is the step's argv with its own argv[0]; buildCodexRequest drops argv[0] (bin
	// replaces it), so the program never sees its name twice.
	req, err := buildCodexRequest(HelperBackend(helper), ws, cwd, bin, args[8:], unpackJobEnv(os.Environ()), wallS, maxOut)
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper: request could not be built")
		return 126
	}
	// The helper has its own wall limit; this context only stops a helper that hangs past it.
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(wallS+60)*time.Second)
	defer cancel()
	// The helper process (not the job) gets the runner's LOCALAPPDATA and USERPROFILE (Runner.CodexHome);
	// the job's own environment is the one inside req.
	detail := &capWriter{max: helperDetailMax}
	resp, code := callCodexHelper(ctx, helper, req, maxOut, helperEnv(os.Environ(), home, profile), detail)
	// SECURITY: this process's stderr is the step's output, so the helper's own words go to the runner's log instead
	// (CWE-209, CWE-532).
	logHelperDetail(logFile, helper, bin, args[8:], detail.buf.Bytes())
	if code != 0 {
		return code
	}
	out, _ := base64.StdEncoding.DecodeString(resp.StdoutB64)
	errb, _ := base64.StdEncoding.DecodeString(resp.StderrB64)
	_, _ = os.Stdout.Write(out)
	_, _ = os.Stderr.Write(errb)
	if resp.TimedOut {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex backend: the command hit its time limit")
		return 124
	}
	if resp.OutputLimited {
		// SECURITY: a stopped command is reported as such, never as a clean exit (CWE-400, CWE-754).
		fmt.Fprintln(os.Stderr, "p2psandbox: codex backend: the command was stopped because its output passed the memory bound")
	}
	return *resp.ExitCode
}

// plainAbs reports whether p is an absolute path without list separators or NUL.
func plainAbs(p string) bool { return filepath.IsAbs(p) && !strings.ContainsAny(p, ";\x00") }

// ownHelperEnv is the helper's environment for the start-up check, which runs in the runner process itself: the same
// allow-list as for a step (helperEnv), so that the check proves what the steps will use.
func ownHelperEnv() []string {
	return helperEnv(os.Environ(), os.Getenv("LOCALAPPDATA"), os.Getenv("USERPROFILE"))
}

// probeHelper runs one request of the start-up check. The runner's stderr is its log, so the helper's own words may
// go there unchanged.
func probeHelper(ctx context.Context, helper string, req []byte, maxOut int64) (codexResponse, int) {
	return callCodexHelper(ctx, helper, req, maxOut, ownHelperEnv(), os.Stderr)
}

// callCodexHelper runs the helper once with req on stdin and env as its whole environment (helperEnv); its own
// messages (which can name local paths) go to detail. code is 0 with a usable response, or the exit code CodexExec
// should return.
//
// SECURITY: the helper starts in its own folder. The request names the command's folder, which a job can write and
// from which an unconfined program must not load anything (CWE-427).
func callCodexHelper(ctx context.Context, helper string, req []byte, maxOut int64, env []string, detail io.Writer) (codexResponse, int) {
	var resp codexResponse
	cmd := exec.CommandContext(ctx, helper, helperArgs(helper)...)
	cmd.Env, cmd.Dir = env, filepath.Dir(helper)
	cmd.Stdin = bytes.NewReader(req)
	cmd.Stderr = detail
	// A leftover child that keeps the helper's stderr open must not hold Wait forever (CWE-400).
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper could not be started")
		return resp, 127
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper could not be started")
		return resp, 127
	}
	// SECURITY: bounded read of the answer (CWE-400).
	body, _ := io.ReadAll(io.LimitReader(stdout, codexResponseMax(maxOut)))
	_ = cmd.Wait()
	if err := json.Unmarshal(bytes.TrimSpace(body), &resp); err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox: codex helper gave no valid answer")
		return resp, 126
	}
	if !resp.OK || resp.ExitCode == nil {
		// SECURITY: only the stable code is logged here; the helper's message is fixed text (CWE-209).
		fmt.Fprintf(os.Stderr, "p2psandbox: codex helper refused or failed: %s\n", safeCode(resp.Error))
		return resp, 126
	}
	return resp, 0
}

// safeCode keeps an error code printable and short before it reaches a log (CWE-117).
func safeCode(s string) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= 40 {
			break
		}
		if c >= 'a' && c <= 'z' || c == '_' || c == '-' {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// CodexCheck verifies a Windows helper backend before the runner serves jobs.
//
// codex-elevated (p2p-winbox-codex.exe): `--check` must list it with setup complete, and a probe
// (whoami.exe) run through the backend must name a different account than the runner's own.
// windows-mxc (p2p-nativebox.exe, ADR-057): `check` must report native ProcessContainer, and a
// sandboxed command must fail to read a file in a sibling folder (MXC keeps the user's account
// but takes away every file it was not given).
// Both: a job may not write into a sibling workspace, and a loopback connection must fail.
//
// SECURITY: fail closed (NIST SI-6): a runner that would report a backend without its isolation
// actually working refuses to start.
func CodexCheck(helper, workRoot string) error {
	backend := HelperBackend(helper)
	checkArg := "--check"
	if backend == BackendWindowsMXC {
		checkArg = "check"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helper, checkArg)
	cmd.Env, cmd.Dir = ownHelperEnv(), filepath.Dir(helper) // exactly as a step starts it (callCodexHelper)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return fmt.Errorf("%s %s failed", baseName(helper), checkArg)
	}
	var chk struct {
		SetupComplete bool     `json:"setup_complete"`
		Backends      []string `json:"backends"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &chk) != nil {
		return fmt.Errorf("%s %s gave no valid answer", baseName(helper), checkArg)
	}
	has := false
	for _, b := range chk.Backends {
		has = has || b == backend
	}
	if !chk.SetupComplete || !has {
		if backend == BackendWindowsMXC {
			return errors.New("windows-mxc is not available on this computer (needs Windows 11 with the native ProcessContainer API)")
		}
		return errors.New("codex-elevated is not set up on this computer: run p2p-winbox-codex.exe --setup once")
	}
	sysroot := systemRoot()
	if backend == BackendWindowsMXC {
		if err := mxcReadProbe(helper, workRoot, sysroot); err != nil {
			return err
		}
	} else if err := codexAccountProbe(helper, workRoot, sysroot); err != nil {
		return err
	}
	if err := codexSiblingWriteProbe(helper, workRoot, sysroot); err != nil {
		return err
	}
	return codexNetworkProbe(helper, workRoot, sysroot)
}

// codexAccountProbe runs whoami.exe through codex-elevated and requires another account.
//
// SECURITY: same account = no isolation (fail closed).
func codexAccountProbe(helper, workRoot, sysroot string) error {
	probe, err := os.MkdirTemp(workRoot, "codex-probe-")
	if err != nil {
		return fmt.Errorf("probe folder: %w", err)
	}
	defer os.RemoveAll(probe)
	whoami := filepath.Join(sysroot, "System32", "whoami.exe")
	req, err := buildCodexRequest(BackendCodexElevated, probe, probe, whoami, []string{whoami},
		[]string{"PATH=" + filepath.Join(sysroot, "System32")}, 60, 4096)
	if err != nil {
		return err
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer pcancel()
	resp, code := probeHelper(pctx, helper, req, 4096)
	if code != 0 || *resp.ExitCode != 0 {
		return errors.New("the codex-elevated probe command did not run")
	}
	got, _ := base64.StdEncoding.DecodeString(resp.StdoutB64)
	me, _ := exec.Command(whoami).Output()
	if len(bytes.TrimSpace(got)) == 0 || bytes.EqualFold(bytes.TrimSpace(got), bytes.TrimSpace(me)) {
		return errors.New("the codex-elevated probe ran as the runner's own account; refusing")
	}
	return nil
}

// mxcReadProbe proves windows-mxc limits reads: the runner writes a marker file in a sibling
// folder, and a sandboxed `cmd.exe /c type` of it must not print the marker. A run that prints
// nothing at all (cmd.exe could not start) also fails, so a broken backend is never reported.
//
// SECURITY: fail closed (NIST AC-3, CWE-284).
func mxcReadProbe(helper, workRoot, sysroot string) error {
	ws, err := os.MkdirTemp(workRoot, "mxc-probe-ws-")
	if err != nil {
		return fmt.Errorf("probe folder: %w", err)
	}
	defer os.RemoveAll(ws)
	other, err := os.MkdirTemp(workRoot, "mxc-probe-other-")
	if err != nil {
		return fmt.Errorf("probe folder: %w", err)
	}
	defer os.RemoveAll(other)
	const marker = "p2p-mxc-read-probe-7c1e"
	secret := filepath.Join(other, "secret.txt")
	if err := os.WriteFile(secret, []byte(marker), 0o600); err != nil {
		return fmt.Errorf("probe file: %w", err)
	}
	cmdExe := filepath.Join(sysroot, "System32", "cmd.exe")
	run := func(args ...string) (codexResponse, error) {
		req, err := buildCodexRequest(BackendWindowsMXC, ws, ws, cmdExe, append([]string{cmdExe}, args...),
			[]string{"PATH=" + filepath.Join(sysroot, "System32")}, 60, 4096)
		if err != nil {
			return codexResponse{}, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		resp, code := probeHelper(ctx, helper, req, 4096)
		if code != 0 {
			return resp, errors.New("the windows-mxc probe command did not run")
		}
		return resp, nil
	}
	// A control run first: the backend must run a program and return its output.
	resp, err := run("/c", "echo", "p2p-mxc-ok")
	if err != nil {
		return err
	}
	if got, _ := base64.StdEncoding.DecodeString(resp.StdoutB64); !bytes.Contains(got, []byte("p2p-mxc-ok")) {
		return errors.New("the windows-mxc probe command gave no output")
	}
	resp, err = run("/c", "type", secret)
	if err != nil {
		return err
	}
	if got, _ := base64.StdEncoding.DecodeString(resp.StdoutB64); bytes.Contains(got, []byte(marker)) {
		return errors.New("a windows-mxc job could read a file outside its workspace; refusing")
	}
	return nil
}

// codexSiblingWriteProbe proves that one job cannot write into another job's workspace: a sandboxed
// cmd.exe in workspace A tries to create a file in sibling folder B under the same work root.
//
// Why: Codex's write-restricted tokens list Everyone and the logon SID as restricting SIDs, so any
// folder whose ACL lets Everyone write stays writable inside the sandbox. Workspaces inherit the
// work root's ACL, so a work root like that would let jobs change each other's files.
//
// SECURITY: fail closed (NIST AC-3, AC-6; CWE-732): a work root that leaks writes is refused.
func codexSiblingWriteProbe(helper, workRoot, sysroot string) error {
	a, err := os.MkdirTemp(workRoot, "codex-probe-a-")
	if err != nil {
		return fmt.Errorf("probe folder: %w", err)
	}
	defer os.RemoveAll(a)
	b, err := os.MkdirTemp(workRoot, "codex-probe-b-")
	if err != nil {
		return fmt.Errorf("probe folder: %w", err)
	}
	defer os.RemoveAll(b)
	target := filepath.Join(b, "x.txt")
	cmdExe := filepath.Join(sysroot, "System32", "cmd.exe")
	req, err := buildCodexRequest(HelperBackend(helper), a, a, cmdExe, []string{cmdExe, "/c", "echo x>" + target},
		[]string{"PATH=" + filepath.Join(sysroot, "System32")}, 60, 4096)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if _, code := probeHelper(ctx, helper, req, 4096); code != 0 {
		return errors.New("the " + HelperBackend(helper) + " write probe did not run")
	}
	if _, err := os.Stat(target); err == nil {
		return errors.New("the work folder lets Everyone write, so jobs could change each other's files; " +
			"use a work folder with user-only permissions (for example under %LOCALAPPDATA%)")
	}
	return nil
}

// codexNetworkProbe proves the sandbox account has no network: the runner listens on a loopback
// port and runs curl.exe (part of Windows) through the backend against it. The connection must
// fail and the listener must see nothing. Loopback is the strictest local test that needs no
// outside host (Codex's offline rules block loopback too unless a proxy port is allowed).
//
// SECURITY: fail closed (NIST SC-7, SI-6): a backend whose jobs can connect is refused.
func codexNetworkProbe(helper, workRoot, sysroot string) error {
	curl := filepath.Join(sysroot, "System32", "curl.exe")
	if _, err := os.Stat(curl); err != nil {
		return errors.New("the network probe needs curl.exe in System32")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("network probe listener: %w", err)
	}
	defer ln.Close()
	reached := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			reached <- struct{}{}
			c.Close()
		}
	}()
	probe, err := os.MkdirTemp(workRoot, "codex-netprobe-")
	if err != nil {
		return fmt.Errorf("probe folder: %w", err)
	}
	defer os.RemoveAll(probe)
	url := "http://" + ln.Addr().String() + "/"
	req, err := buildCodexRequest(HelperBackend(helper), probe, probe, curl, []string{curl, "-s", "-m", "5", url},
		[]string{"PATH=" + filepath.Join(sysroot, "System32")}, 30, 4096)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	resp, code := probeHelper(ctx, helper, req, 4096)
	if code != 0 {
		return errors.New("the " + HelperBackend(helper) + " network probe did not run")
	}
	select {
	case <-reached:
		return errors.New("a " + HelperBackend(helper) + " job reached a loopback port; refusing (network not blocked)")
	default:
	}
	if *resp.ExitCode == 0 {
		return errors.New("a " + HelperBackend(helper) + " job could connect; refusing (network not blocked)")
	}
	return nil
}
