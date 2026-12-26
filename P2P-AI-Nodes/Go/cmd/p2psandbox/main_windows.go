//go:build windows

// Command p2psandbox on Windows is the P2P-AI sandbox runner inside the "with Windows" release's VM
// (docs/features/volunteer-windows-vm.md, docs/commands/p2psandbox.md section "Windows"). It serves gateway-signed
// run_job commands, forwarded by the node, on a TCP port, and runs each job step in a Windows job object.
//
// Usage: p2psandbox.exe [--check] [--version] [--env-file PATH]
//
// Configuration is read from the environment (trust boundary: the operator, here the VM's install script):
//
//	P2P_SANDBOX_GATEWAY_ID            the gateway's GATEWAY_ID (required)
//	P2P_SANDBOX_GATEWAY_PUBKEY_FILE   file with the gateway's node-command public key, 64 hex (required)
//	P2P_SANDBOX_LISTEN                IPv4 address and port, default 127.0.0.1:7400 (the VM listens on its own
//	                                  address behind Windows Firewall)
//	P2P_SANDBOX_WORK_DIR              workspace root, an absolute path (default C:\p2p\work)
//	P2P_SANDBOX_PATH                  the jobs' PATH: up to 16 absolute folders separated by ';' (default the
//	                                  system folders and Windows PowerShell)
//	P2P_SANDBOX_PLATFORM              auto (default: os windows and the CPU) | off | an absolute path to a record
//	P2P_SANDBOX_MAX_WALL_S, _MAX_OUTPUT_BYTES, _MAX_FILES_BYTES, _MAX_ARTIFACT_BYTES, _MAX_WORKSPACE_FILES,
//	_MAX_WORKSPACE_BYTES, _MAX_SESSION_S, _MAX_PROCS   as on Linux (config.go)
//	P2P_SANDBOX_MAX_JOB_MEMORY_MB     committed memory of one step's process tree, 0-1048576 (default 4096; 0 = none)
//	P2P_SANDBOX_KILL_ALL              0 (default) | 1  -- after each job end every other process of this account;
//	                                  only for a dedicated account (the VM's runner account), never a desktop user
//	P2P_SANDBOX_ALLOW_NETWORK         0 (default) | 1  -- 1 is INSECURE, DEV ONLY (runs without the firewall check)
//	P2P_SANDBOX_BACKEND               vm (default: the VM's runner, low-integrity job helper behind the VM firewall)
//	                                  | codex-elevated (a desktop: every step runs through p2p-winbox-codex.exe as
//	                                  Codex's offline sandbox account; ADR-036, docs/features/codex-windows-sandbox.md)
//	                                  | windows-mxc (a Windows 11 desktop: every step runs through p2p-nativebox.exe
//	                                  in a Microsoft MXC ProcessContainer, no setup; ADR-057, docs/features/native-sandbox.md)
//	P2P_SANDBOX_CODEX_HELPER          absolute path of p2p-winbox-codex.exe (required with codex-elevated)
//	P2P_SANDBOX_NATIVEBOX             absolute path of p2p-nativebox.exe (required with windows-mxc)
//	P2P_SANDBOX_PACKS_DIR             desktop backends: folder of toolchain packs (NB5); `--install-packs [--packs a,b]`
//	P2P_SANDBOX_LOG_FILE              absolute path of a .log file for the log and start-up messages (default stderr)
//
// --env-file reads these settings from a file instead (envfile.go): the VM's scheduled task starts the runner with
// no environment, and its boot task writes C:\p2p\config\runner.env (deploy/volunteer/windows/oem/p2p/config.ps1).
//
// Exit codes: 0 clean stop or --check ok, 1 runtime failure, 2 invalid configuration or an unsafe environment
// (elevated or a service account, the firewall lets jobs out, the job helper does not work). 3 is Linux only.
//
// SECURITY: Windows Firewall allow rules that name this program also cover a copy of it that a job starts. So the
// VM's only allow rule for it (deploy/volunteer/windows/oem/p2p/setup-runner.ps1, step 4) is inbound and also names
// the runner's local port, which the runner itself holds, and RemoteAddress LocalSubnet (the bridge). A copy can
// neither take the port nor reach out: outbound stays blocked, which CheckNoNetwork enforces at start (NIST SC-7).
//
// Security: fails closed on every check above; never elevated or as a service account (CWE-250); refuses to start
// unless Windows Firewall blocks outbound connections in every profile and has no outbound allow rule but the DHCP
// client's (NIST SC-7); verifies every command's gateway
// signature itself (CWE-345); every step in a kill-on-close job object with process, memory and UI limits, at low
// integrity, writing only in its low-labelled workspace (internal/sandbox/confine_windows.go, CWE-400, CWE-284); the
// job environment is built from scratch (CWE-526). The TCP port carries no secret: a request that is not signed by
// the gateway does nothing.
// Dependencies: Go standard library and this module's internal packages.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

// listenRe is the only form of P2P_SANDBOX_LISTEN: a dotted IPv4 address and a port (CWE-20).
var listenRe = regexp.MustCompile(`^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$`)

// winPathRe is one folder of P2P_SANDBOX_PATH or the work root: a drive-letter path without quotes, ';' or '%'
// (no variable expansion, no relative entries; CWE-426, CWE-22).
var winPathRe = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9 ()._\\-]{0,200}$`)

func main() {
	// SECURITY: the job helper mode (argv[0] p2psandbox-confine) and the self check run before anything else: no
	// flag parsing, no configuration (internal/sandbox/confine_windows.go).
	if code, ok := sandbox.ConfineMain(); ok {
		os.Exit(code)
	}
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("p2psandbox", flag.ContinueOnError)
	check := fs.Bool("check", false, "validate the configuration and environment, print info, exit")
	ver := fs.Bool("version", false, "print the version")
	install := fs.Bool("install-packs", false, "download and verify the pinned toolchain packs into P2P_SANDBOX_PACKS_DIR, then exit")
	packList := fs.String("packs", "", "with --install-packs: pack names separated by ',' (default: all for this computer)")
	envFile := fs.String("env-file", "", "absolute path of a file of P2P_SANDBOX_*=value settings (a scheduled task has no environment)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if *ver {
		fmt.Println("p2psandbox " + sandbox.Version)
		return 0
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	if *envFile != "" {
		if err := applyEnvFile(*envFile); err != nil {
			fmt.Fprintln(os.Stderr, "p2psandbox:", err)
			return 2
		}
	}
	if *install {
		// SECURITY: the same refusal as serving: never elevated (CWE-250).
		if err := sandbox.CheckNotElevated(); err != nil {
			fmt.Fprintln(os.Stderr, "p2psandbox:", err)
			return 2
		}
		return installPacks(*packList)
	}
	if err := openLogFile(os.Getenv("P2P_SANDBOX_LOG_FILE")); err != nil {
		fmt.Fprintln(os.Stderr, "p2psandbox:", err)
		return 2
	}
	srv, ln, code := setup(*check)
	if code >= 0 {
		return code
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
	}()
	log.Printf("p2psandbox %s: serving on %s", sandbox.Version, ln.Addr())
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("p2psandbox: %v", err)
		return 1
	}
	return 0
}

// maxLogBytes is the size at which the log file is moved aside to <name>.1 at start (one old file is kept).
const maxLogBytes = 8 << 20

// openLogFile sends the log and every start-up message to path (P2P_SANDBOX_LOG_FILE), appending; empty keeps
// stderr. A scheduled task has no console, so without it a refusal would leave no trace (NIST AU-2, AU-9).
//
// SECURITY: an absolute drive-letter path only (CWE-22); created owner-only by the runner's account; bounded by
// moving a file over 8 MiB aside at start (CWE-400). Log lines carry no secret and no job content (CWE-532).
func openLogFile(path string) error {
	if path == "" {
		return nil
	}
	if !winPathRe.MatchString(path) || filepath.Ext(path) != ".log" {
		return cfgError{"P2P_SANDBOX_LOG_FILE must be an absolute path ending in .log, such as C:\\p2p\\log\\runner.log"}
	}
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return cfgError{"P2P_SANDBOX_LOG_FILE must be a regular file"}
		}
		if fi.Size() > maxLogBytes {
			_ = os.Rename(path, path+".1")
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return cfgError{"P2P_SANDBOX_LOG_FILE cannot be opened"}
	}
	log.SetOutput(f)
	// Start-up refusals are written to os.Stderr (setup's die); they go to the file too.
	os.Stderr = f
	return nil
}

// readBackend validates P2P_SANDBOX_BACKEND and the helper path its backend needs:
// P2P_SANDBOX_CODEX_HELPER for codex-elevated, P2P_SANDBOX_NATIVEBOX for windows-mxc.
//
// SECURITY: allow-list of backends (fail closed on anything else, CWE-20); codex-restricted is not
// offered at all, because it does not limit reads or network and gateways never send it code. The
// helper path must be an absolute drive-letter path to an existing p2p-winbox-codex.exe (CWE-426).
func readBackend() (backend, helper string, err error) {
	switch v := os.Getenv("P2P_SANDBOX_BACKEND"); v {
	case "", sandbox.BackendVM:
		return sandbox.BackendVM, "", nil
	case sandbox.BackendCodexElevated:
		helper = os.Getenv("P2P_SANDBOX_CODEX_HELPER")
		if !winPathRe.MatchString(helper) || !strings.EqualFold(filepath.Base(helper), "p2p-winbox-codex.exe") {
			return "", "", cfgError{"P2P_SANDBOX_CODEX_HELPER must be the absolute path of p2p-winbox-codex.exe"}
		}
		if fi, err := os.Stat(helper); err != nil || !fi.Mode().IsRegular() {
			return "", "", cfgError{"P2P_SANDBOX_CODEX_HELPER does not name a file"}
		}
		return v, helper, nil
	case sandbox.BackendWindowsMXC:
		helper = os.Getenv("P2P_SANDBOX_NATIVEBOX")
		// SECURITY: same rules as the Codex helper (absolute drive path, exact file name, CWE-426).
		if !winPathRe.MatchString(helper) || !strings.EqualFold(filepath.Base(helper), "p2p-nativebox.exe") {
			return "", "", cfgError{"P2P_SANDBOX_NATIVEBOX must be the absolute path of p2p-nativebox.exe"}
		}
		if fi, err := os.Stat(helper); err != nil || !fi.Mode().IsRegular() {
			return "", "", cfgError{"P2P_SANDBOX_NATIVEBOX does not name a file"}
		}
		return v, helper, nil
	default:
		return "", "", cfgError{"P2P_SANDBOX_BACKEND must be vm, codex-elevated or windows-mxc"}
	}
}

// listenAddr validates P2P_SANDBOX_LISTEN.
func listenAddr() (string, error) {
	v := os.Getenv("P2P_SANDBOX_LISTEN")
	if v == "" {
		return "127.0.0.1:7400", nil
	}
	m := listenRe.FindStringSubmatch(v)
	if m == nil || net.ParseIP(m[1]).To4() == nil {
		return "", cfgError{"P2P_SANDBOX_LISTEN must be an IPv4 address and a port, such as 127.0.0.1:7400"}
	}
	port, err := strconv.Atoi(m[2])
	if err != nil || port < 1024 || port > 65535 {
		return "", cfgError{"P2P_SANDBOX_LISTEN port must be 1024-65535"}
	}
	return v, nil
}

// jobPath validates P2P_SANDBOX_PATH: up to 16 absolute drive-letter folders.
func jobPath() (string, error) {
	v := os.Getenv("P2P_SANDBOX_PATH")
	if v == "" {
		return sandbox.DefaultWindowsPath, nil
	}
	parts := strings.Split(v, ";")
	if len(parts) > 16 {
		return "", cfgError{"P2P_SANDBOX_PATH may hold at most 16 folders"}
	}
	for _, p := range parts {
		if !winPathRe.MatchString(p) {
			return "", cfgError{"P2P_SANDBOX_PATH must be absolute folders such as C:\\Python313, separated by ';'"}
		}
	}
	return v, nil
}

// platformRecord returns the runner's capability record v1 (docs/features/peer-capabilities.md), or nil when off.
// "auto" reports the operating system and the CPU only; a file gives the operator's full record (toolchains).
func platformRecord(mode string) (map[string]any, error) {
	switch mode {
	case "off":
		return nil, nil
	case "", "auto":
		arch := runtime.GOARCH
		return map[string]any{"capabilities_version": 1, "os": map[string]any{"family": "windows", "arch": arch},
			"image": map[string]any{"name": "p2p-sandbox-windows"}}, nil
	}
	if !filepath.IsAbs(mode) {
		return nil, cfgError{"P2P_SANDBOX_PLATFORM must be auto, off or an absolute path"}
	}
	rec, err := node.ReadPlatform(mode)
	if err != nil {
		return nil, cfgError{"P2P_SANDBOX_PLATFORM: " + err.Error()}
	}
	return rec, nil
}

// setup validates everything and opens the listener. code >= 0 means "exit with code".
func setup(checkOnly bool) (*sandbox.Server, net.Listener, int) {
	die := func(code int, err error) (*sandbox.Server, net.Listener, int) {
		fmt.Fprintln(os.Stderr, "p2psandbox:", err)
		return nil, nil, code
	}
	// SECURITY: never elevated and never as a service account: a job runs with the runner's rights (CWE-250).
	if err := sandbox.CheckNotElevated(); err != nil {
		return die(2, err)
	}
	allowNet, err := envFlag("P2P_SANDBOX_ALLOW_NETWORK", false)
	if err != nil {
		return die(2, err)
	}
	backend, codexHelper, err := readBackend()
	if err != nil {
		return die(2, err)
	}
	// desktop: the backend runs steps through a helper program on the user's own desktop
	// (codex-elevated or windows-mxc), not in the dedicated VM.
	desktop := backend != sandbox.BackendVM
	network := "none"
	// With the Codex backend jobs run as Codex's offline account, whose network is blocked by its own
	// firewall and WFP rules; CodexCheck below proves it with a loopback probe instead of requiring
	// the desktop's own firewall to block the runner's account (which would cut off the node itself).
	if desktop {
		log.Printf("p2psandbox: backend %s: the network check runs as a probe through the backend", backend)
	} else if err := sandbox.CheckNoNetwork(); err != nil {
		if !allowNet {
			return die(2, err)
		}
		// SECURITY-WARNING: INSECURE - DEV ONLY. Jobs can reach the network. The runner says so in its info record,
		// and gateways refuse to send jobs to it.
		network = "present"
		log.Printf("p2psandbox: WARNING: %v; continuing because P2P_SANDBOX_ALLOW_NETWORK=1 (INSECURE, DEV ONLY)", err)
	}
	gid, pub, err := readGateway()
	if err != nil {
		return die(2, err)
	}
	lim, procs, err := readLimits()
	if err != nil {
		return die(2, err)
	}
	memMB, err := envInt("P2P_SANDBOX_MAX_JOB_MEMORY_MB", 4096, 0, 1<<20)
	if err != nil {
		return die(2, err)
	}
	killAll, err := envFlag("P2P_SANDBOX_KILL_ALL", false)
	if err != nil {
		return die(2, err)
	}
	// SECURITY: KILL_ALL ends every process of the runner's account; on a desktop (the Codex backend)
	// that would be the user's own programs, so the two cannot be combined.
	if killAll && desktop {
		return die(2, cfgError{"P2P_SANDBOX_KILL_ALL cannot be used with P2P_SANDBOX_BACKEND=" + backend})
	}
	path, err := jobPath()
	if err != nil {
		return die(2, err)
	}
	// Toolchain packs (NB5) go in front of the job PATH; the desktop backends make every PATH folder a read-only
	// root (internal/sandbox/codex.go). SECURITY: only pinned packs are used (CWE-426); read-only for jobs (AC-6).
	_, installed, err := loadPacks()
	if err != nil {
		return die(2, err)
	}
	if len(installed) > 0 {
		if !desktop {
			return die(2, cfgError{"P2P_SANDBOX_PACKS_DIR is for the desktop backends (codex-elevated, windows-mxc)"})
		}
		path = packPath(installed, path)
		if strings.Count(path, ";") >= 15 {
			return die(2, cfgError{"P2P_SANDBOX_PATH and the toolchain packs together may hold at most 15 folders"})
		}
	}
	addr, err := listenAddr()
	if err != nil {
		return die(2, err)
	}
	work := os.Getenv("P2P_SANDBOX_WORK_DIR")
	if work == "" {
		work = `C:\p2p\work`
	}
	if !winPathRe.MatchString(work) {
		return die(2, cfgError{"P2P_SANDBOX_WORK_DIR must be an absolute folder such as C:\\p2p\\work"})
	}
	runner, err := sandbox.NewRunner(work, lim)
	if err != nil {
		return die(2, cfgError{"P2P_SANDBOX_WORK_DIR: " + err.Error()})
	}
	runner.Path, runner.KillAll, runner.JobProcs, runner.JobMemoryMB = path, killAll, int(procs), int(memMB)
	// SECURITY: every step runs in a job object; there is no unconfined mode on Windows (fail closed). The helper is
	// run once end to end first, so a broken setup is found at start-up, not by every job failing with 126.
	switch os.Getenv("P2P_SANDBOX_CONFINE") {
	case "", "auto", "require":
	default:
		return die(2, cfgError{"P2P_SANDBOX_CONFINE must be auto or require on Windows (jobs always run in a job object)"})
	}
	exe, err := os.Executable()
	if err != nil {
		return die(2, fmt.Errorf("cannot find the runner's own program: %w", err))
	}
	if desktop {
		// SECURITY: the backend is proven end to end (codex-elevated: setup done, a probe runs as
		// another account; windows-mxc: ProcessContainer available, a sibling file cannot be read;
		// both: no write into a sibling workspace, a loopback connection fails) before the runner
		// reports it (fail closed, NIST SI-6).
		if err := sandbox.CodexCheck(codexHelper, work); err != nil {
			return die(2, err)
		}
		runner.CodexHelper = codexHelper
		// The helper's home (its one-time setup) is under this process's own LOCALAPPDATA; steps
		// run with LOCALAPPDATA inside their workspace, so the runner hands the real one over.
		runner.CodexHome, runner.CodexProfile = os.Getenv("LOCALAPPDATA"), os.Getenv("USERPROFILE")
		if !filepath.IsAbs(runner.CodexHome) || !filepath.IsAbs(runner.CodexProfile) {
			return die(2, errors.New(backend+" needs LOCALAPPDATA and USERPROFILE (the helper's home and the protected profile)"))
		}
		// What the helper says about a failed step goes to the same log file, never into the job's result
		// (validated by openLogFile; empty: the runner logs to stderr and that text is dropped).
		runner.HelperLog = os.Getenv("P2P_SANDBOX_LOG_FILE")
	} else if err := sandbox.ConfineCheck(exe, work); err != nil {
		return die(2, err)
	}
	runner.ConfineExe = exe
	plat, err := platformRecord(os.Getenv("P2P_SANDBOX_PLATFORM"))
	if err != nil {
		return die(2, err)
	}
	if m := os.Getenv("P2P_SANDBOX_PLATFORM"); m == "" || m == "auto" {
		plat = withToolchains(plat, installed)
	}
	srv := &sandbox.Server{Runner: runner, Verifier: node.NewEnvelopeVerifier(gid, pub), Platform: plat, Network: network}
	// How this runner isolates jobs, for the gateway's backend routing (NODE-SPEC section 3, ADR-036).
	if desktop {
		srv.Isolation, srv.Backend, srv.Backends = "host-os", backend, []string{backend}
	} else {
		srv.Isolation, srv.Backend, srv.Backends = "container", sandbox.BackendVM, []string{sandbox.BackendVM}
	}
	if checkOnly {
		out, _ := json.MarshalIndent(srv.Info(), "", "  ")
		fmt.Println(string(out))
		return nil, nil, 0
	}
	// SECURITY: before serving, end what a runner that stopped mid-job left: its job's processes (with KillAll) and
	// its workspaces, so nothing of an earlier job can reach the next one (CWE-668). Not in --check mode.
	runner.CleanStart()
	if err := sandbox.Harden(sandbox.HardenOptions{MaxProcs: uint64(procs), MaxJobMemoryMB: uint64(memMB)}); err != nil {
		return die(2, fmt.Errorf("hardening failed: %w", err))
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return die(1, fmt.Errorf("listen: %w", err))
	}
	// No AfterJob check on Windows: a job cannot replace a TCP listener the way it could a socket file on Linux.
	return srv, ln, -1
}
