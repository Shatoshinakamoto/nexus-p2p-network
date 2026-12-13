//go:build linux

// Command p2psandbox is the P2P-AI sandbox runner (docs/features/sandbox-runner.md,
// docs/commands/p2psandbox.md). It runs as PID 1 of its own locked-down container and serves
// gateway-signed run_job commands, forwarded by the node, on a Unix socket.
//
// Usage: p2psandbox [--check] [--version]
//
// Configuration is read from the environment (trust boundary: the operator):
//
//	P2P_SANDBOX_GATEWAY_ID           the gateway's GATEWAY_ID (required)
//	P2P_SANDBOX_GATEWAY_PUBKEY_FILE  file with the gateway's node-command public key, 64 hex (required)
//	P2P_SANDBOX_SOCKET               Unix socket path (default /run/p2p-sandbox/sandbox.sock)
//	P2P_SANDBOX_WORK_DIR             workspace root, a tmpfs (default /work)
//	P2P_SANDBOX_PLATFORM             auto (default) | off | /path/to/record.json
//	P2P_SANDBOX_COPY_KIND            "" (default, an OS runner) | universal  -- the universal sandbox container (ADR-035 U2)
//	P2P_SANDBOX_MAX_WALL_S           whole-job limit, 1-3600 (default 600)
//	P2P_SANDBOX_MAX_OUTPUT_BYTES     kept bytes per stream per step, 1024-1048576 (default 131072)
//	P2P_SANDBOX_MAX_FILES_BYTES      input files per job, 0-67108864 (default 8388608)
//	P2P_SANDBOX_MAX_ARTIFACT_BYTES   output zip content, 0-67108864 (default 8388608)
//	P2P_SANDBOX_MAX_WORKSPACE_FILES  files in a project-copy snapshot, 0-65536 (default 4096; 0 = off)
//	P2P_SANDBOX_MAX_WORKSPACE_BYTES  bytes of a snapshot, 0-268435456 (default 33554432; 0 = off)
//	P2P_SANDBOX_MAX_SESSION_S        longest process session, 0-3600 (default 1800; 0 = sessions off)
//	P2P_SANDBOX_MAX_PROCS            RLIMIT_NPROC for the sandbox UID, 16-65536 (default 256)
//	P2P_SANDBOX_MAX_OPEN_FILES       RLIMIT_NOFILE, 64-65536 (default 1024)
//	P2P_SANDBOX_MAX_FILE_BYTES       RLIMIT_FSIZE, 1048576-17179869184 (default 268435456)
//	P2P_SANDBOX_CONFINE              auto (default) | require | off  -- Landlock per job (off is INSECURE)
//	P2P_SANDBOX_ALLOW_NETWORK        0 (default) | 1  -- 1 is INSECURE, DEV ONLY
//	P2P_SANDBOX_REQUIRE_PID1         1 (default) | 0  -- 0 only for tests outside a container
//	P2P_SANDBOX_BACKEND              container (default) | linux-native | codex-linux  -- host backends: no container,
//	                                 every step runs through p2p-nativebox (ADR-057) or p2p-codexbox-linux (ADR-039 M11)
//	P2P_SANDBOX_NATIVEBOX            absolute path of p2p-nativebox (required with linux-native)
//	P2P_SANDBOX_CODEXBOX             absolute path of p2p-codexbox-linux (required with codex-linux, ADR-039 M11)
//	P2P_SANDBOX_CODEX_BWRAP_UNFIXED  codex-linux: refuse (default) | accept a bubblewrap older than 0.12.0
//	P2P_SANDBOX_CODEX_CLI            codex-linux, opt-in: absolute path of an installed Codex CLI (`codex`) to run
//	                                 Codex's sandbox stage instead of the pinned helper (ADR-039 O10); checked
//	                                 every step, pinned helper used when it fails (tested range in the helper)
//	                                 (only when the distribution package carries the CVE-2026-87766 fix)
//	P2P_SANDBOX_READ_ROOTS           linux-native: ':'-separated read-only roots (default: system folders)
//	P2P_SANDBOX_PACKS_DIR            linux-native: folder of toolchain packs (NB5); `--install-packs [--packs a,b]` fills it
//	P2P_SANDBOX_MAX_JOB_MEMORY_MB    linux-native: address space per job process in MB, 0-1048576 (default 4096)
//	P2P_SANDBOX_OFFLINE_LAB          off (default) | on  -- offline security lab runner (ADR-063): lab jobs only,
//	                                 container backend only, egress canaries before/after every lab, signed attestation
//	P2P_SANDBOX_LAB_KEY_FILE         lab: file with the runner's Ed25519 lab key seed, 64 hex, mode 0600 (required with on;
//	                                 create it with `p2psandbox --lab-keygen FILE`)
//	P2P_SANDBOX_LAB_ENGINES          lab: engines this image carries, ',' list of native|artex (default native)
//	P2P_SANDBOX_LAB_ARTEX_MODE       lab: run mode for the artex engine, dynamic|static (default dynamic; only with artex)
//	P2P_SANDBOX_LAB_INFER_SOCKET     lab: absolute path of the node's chat-only model broker socket inside this container
//	                                 (default none: engines run without a model)
//	P2P_SANDBOX_LAB_CANARY_PORTS     lab: host-loopback ports that must be closed, ',' list (default 11434,8080,8000,7400,3000)
//	P2P_SANDBOX_ALLOW_CONTAINER_ROOT 0 (default) | 1  -- lab (ARTEX image only): permit running as container-root
//	                                 BUT ONLY when a user namespace remaps uid 0 to a non-zero host uid (so it is NOT
//	                                 real host root). The ARTEX engine must be container-root to drop its own agents to
//	                                 a separate user; the native image never sets this. Fails closed if uid 0 is real root.
//
// Exit codes: 0 clean stop or --check ok, 1 runtime failure, 2 invalid configuration or an
// unsafe environment (root, network, not PID 1), 3 the sandbox detected tampering and stopped.
//
// Security: fails closed on every check above; never runs as root (CWE-250); refuses a network
// unless explicitly allowed (NIST SC-7); verifies every command's gateway signature itself
// (CWE-345); applies process limits inherited by every job (Harden); and stops if a job replaced
// its socket, so the container restarts clean (CWE-693).
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/packs"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

// imageDigestRe is the only form of P2P_SANDBOX_IMAGE_DIGEST the probe is given (CWE-20).
var imageDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// probePlatform returns the sandbox's capability record v1 (or nil when off).
func probePlatform(mode string) (map[string]any, error) {
	var data []byte
	switch mode {
	case "off":
		return nil, nil
	case "", "auto":
		// SECURITY: a fixed script path and a cleared environment; output bounded below.
		cmd := exec.Command("/bin/sh", "/app/probe-platform.sh")
		cmd.Env = []string{"P2P_NODE_IMAGE_NAME=p2p-sandbox", "P2P_NODE_IMAGE_TAG=" + os.Getenv("P2P_SANDBOX_IMAGE_TAG")}
		// The registry digest the operator pulled (an image cannot know it). SECURITY: passed only
		// in its exact form, so nothing else reaches the script; the script and the gateway check it again.
		if d := os.Getenv("P2P_SANDBOX_IMAGE_DIGEST"); imageDigestRe.MatchString(d) {
			cmd.Env = append(cmd.Env, "P2P_NODE_IMAGE_DIGEST="+d)
		}
		var out bytes.Buffer
		cmd.Stdout = &out
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("platform probe: %w", err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				return nil, fmt.Errorf("platform probe failed")
			}
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			return nil, fmt.Errorf("platform probe timed out")
		}
		data = out.Bytes()
	default:
		if !strings.HasPrefix(mode, "/") {
			return nil, cfgError{"P2P_SANDBOX_PLATFORM must be auto, off or an absolute path"}
		}
		rec, err := node.ReadPlatform(mode)
		if err != nil {
			return nil, cfgError{"P2P_SANDBOX_PLATFORM: " + err.Error()}
		}
		return rec, nil
	}
	if len(data) > node.MaxPlatformBytes {
		return nil, fmt.Errorf("platform probe output too large")
	}
	var rec map[string]any
	if json.Unmarshal(data, &rec) != nil || rec["capabilities_version"] != 1.0 {
		return nil, fmt.Errorf("platform probe output is not a v1 record")
	}
	return rec, nil
}

func main() {
	// SECURITY: the confinement helper modes (argv[0] p2psandbox-confine or -confine-check) run
	// before anything else: no flag parsing, no configuration (internal/sandbox/confine_linux.go).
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
	labKeygen := fs.String("lab-keygen", "", "write a new offline-lab signing key to this file (mode 0600, must not exist), print its public key, exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if *ver {
		fmt.Println("p2psandbox " + sandbox.Version)
		return 0
	}
	if *labKeygen != "" {
		// SECURITY: a new random key; an existing file is never overwritten (O_EXCL, CWE-732).
		pub, err := sandbox.LabKeygen(*labKeygen)
		if err != nil {
			fmt.Fprintln(os.Stderr, "p2psandbox: --lab-keygen:", err)
			return 1
		}
		fmt.Println(pub)
		return 0
	}
	if *install {
		// SECURITY: the same refusal as serving: never as root (CWE-250).
		if os.Geteuid() == 0 {
			fmt.Fprintln(os.Stderr, "p2psandbox: refusing to run as root")
			return 2
		}
		return installPacks(*packList)
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	srv, ln, code := setup(*check)
	if code >= 0 {
		return code
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	// SECURITY: as PID 1 the runner gets no default signal handling; stop cleanly on TERM/INT.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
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

// containerRootAllowed reports whether running as (container) root is explicitly permitted AND safe:
// P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1 is set (only the sealed ARTEX lab image sets it) AND this
// process's uid 0 is remapped by a user namespace to a non-zero host uid, so "root" here is NOT real
// host root. SECURITY (CWE-250, CIS Docker 4.1/5.25): the root refusal stays for real root; it is
// lifted only for a userns-remapped container-root, which the ARTEX engine needs to drop its own
// agents to a separate user. Fails closed: any doubt about the uid_map means not allowed.
func containerRootAllowed() bool {
	if os.Getenv("P2P_SANDBOX_ALLOW_CONTAINER_ROOT") != "1" {
		return false
	}
	return uid0IsRemapped()
}

// uid0IsRemapped reports whether /proc/self/uid_map maps container uid 0 to a non-zero host uid (a
// user namespace). An identity map (host uid 0) or an unreadable/absent map returns false (fail
// closed): we only trust that we are not host root when the kernel says uid 0 is remapped.
func uid0IsRemapped() bool {
	data, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return false
	}
	return uid0RemappedFrom(string(data))
}

// uid0RemappedFrom is the pure parse of a uid_map body, split out so it can be unit-tested. Each line
// is "containerStart hostStart count"; the row that covers container uid 0 decides, and uid 0 is
// remapped iff that row's host start is not 0. No covering row, or an unparsable map, means not
// remapped (fail closed).
func uid0RemappedFrom(data string) bool {
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		cStart, e1 := strconv.Atoi(f[0])
		hStart, e2 := strconv.Atoi(f[1])
		count, e3 := strconv.Atoi(f[2])
		if e1 != nil || e2 != nil || e3 != nil || count <= 0 {
			continue
		}
		if cStart <= 0 && 0 < cStart+count {
			return hStart != 0
		}
	}
	return false
}

// setup validates everything and opens the socket. code >= 0 means "exit with code".
func setup(checkOnly bool) (*sandbox.Server, net.Listener, int) {
	die := func(code int, err error) (*sandbox.Server, net.Listener, int) {
		fmt.Fprintln(os.Stderr, "p2psandbox:", err)
		return nil, nil, code
	}
	if !sandbox.Supported() {
		return die(2, errors.New("the sandbox runner needs Linux"))
	}
	// SECURITY: never as REAL root (CWE-250, CIS Docker 4.1). The one exception is a user-namespace
	// remapped container-root in the sealed ARTEX lab image (P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1), where
	// uid 0 is not host root and ARTEX needs container-root to drop its agents to a separate user.
	if os.Geteuid() == 0 {
		if !containerRootAllowed() {
			return die(2, errors.New("refusing to run as root; run as a dedicated non-root UID "+
				"(the ARTEX lab image sets P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1 and runs in a userns that remaps uid 0)"))
		}
		log.Printf("p2psandbox: running as container-root (userns-remapped, P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1); not host root")
	}
	backend, nativeBox, err := readBackend()
	if err != nil {
		return die(2, err)
	}
	// Both host backends (built-in native sandbox and the Codex sandbox) run jobs on this computer
	// through a helper with the same command line.
	native := backend == sandbox.BackendLinuxNative || backend == sandbox.BackendCodexLinux
	requirePID1, err := envFlag("P2P_SANDBOX_REQUIRE_PID1", !native)
	if err != nil {
		return die(2, err)
	}
	if requirePID1 && os.Getpid() != 1 {
		return die(2, errors.New("must be PID 1 of its own container (no init wrapper), so leftover job processes can be killed"))
	}
	allowNet, err := envFlag("P2P_SANDBOX_ALLOW_NETWORK", false)
	if err != nil {
		return die(2, err)
	}
	network := "none"
	if native {
		// The host has network interfaces; jobs get none (seccomp socket ban, empty network
		// namespace when allowed). NativeCheck below proves it with a loopback probe (fail closed).
		log.Printf("p2psandbox: backend linux-native: the network check runs as a probe through p2p-nativebox")
	} else if err := sandbox.CheckNoNetwork(); err != nil {
		if !allowNet {
			return die(2, err)
		}
		// SECURITY-WARNING: INSECURE - DEV ONLY. Jobs can reach the network. The runner says so
		// in its info record, and gateways refuse to send jobs to it.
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
	nofile, err := envInt("P2P_SANDBOX_MAX_OPEN_FILES", 1024, 64, 65536)
	if err != nil {
		return die(2, err)
	}
	fsize, err := envInt("P2P_SANDBOX_MAX_FILE_BYTES", 256<<20, 1<<20, 16<<30)
	if err != nil {
		return die(2, err)
	}
	work := os.Getenv("P2P_SANDBOX_WORK_DIR")
	if work == "" {
		work = "/work"
	}
	runner, err := sandbox.NewRunner(work, lim)
	if err != nil {
		return die(2, cfgError{"P2P_SANDBOX_WORK_DIR: " + err.Error()})
	}
	runner.KillAll = os.Getpid() == 1 && !native
	if runner.KillAll {
		// SECURITY: empty /dev/shm after every job (only safe once reap has killed every job process).
		runner.ShmDir = "/dev/shm"
	}
	var installed []packs.Installed
	if native {
		if installed, err = setupNative(runner, backend, nativeBox, work); err != nil {
			return die(2, err)
		}
	} else if err := setupConfinement(runner, work); err != nil {
		return die(2, err)
	}
	platMode := os.Getenv("P2P_SANDBOX_PLATFORM")
	var plat map[string]any
	if native && (platMode == "" || platMode == "auto") {
		// The container's probe script is not on a desktop; "auto" reports the OS and the CPU only,
		// as the Windows runner does. The gateway needs os.family linux to accept the linux-native
		// record (runs.go parseSandboxBackend); host toolchains are not advertised (ADR-057 N2: the
		// host's tools are opt-in, toolchain packs come with NB5).
		plat = withToolchains(nativePlatform(), installed)
	} else {
		plat, err = probePlatform(platMode)
	}
	if err != nil {
		var ce cfgError
		if errors.As(err, &ce) {
			return die(2, err)
		}
		// The record is a routing hint; without it the sandbox still works, it just matches no
		// requirements.
		log.Printf("p2psandbox: %v; serving without a platform record", err)
	}
	kind, err := sandbox.ParseCopyKind(os.Getenv("P2P_SANDBOX_COPY_KIND"))
	if err != nil {
		return die(2, err)
	}
	srv := &sandbox.Server{Runner: runner, Verifier: node.NewEnvelopeVerifier(gid, pub), Platform: plat, Network: network, CopyKind: kind}
	if native {
		// How this runner isolates jobs, for the gateway's routing (NODE-SPEC section 3, ADR-057):
		// on the host inside an OS sandbox, so GATEWAY_ACCEPT_HOST_RUNNERS decides whether it gets code.
		if kind != "" {
			return die(2, cfgError{"P2P_SANDBOX_COPY_KIND universal needs the container backend"})
		}
		srv.Isolation, srv.Backend, srv.Backends = "host-os", backend, []string{backend}
	}
	if srv.Lab, err = setupLab(native, allowNet, kind, runner); err != nil {
		return die(2, err)
	}
	if checkOnly {
		out, _ := json.MarshalIndent(srv.Info(), "", "  ")
		fmt.Println(string(out))
		return nil, nil, 0
	}
	// SECURITY: limits every job process inherits; no_new_privs; non-dumpable (sys_linux.go).
	hardenProcs := uint64(procs)
	if native {
		// The desktop user's own processes count against RLIMIT_NPROC; the helper adds the job's
		// allowance on top of what is running at each step instead (native.go nativeArgv).
		runner.JobProcs, hardenProcs = int(procs), 0
	}
	if err := sandbox.Harden(sandbox.HardenOptions{MaxOpenFiles: uint64(nofile), MaxFileBytes: uint64(fsize), MaxProcs: hardenProcs}); err != nil {
		return die(2, fmt.Errorf("hardening failed: %w", err))
	}
	sock := os.Getenv("P2P_SANDBOX_SOCKET")
	if sock == "" {
		sock = "/run/p2p-sandbox/sandbox.sock"
	}
	if !strings.HasPrefix(sock, "/") || len(sock) > 100 {
		return die(2, cfgError{"P2P_SANDBOX_SOCKET must be an absolute path of at most 100 bytes"})
	}
	// A socket left by an earlier run (or by a job) is removed; anything else is refused.
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return die(2, cfgError{"P2P_SANDBOX_SOCKET exists and is not a socket"})
		}
		_ = os.Remove(sock)
	}
	old := syscall.Umask(0o117) // socket created 0660: the node's group may connect, others not
	ln, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return die(1, fmt.Errorf("listen: %w", err))
	}
	mine, err := os.Lstat(sock)
	if err != nil {
		return die(1, fmt.Errorf("socket: %w", err))
	}
	srv.AfterJob = func() error {
		// SECURITY: a job runs as the same UID and could replace the socket file to intercept
		// the node's next request. All job processes are gone by now, so checking here is
		// race-free; on a mismatch the runner stops and the container restarts clean (CWE-693).
		cur, err := os.Lstat(sock)
		if err != nil || !os.SameFile(mine, cur) {
			return errors.New("the socket was replaced during a job")
		}
		return nil
	}
	srv.Fatal = func(err error) {
		log.Printf("p2psandbox: stopping: %v", err)
		os.Exit(3)
	}
	return srv, ln, -1
}

// setupLab turns on offline-lab mode (ADR-063) when P2P_SANDBOX_OFFLINE_LAB=on, or returns nil.
//
// SECURITY: a lab runner must be the container backend with no network (no host backends, no
// P2P_SANDBOX_ALLOW_NETWORK, not the universal container), keeps no process sessions, has its own
// signing key, and passes the egress canaries before it serves at all (fail closed, NIST SC-7, SC-24).
func setupLab(native, allowNet bool, kind string, runner *sandbox.Runner) (*sandbox.Lab, error) {
	switch v := os.Getenv("P2P_SANDBOX_OFFLINE_LAB"); v {
	case "", "off":
		return nil, nil
	case "on":
	default:
		return nil, cfgError{"P2P_SANDBOX_OFFLINE_LAB must be on or off"}
	}
	if native || allowNet || kind != "" {
		return nil, cfgError{"P2P_SANDBOX_OFFLINE_LAB=on needs the container backend with no network (no host backend, no P2P_SANDBOX_ALLOW_NETWORK, no copy kind)"}
	}
	if runner.Confinement() != "landlock" {
		return nil, cfgError{"P2P_SANDBOX_OFFLINE_LAB=on needs job confinement (Landlock); do not set P2P_SANDBOX_CONFINE=off"}
	}
	// SECURITY: the lab signing key must never be readable by the node (CWE-250, key separation): the node and
	// the runner share a group, so a key file delivered on a shared volume or a world-readable Compose secret
	// would let the node read it. Two safe sources: a 0600 file the runner alone can read
	// (P2P_SANDBOX_LAB_KEY_FILE, enforced by LabKeyFromFile), or — the default for the volunteer stack — an
	// ephemeral key generated here and kept only in this process's memory, never on disk and never on a shared
	// volume. The gateway pins the matching public key from the runner's capability record each time it attaches
	// (runs.go labCaps.Pubkey), so a key that changes on every restart needs no persistence (NIST SC-12).
	var key ed25519.PrivateKey
	if kf := os.Getenv("P2P_SANDBOX_LAB_KEY_FILE"); kf != "" {
		k, err := sandbox.LabKeyFromFile(kf)
		if err != nil {
			return nil, cfgError{err.Error()}
		}
		key = k
	} else {
		_, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, cfgError{"could not generate the ephemeral lab signing key: " + err.Error()}
		}
		key = k
		log.Printf("p2psandbox: offline lab using an ephemeral in-process signing key (set P2P_SANDBOX_LAB_KEY_FILE for a fixed one)")
	}
	engines := []string{"native"}
	if v := os.Getenv("P2P_SANDBOX_LAB_ENGINES"); v != "" {
		engines = nil
		for _, e := range strings.Split(v, ",") {
			ok := false
			for _, a := range sandbox.LabEngines {
				ok = ok || strings.TrimSpace(e) == a
			}
			if !ok {
				return nil, cfgError{"P2P_SANDBOX_LAB_ENGINES must list native and/or artex"}
			}
			engines = append(engines, strings.TrimSpace(e))
		}
	}
	// The artex engine's run mode (ADR-063 section 8.3.2). It is only meaningful when the image
	// carries the artex engine; it rides in the lab capability record and is attested.
	artexMode := ""
	carriesArtex := false
	for _, e := range engines {
		carriesArtex = carriesArtex || e == "artex"
	}
	if carriesArtex {
		artexMode = sandbox.DefaultLabArtexMode
		if v := strings.TrimSpace(os.Getenv("P2P_SANDBOX_LAB_ARTEX_MODE")); v != "" {
			ok := false
			for _, m := range sandbox.LabArtexModes {
				ok = ok || v == m
			}
			if !ok {
				return nil, cfgError{"P2P_SANDBOX_LAB_ARTEX_MODE must be dynamic or static"}
			}
			artexMode = v
		}
	} else if strings.TrimSpace(os.Getenv("P2P_SANDBOX_LAB_ARTEX_MODE")) != "" {
		return nil, cfgError{"P2P_SANDBOX_LAB_ARTEX_MODE is set but this image does not carry the artex engine (add it to P2P_SANDBOX_LAB_ENGINES)"}
	}
	// SECURITY (ADR-063 §8.3.4, CWE-20): native tool-calling widens the deliberately chat-only
	// inference broker so an agent engine (ARTEX) can receive and emit model tool calls. It is
	// opt-in, off by default, meaningful only for an artex-carrying image, and the broker still
	// never executes a tool — it only relays the model's structured output. Rejected when set on
	// an image without the artex engine, so the setting cannot silently widen a non-agent lab.
	artexNativeTools := false
	if v := strings.TrimSpace(os.Getenv("P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS")); v != "" {
		switch v {
		case "1", "true":
			if !carriesArtex {
				return nil, cfgError{"P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS is set but this image does not carry the artex engine (add it to P2P_SANDBOX_LAB_ENGINES)"}
			}
			artexNativeTools = true
		case "0", "false":
			artexNativeTools = false
		default:
			return nil, cfgError{"P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS must be 1 or 0"}
		}
	}
	// ARTEX idle-settle grace (seconds): operational tuning for how long a static review may go with no
	// model-call activity before the driver exports and stops, instead of running to the wall budget. 0
	// (default) keeps the driver's built-in 300 s. Meaningful only for an artex-carrying image; rejected
	// otherwise so it cannot silently do nothing. Bounds mirror the driver (1..86400 s, or 0 to default).
	artexIdleGraceS := 0
	if v := strings.TrimSpace(os.Getenv("P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S")); v != "" {
		if !carriesArtex {
			return nil, cfgError{"P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S is set but this image does not carry the artex engine (add it to P2P_SANDBOX_LAB_ENGINES)"}
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 86400 {
			return nil, cfgError{"P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S must be an integer 0..86400 (seconds; 0 = default)"}
		}
		artexIdleGraceS = n
	}
	infer := os.Getenv("P2P_SANDBOX_LAB_INFER_SOCKET")
	if infer != "" && (!strings.HasPrefix(infer, "/") || len(infer) > 100) {
		return nil, cfgError{"P2P_SANDBOX_LAB_INFER_SOCKET must be an absolute path of at most 100 bytes"}
	}
	portsEnv, set := os.LookupEnv("P2P_SANDBOX_LAB_CANARY_PORTS")
	if !set {
		portsEnv = "11434,8080,8000,7400,3000"
	}
	ports, err := sandbox.ParseCanaryPorts(portsEnv)
	if err != nil {
		return nil, cfgError{"P2P_SANDBOX_LAB_CANARY_PORTS: " + err.Error()}
	}
	// SECURITY: labs run the fixed driver as one job; no interactive sessions on a lab runner.
	runner.Limits.MaxSessionS = 0
	digest := os.Getenv("P2P_SANDBOX_IMAGE_DIGEST")
	if !imageDigestRe.MatchString(digest) {
		digest = ""
	}
	l := &sandbox.Lab{Key: key, Engines: engines, ArtexMode: artexMode, ArtexNativeTools: artexNativeTools, ArtexIdleGraceS: artexIdleGraceS, InferSocket: infer, CanaryPorts: ports, ImageDigest: digest,
		Profile: sandbox.LabProfile(map[string]any{"backend": "container", "network": "none", "confinement": runner.Confinement(),
			"landlock_abi": runner.ConfineABI, "sessions": false, "max_wall_s": runner.Limits.MaxWallS, "infer": infer != ""})}
	if r := l.Check(); !r.OK {
		for _, c := range r.Canary {
			if !c.OK {
				log.Printf("p2psandbox: lab canary %s failed (%s)", c.Name, c.Detail)
			}
		}
		return nil, errors.New("an egress canary failed at start; this container is not offline (use network_mode: none, cap_drop: ALL)")
	}
	if artexMode != "" {
		log.Printf("p2psandbox: offline lab mode on (engines %s, artex mode %s, model broker %v)", strings.Join(engines, ","), artexMode, infer != "")
	} else {
		log.Printf("p2psandbox: offline lab mode on (engines %s, model broker %v)", strings.Join(engines, ","), infer != "")
	}
	return l, nil
}

// nativePlatform is the capability record v1 of a linux-native runner (docs/features/peer-capabilities.md):
// the OS family and the CPU architecture only. SECURITY: both values come from the Go runtime, never from
// the environment or a program's output (CWE-20).
func nativePlatform() map[string]any {
	return map[string]any{"capabilities_version": 1, "os": map[string]any{"family": "linux", "arch": runtime.GOARCH},
		"image": map[string]any{"name": "p2p-sandbox-native"}}
}

// readBackend validates P2P_SANDBOX_BACKEND and, for linux-native, P2P_SANDBOX_NATIVEBOX.
//
// SECURITY: allow-list (fail closed, CWE-20); the helper must be an absolute path to an existing
// regular file named p2p-nativebox, not writable by group or others (CWE-426, CWE-732).
func readBackend() (backend, helper string, err error) {
	switch v := os.Getenv("P2P_SANDBOX_BACKEND"); v {
	case "", "container":
		return "container", "", nil
	case sandbox.BackendLinuxNative:
		helper = os.Getenv("P2P_SANDBOX_NATIVEBOX")
		if err := sandbox.CheckHelperPath(helper, "p2p-nativebox"); err != nil {
			return "", "", cfgError{"P2P_SANDBOX_NATIVEBOX " + err.Error()}
		}
		return v, helper, nil
	case sandbox.BackendCodexLinux:
		// ADR-039 M11: OpenAI Codex's Linux sandbox through p2p-codexbox-linux (codex_linux.go).
		helper = os.Getenv("P2P_SANDBOX_CODEXBOX")
		if err := sandbox.CheckHelperPath(helper, sandbox.CodexLinuxHelperName); err != nil {
			return "", "", cfgError{"P2P_SANDBOX_CODEXBOX " + err.Error()}
		}
		return v, helper, nil
	default:
		return "", "", cfgError{"P2P_SANDBOX_BACKEND must be container, linux-native or codex-linux"}
	}
}

// setupNative turns on the native backend: read roots, the per-job memory cap, the start-up probe
// (fail closed) and the child subreaper.
//
// SECURITY: the runner refuses to serve unless the helper (p2p-nativebox, or p2p-codexbox-linux for
// codex-linux) proves, end to end, that a step cannot
// write or read outside its workspace, open any socket, ptrace or create namespaces (NIST SI-6).
func setupNative(r *sandbox.Runner, backend, helper, work string) ([]packs.Installed, error) {
	reads, err := sandbox.ParseReadRoots(os.Getenv("P2P_SANDBOX_READ_ROOTS"))
	if err != nil {
		return nil, cfgError{err.Error()}
	}
	// Toolchain packs (NB5): their folder becomes one more read-only root and their bin folders go in
	// front of PATH. SECURITY: read-only for jobs (NIST AC-6); only pinned packs are used (CWE-426).
	pdir, in, err := loadPacks()
	if err != nil {
		return nil, err
	}
	if pdir != "" {
		reads = append(reads, pdir)
		if len(reads) > 31 {
			return nil, cfgError{"P2P_SANDBOX_READ_ROOTS and P2P_SANDBOX_PACKS_DIR together may name at most 31 paths"}
		}
		r.Path = packPath(in, r.Path)
	}
	memMB, err := envInt("P2P_SANDBOX_MAX_JOB_MEMORY_MB", 4096, 0, 1<<20)
	if err != nil {
		return nil, err
	}
	var extra []string
	if backend == sandbox.BackendCodexLinux {
		extra, err = codexBwrapOption(os.Getenv("P2P_SANDBOX_CODEX_BWRAP_UNFIXED"))
		if err != nil {
			return nil, err
		}
		cliOpt, err := codexCLIOption(os.Getenv("P2P_SANDBOX_CODEX_CLI"))
		if err != nil {
			return nil, err
		}
		extra = append(extra, cliOpt...)
	}
	rep, err := sandbox.NativeCheck(helper, work, reads, extra...)
	if err != nil {
		return nil, err
	}
	if err := sandbox.SetSubreaper(); err != nil {
		return nil, err
	}
	r.NativeBox, r.ConfineExe, r.NativeReads, r.JobMemoryMB, r.Subreaper = helper, helper, reads, int(memMB), true
	if backend == sandbox.BackendCodexLinux {
		r.NativeBackend, r.NativeExtra = backend, extra
	}
	log.Printf("p2psandbox: jobs confined by %s %s (%v); %d toolchain pack(s)", filepath.Base(helper), rep.Version, rep.Confinement, len(in))
	if stage, _ := rep.Confinement["stage"].(map[string]any); stage != nil {
		if why, _ := stage["installed_cli_refused"].(string); why != "" {
			// The owner asked for their installed Codex CLI but it failed a check: say why, loudly.
			log.Printf("p2psandbox: WARNING: P2P_SANDBOX_CODEX_CLI not used (%s); the pinned helper runs the Codex stage", why)
		}
	}
	return in, nil
}

// codexCLIOption reads P2P_SANDBOX_CODEX_CLI: "" (default) keeps the pinned helper as Codex's sandbox
// stage; an absolute path to a program named codex asks the helper to use that installed Codex CLI
// instead (ADR-039 choice O10, option B). The helper re-checks the file, its owner, its version
// against the tested range and the bundled-bubblewrap rule on every step, and falls back to itself.
//
// SECURITY: operator configuration only, never from a job; absolute and clean, no PATH lookup
// (CWE-426); passed as one argv element in front of the job part (CWE-88).
func codexCLIOption(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	if !filepath.IsAbs(v) || filepath.Clean(v) != v || filepath.Base(v) != "codex" {
		return nil, cfgError{"P2P_SANDBOX_CODEX_CLI must be the absolute path of a program named codex"}
	}
	log.Printf("p2psandbox: P2P_SANDBOX_CODEX_CLI set: Codex's sandbox stage comes from your Codex install (not pinned) when it passes the helper's checks")
	return []string{"--codex-cli", v}, nil
}

// codexBwrapOption reads P2P_SANDBOX_CODEX_BWRAP_UNFIXED: "" or "refuse" (default) keeps the helper's
// rule that bubblewrap must be 0.12.0 or later (CVE-2026-87766); "accept" lets it use an older
// distribution package, for distributions that backported the fix.
//
// SECURITY-WARNING: "accept" is the operator's statement that their bubblewrap package is patched; the
// helper cannot verify a backport. The probe report says so (accepted_unfixed).
func codexBwrapOption(v string) ([]string, error) {
	switch v {
	case "", "refuse":
		return nil, nil
	case "accept":
		log.Printf("p2psandbox: WARNING: P2P_SANDBOX_CODEX_BWRAP_UNFIXED=accept: a bubblewrap older than 0.12.0 is used; make sure your distribution patched CVE-2026-87766")
		return []string{"--accept-unfixed-bwrap"}, nil
	default:
		return nil, cfgError{"P2P_SANDBOX_CODEX_BWRAP_UNFIXED must be refuse or accept"}
	}
}

// setupConfinement turns on Landlock job confinement (internal/sandbox/confine_linux.go) as
// P2P_SANDBOX_CONFINE says: "auto" (default) confines when the kernel supports it and warns
// otherwise, "require" refuses to start without it, "off" runs jobs unconfined. Before turning it
// on, the helper is run once end to end in the work root, so a kernel or seccomp profile that
// blocks Landlock is found at start-up rather than by every job failing with 126.
//
// SECURITY: deny-write-by-default for job processes outside their workspace (CWE-284, NIST AC-6);
// "require" is the fail-closed choice for operators whose hosts all support Landlock.
func setupConfinement(r *sandbox.Runner, work string) error {
	mode := os.Getenv("P2P_SANDBOX_CONFINE")
	switch mode {
	case "", "auto", "require":
	case "off":
		// SECURITY-WARNING: jobs can change any file the runner's UID can, including its socket.
		log.Printf("p2psandbox: WARNING: job confinement is off (P2P_SANDBOX_CONFINE=off)")
		return nil
	default:
		return cfgError{"P2P_SANDBOX_CONFINE must be auto, require or off"}
	}
	abi := sandbox.LandlockABI()
	exe, err := os.Executable()
	if err == nil && abi >= 1 {
		err = sandbox.ConfineCheck(exe, work)
	} else if err == nil {
		err = errors.New("the kernel has no Landlock (Linux 5.13+ with Landlock enabled)")
	}
	if err != nil {
		if mode == "require" {
			return fmt.Errorf("P2P_SANDBOX_CONFINE=require: %w", err)
		}
		log.Printf("p2psandbox: WARNING: jobs run unconfined: %v", err)
		return nil
	}
	r.ConfineExe, r.ConfineABI = exe, abi
	log.Printf("p2psandbox: jobs confined with Landlock ABI %d", abi)
	return nil
}
