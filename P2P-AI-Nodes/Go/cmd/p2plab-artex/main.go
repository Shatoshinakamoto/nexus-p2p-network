// Command p2plab-artex is the ARTEX engine's lab driver (ADR-063 section 8.3.3). It is the `p2plab`
// entry of the ARTEX lab image only (deploy/Dockerfile.sandbox.lab-artex-debian12); the native Go
// `p2plab` (cmd/p2plab) stays native-only. It runs as the single step of an `engine: artex` lab job,
// inside a container that has NO network but its own loopback, and it:
//
//  1. starts the broker->OpenAI loopback bridge (internal/labartex) so ARTEX has a model;
//  2. starts a local, unix-socketed PostgreSQL (no TCP) for ARTEX's graph stores;
//  3. optionally starts the person's own app on loopback (dynamic mode, P2P_LAB_TARGET_CMD);
//  4. starts ARTEX in the sealed degraded config (ArtexEnv: ARTEX_SANDBOX=off, no update check,
//     scope later pinned to 127.0.0.1), reading ARTEX's one-time setup token from its stderr;
//  5. drives one ARTEX task to completion within the lab budget and writes the standard lab report
//     (findings.json + SARIF 2.1.0 + redacted report.md) via internal/lab.WriteReport.
//
// Environment (set by the lab runner, never by the job):
//
//	P2P_LAB_ENGINE        must be "artex"
//	P2P_LAB_ARTEX_MODE    dynamic (default) | static
//	P2P_LAB_INFER_SOCKET  the chat-only broker Unix socket (required: ARTEX needs a model)
//	P2P_LAB_INFER_MODEL   model label to report to ARTEX (default p2p-lab-broker)
//	P2P_LAB_OUT           output folder for the report, relative to the job workspace (default "out")
//	P2P_LAB_TARGET        short label of the target (its name/path), for the task + report
//	P2P_LAB_TARGET_PATH   absolute path to the target's OWN source inside the lab (default: the job workspace)
//	P2P_LAB_TARGET_URL    dynamic mode: where the person's app listens on loopback (default http://127.0.0.1:8080)
//	P2P_LAB_TARGET_CMD    dynamic mode: optional command to start that app inside the lab
//	P2P_LAB_ARTEX_ALLOW_UNISOLATED  "1" = mode B, DEVELOPER LOCAL TEST ONLY (SECURITY-WARNING below);
//	                      turns off ARTEX's own agent isolation. Never set by a job or the public build.
//	P2P_LAB_MAX_FINDINGS  cap on findings kept, 1-10000 (default 2000)
//	P2P_LAB_MAX_WALL_S    wall-clock budget for the ARTEX task (default 1800)
//	P2P_LAB_ARTEX_BIN     path to the ARTEX binary (default /usr/local/bin/artex)
//
// Trust boundaries & security: ARTEX is a separate AGPL-3.0 program reached only over loopback; no
// ARTEX code is linked here (section 8.3.1). Nothing ARTEX returns is executed; findings are data.
// The whole run is bounded by the wall budget (CWE-400); ARTEX reaches no network (ArtexEnv + the
// netns), and the lab's egress canaries (run by the sandbox around this job) are the backstop. The
// generated admin password and setup token are never printed (CWE-532).
//
// NOTE: this command's process supervision is verified only by the image build and the end-to-end
// run (increment 2b, on the PC / a heavy build), not by cloud unit tests. The parts that ARE unit
// tested live in internal/labartex (the API client, the converter, the orchestration policy, the
// env assembly and the setup-token parser).
//
// Dependencies: Go standard library + internal/labartex + internal/lab.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/labartex"
)

func main() {
	err := run()
	// Final sweep BEFORE exit: when we are the container's PID 1, kill any process an ARTEX worker left
	// running (e.g. a backgrounded target app) so none keeps the job's output pipe open and makes the
	// runner record a spurious exit code. No-op off Linux and when not PID 1 (see cleanup_linux.go).
	reapLeftovers()
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2plab-artex:", err)
		os.Exit(1)
	}
}

func run() error {
	if os.Getenv("P2P_LAB_ENGINE") != "artex" {
		return errors.New("P2P_LAB_ENGINE must be artex for this driver")
	}
	mode := strings.TrimSpace(os.Getenv("P2P_LAB_ARTEX_MODE"))
	if mode == "" {
		mode = "dynamic"
	}
	if mode != "dynamic" && mode != "static" {
		return errors.New("P2P_LAB_ARTEX_MODE must be dynamic or static")
	}
	broker := os.Getenv("P2P_LAB_INFER_SOCKET")
	if broker == "" {
		return errors.New("P2P_LAB_INFER_SOCKET is required (ARTEX needs the model broker)")
	}
	model := envOr("P2P_LAB_INFER_MODEL", "p2p-lab-broker")
	// SECURITY: the lab runner confines this job with Landlock to its own workspace (the CWD it set),
	// so EVERY path we write must live under it, never a fixed /work/... path (NIST AC-6, CWE-22). The
	// job's inputs (the target's own source) are placed at the workspace root; our scaffolding (the
	// database, ARTEX's state and data, temp) goes in a single dot-folder so it does not clutter the
	// source the review reads. PC e2e fault: fixed /work paths were outside the workspace and denied.
	base, err := os.Getwd()
	if err != nil {
		return err
	}
	scratch := filepath.Join(base, ".p2plab-artex")
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return err
	}
	// Child processes (PostgreSQL, ARTEX) must put temp files inside the workspace too, or Landlock
	// denies them; point TMPDIR at a workspace folder before anything is launched.
	// SECURITY (CWE-732): the sticky bit MUST be expressed as os.ModeSticky, not the octal 0o1000 bit.
	// Go's os.FileMode does NOT map 0o1000 to sticky (sticky is a high bit, 1<<20); passing a bare
	// 0o1777 silently drops the sticky bit and yields a plain 0o777 world-writable dir with NO sticky,
	// so a dropped user could delete another's temp files. PC e2e fault: ARTEX refused its tmp dir for
	// exactly this reason. os.ModeSticky|0o777 sets the sticky bit correctly.
	const stickyWorld = os.ModeSticky | 0o777
	tmpDir := filepath.Join(scratch, "tmp")
	if err := os.MkdirAll(tmpDir, stickyWorld); err != nil {
		return err
	}
	_ = os.Setenv("TMPDIR", tmpDir)
	// In mode A the driver is container-root and drops PostgreSQL and ARTEX's agents to other users.
	// The runner makes the job workspace 0700 (owner only), so those dropped users cannot even traverse
	// down to the dirs we chown to them. As root, open just the SEARCH bit (o+x, not read) on the
	// workspace root and our scratch folder so they can traverse to their own 0700 leaf dirs; the leaf
	// dirs (DB socket, data) stay 0700 owned by the dropped user, so the path is traversable but not
	// listable (NIST AC-6, CWE-732). Not done when already non-root (mode B / local run): not needed.
	if os.Geteuid() == 0 {
		// 0711: owner full, others search-only (cannot list). tmpDir stays 1777 (sticky world-writable)
		// so dropped users can create their own temp files without seeing each other's.
		for _, d := range []string{base, scratch} {
			if err := os.Chmod(d, 0o711); err != nil {
				return fmt.Errorf("make %s traversable: %w", d, err)
			}
		}
		if err := os.Chmod(tmpDir, stickyWorld); err != nil { // sticky world-writable (see stickyWorld)
			return fmt.Errorf("make %s traversable: %w", tmpDir, err)
		}
	}
	out := resolveUnder(base, envOr("P2P_LAB_OUT", "out"))
	targetDesc := envOr("P2P_LAB_TARGET", "your own code")
	targetURL := envOr("P2P_LAB_TARGET_URL", "http://127.0.0.1:8080")
	targetPath := envOr("P2P_LAB_TARGET_PATH", base)
	artexBin := envOr("P2P_LAB_ARTEX_BIN", "/usr/local/bin/artex")
	maxFindings := atoiDefault(os.Getenv("P2P_LAB_MAX_FINDINGS"), 2000, 1, 10000)
	wallS := atoiDefault(os.Getenv("P2P_LAB_MAX_WALL_S"), 1800, 1, 86400)

	// Mode B (DEVELOPER LOCAL TEST ONLY). SECURITY-WARNING: P2P_LAB_ARTEX_ALLOW_UNISOLATED=1 turns off
	// ARTEX's own root-based agent isolation and relies on the sealed no-network container alone.
	// It is honored ONLY as a direct runner env var set by a developer on their own machine; it is NOT
	// a lab job field and the public-network build (deploy/volunteer/*) never sets it, so the public
	// network cannot reach this path. Default A keeps ARTEX's isolation on.
	allowUnisolated := os.Getenv("P2P_LAB_ARTEX_ALLOW_UNISOLATED") == "1"
	if allowUnisolated {
		log.Printf("p2plab-artex: SECURITY-WARNING: ARTEX unisolated mode (B) enabled — DEVELOPER LOCAL TEST ONLY; " +
			"ARTEX runs without its own agent isolation, contained only by the sealed no-network lab")
	}

	// Two deadlines. procCtx bounds ARTEX, PostgreSQL and the bridge and outlives the task budget by a
	// short grace, so the driver can still read a finding ARTEX recorded right up to the budget before
	// those processes are killed; taskCtx is the actual task budget the driver waits on. Both are
	// bounded (CWE-400); the grace is small and fixed. PC e2e fault: ARTEX was killed on the same timer
	// as the task, so a recorded finding was lost before the driver could export it.
	const procGrace = 30 * time.Second
	procCtx, procCancel := context.WithTimeout(context.Background(), time.Duration(wallS)*time.Second+procGrace)
	defer procCancel()
	taskCtx, taskCancel := context.WithTimeout(procCtx, time.Duration(wallS)*time.Second)
	defer taskCancel()

	// SECURITY (fail-closed, CWE-754): a report must be written even if startup fails before the driver
	// runs, so a crashed run can never be mistaken for a clean "nothing found". fail writes an
	// incomplete report to out and returns the wrapped cause.
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	// SECURITY (NIST AC-6, CWE-732): in mode A the driver is container-root and ARTEX drops its agents
	// to an unprivileged user (uid 10001). The runner places the target's own source 0600/0700 owned by
	// the (container-root) job owner, so those dropped agents get "Permission denied" and review nothing
	// — a run that assessed NOTHING would otherwise look like a clean pass. As root, grant OTHERS the
	// minimum needed to OPEN the source for review: read on files, read+traverse on directories, under
	// the target tree ONLY. Our own scaffolding is explicitly skipped and left at 0700: the scratch tree
	// (DB socket, Postgres data, the temporary password file, ARTEX's state/data) and the report output
	// dir, so the dropped agents can read the person's code but neither the lab's secrets nor the report
	// they must not touch. Only read/search bits are ever ADDED, never write, and only under targetPath.
	// This is safe only because the whole container is sealed and has no network (section 8.3). Not done
	// when already non-root (mode B / local run): the agents share the driver's user and can read already.
	// PC e2e fault: with the source at 0600 and agents at uid 10001, every read was denied -> 0 findings.
	if os.Geteuid() == 0 {
		if err := grantAgentRead(targetPath, scratch, out); err != nil {
			return fmt.Errorf("grant ARTEX agents read access to the target source: %w", err)
		}
	}
	fail := func(reason string, cause error) error {
		rep := &lab.Report{Engine: "artex (" + mode + ")", Target: targetDesc, Tools: []string{"artex"},
			Incomplete: true, ModelNote: "ARTEX run did not start: " + reason + "; the target was not assessed."}
		_ = lab.WriteReport(out, rep) // best effort; the returned error is the real cause
		return fmt.Errorf("%s: %w", reason, cause)
	}

	// Per-run secrets. SECURITY: CSPRNG (NIST SC-13); never logged (CWE-532).
	password, err := randHex(24)
	if err != nil {
		return err
	}
	bridgeToken, err := randHex(24)
	if err != nil {
		return err
	}
	// Separate credential for the local PostgreSQL role. SECURITY: ARTEX's own isolation self-test
	// refuses to start if an unprivileged agent can open its database, so the DB must NOT be
	// trust-authed (CWE-306). Password auth (scram-sha-256) plus the 0700 socket dir are the two
	// controls that let ARTEX's self-test pass in mode A. CSPRNG, never logged (NIST SC-13, CWE-532).
	dbPassword, err := randHex(24)
	if err != nil {
		return err
	}

	// (1) the broker->OpenAI bridge on a free loopback port.
	bridge, err := labartex.New(broker, model, bridgeToken)
	if err != nil {
		return err
	}
	// Native tool-calling: when the runner sets P2P_LAB_ARTEX_NATIVE_TOOLS=1 (and the lab node's broker
	// was started with lab_infer_tools), the bridge forwards ARTEX's tools to the model natively instead
	// of the prompted-JSON protocol — capable models (e.g. gpt-oss:20b) emit native tool calls that the
	// prompted path cannot read. If the broker has tools disabled the bridge falls back per call, so the
	// flag is safe to set. SECURITY: tool defs/calls are relayed as data; nothing is executed here.
	if os.Getenv("P2P_LAB_ARTEX_NATIVE_TOOLS") == "1" {
		bridge.NativeTools = true
		log.Printf("p2plab-artex: native tool-calling enabled (broker must have lab_infer_tools on)")
	}
	addrCh := make(chan string, 1)
	go func() { _ = bridge.ListenAndServe(procCtx, 0, addrCh) }()
	bridgeAddr := <-addrCh
	bridgePort, err := portOf(bridgeAddr)
	if err != nil {
		return fail("inference bridge did not start", err)
	}
	log.Printf("p2plab-artex: inference bridge on %s (mode %s)", bridgeAddr, mode)

	// (2) local PostgreSQL on a unix socket only. The helper is image-specific; a failure here is a
	// hard error (ARTEX cannot run without its store).
	pgSockDir := filepath.Join(scratch, "pg")
	pgDataDir := filepath.Join(scratch, "pgdata")
	if err := startPostgres(procCtx, pgSockDir, pgDataDir, scratch, "artex", dbPassword); err != nil {
		return fail("postgres did not start", err)
	}
	// Stop the daemonized postmaster before we exit so it cannot keep the job's output pipe open and
	// make the runner record a spurious exit code (PC e2e fault). Deferred so it runs on every path.
	defer stopPostgres(pgDataDir)

	// (3) dynamic mode: start the person's own app on loopback, if a command was given.
	if mode == "dynamic" && strings.TrimSpace(os.Getenv("P2P_LAB_TARGET_CMD")) != "" {
		startTargetApp(procCtx, os.Getenv("P2P_LAB_TARGET_CMD"))
		waitForListen(procCtx, targetURL, 30*time.Second)
	}

	// (4) ARTEX, sealed + degraded. Capture stderr to read its one-time setup token.
	artexAddr := "127.0.0.1:8787"
	setupToken, err := startArtex(procCtx, artexBin, artexAddr, filepath.Join(scratch, "data"), labartex.ArtexEnv(labartex.ArtexEnvInput{
		Addr:            artexAddr,
		BridgeURL:       labartex.LoopbackURL(bridgePort),
		BridgeToken:     bridgeToken,
		Model:           model,
		PGSocketDir:     pgSockDir,
		PGDBName:        "artex",
		PGUser:          "artex", // the superuser startPostgres gives initdb
		PGPassword:      dbPassword,
		StateDir:        filepath.Join(scratch, "state"),
		AllowUnisolated: allowUnisolated, // mode B, dev-only; default false keeps ARTEX's isolation
	}))
	if err != nil {
		return fail("artex server did not start", err)
	}

	// (5) drive one task and write the report. The driver runs under taskCtx (the budget); ARTEX and
	// PostgreSQL keep running under procCtx for the grace period, so the driver's post-budget
	// findings read (on a fresh short context) can still reach a live ARTEX.
	client := labartex.NewArtexClient("http://" + artexAddr)
	// Idle-settle: if ARTEX stops doing real work for this long before the budget, finish and export
	// rather than sitting idle to the deadline. A static source review cannot close ARTEX's goal (no
	// network traffic to attach), so without this it would idle until the budget (PC e2e). 0 disables it.
	// The activity probe (the bridge's model-call traffic) is what makes "idle" mean genuinely idle: the
	// timer resets on any model call and never settles while a worker is mid-call or queued, so a busy
	// scan is never cut short (CWE-754). Without the probe the driver would run to the budget.
	// Default idle grace is mode-aware. A static source review churns in a tight loop once it has
	// recorded its findings — ARTEX cannot formally close a static goal offline (its acceptance wants
	// recorded network traffic the lab has none of), so it keeps re-checking with only short gaps
	// between model calls (observed max ~32 s across PC runs). A 120 s default settles such a run well
	// before the wall budget so it reaches `complete`, while staying far above the real inter-call gap;
	// a 300 s default was ~46 s too long and let a finished static scan end `partial` (PC run 3). A
	// dynamic run may legitimately pause longer while probing a slow app, so it keeps the 300 s default.
	// P2P_LAB_ARTEX_IDLE_GRACE_S overrides either (0 disables idle-settle; the run then goes to budget).
	defaultIdleGraceS := 300
	if mode == "static" {
		defaultIdleGraceS = 120
	}
	idleGraceS := atoiDefault(os.Getenv("P2P_LAB_ARTEX_IDLE_GRACE_S"), defaultIdleGraceS, 0, 86400)
	if idleGraceS > 0 {
		client.SetIdleGrace(time.Duration(idleGraceS) * time.Second)
		client.SetActivityProbe(bridge.Activity)
	}
	if err := client.WaitReady(taskCtx, 60*time.Second); err != nil {
		return fail("artex did not become ready", err)
	}
	rep, driveErr := labartex.Drive(taskCtx, client, labartex.DriveConfig{
		Mode:        mode,
		SetupToken:  setupToken,
		Password:    password,
		TargetURL:   targetURL,
		TargetDesc:  targetDesc,
		TargetPath:  targetPath,
		MaxFindings: maxFindings,
		PollEvery:   5 * time.Second,
	})
	// SECURITY (fail-closed, CWE-754): Drive always returns a non-nil report. Write it even when the
	// run did not complete — the report is marked Incomplete so it cannot be mistaken for a clean
	// result — and only then surface the error so the process exits non-zero.
	if rep == nil {
		rep = &lab.Report{Engine: "artex (" + mode + ")", Target: targetDesc, Tools: []string{"artex"},
			Incomplete: true, ModelNote: "ARTEX engine produced no report; the target was not assessed."}
	}
	if err := lab.WriteReport(out, rep); err != nil { // out already created above
		return err
	}
	status := "completed"
	if rep.Incomplete {
		status = "INCOMPLETE (target not fully assessed)"
	}
	fmt.Printf("p2plab-artex: %s — %d findings; report in %s\n", status, len(rep.Findings), out)
	if driveErr != nil {
		return fmt.Errorf("artex run incomplete: %w", driveErr)
	}
	return nil
}

// startArtex launches ARTEX with env (its traffic proxy disabled) and returns the setup token it
// prints to stderr. SECURITY: the token line is matched and consumed; it is not re-logged (CWE-532).
func startArtex(ctx context.Context, bin, addr, dataDir string, env []string) (string, error) {
	// ARTEX's data folder must be inside the Landlock-confined workspace (CWE-22, NIST AC-6); the
	// runner-created dataDir is under the job workspace, never a fixed /work path.
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", err
	}
	// -proxy "" disables ARTEX's recording MITM proxy (not usable with no network).
	cmd := exec.CommandContext(ctx, bin, "-addr", addr, "-data", dataDir, "-proxy", "")
	cmd.Env = append(os.Environ(), env...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	tokCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		sent := false
		for sc.Scan() {
			line := sc.Text()
			if t := labartex.ParseSetupToken(line); t != "" && !sent {
				sent = true
				tokCh <- t
			}
			// Forward ARTEX stderr minus the token line value for operator visibility.
			if labartex.ParseSetupToken(line) == "" {
				log.Printf("[artex] %s", line)
			}
		}
		if !sent {
			close(tokCh)
		}
	}()
	select {
	case t, ok := <-tokCh:
		if !ok || t == "" {
			return "", errors.New("ARTEX exited or closed its log before printing a setup token (see its [artex] lines)")
		}
		return t, nil
	case <-time.After(90 * time.Second):
		return "", errors.New("timed out waiting for ARTEX to start")
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// pgRunUser is the unprivileged OS user PostgreSQL runs as. SECURITY: PostgreSQL refuses to run as
// root, and in mode A the driver IS root (so ARTEX can do its own agent isolation), so the pg tools
// are dropped to this user. The user is created by the Debian postgresql package.
const pgRunUser = "postgres"

// startPostgres initialises (first run) and starts a local PostgreSQL that listens on a unix socket
// in sockDir only (no TCP). It is image-specific (expects initdb/pg_ctl/createdb on PATH).
//
// SECURITY: listen_addresses=” means the database is never on the network, even loopback TCP. When
// this driver runs as root (mode A, so ARTEX can isolate its own agents), PostgreSQL must NOT run as
// root; the pg tools are dropped to pgRunUser with `runuser` and the data/socket dirs are chowned to
// it. When the driver is already non-root (mode B, or a local non-root run) the tools run as-is. The
// `runuser` wrapper is used instead of a syscall credential so this file still cross-compiles.
func startPostgres(ctx context.Context, sockDir, dataDir, pwDir, db, dbPassword string) error {
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	// SECURITY (CWE-732, CWE-276): MkdirAll does NOT tighten an existing directory, and the image /
	// tmpfs may hand us these as group/world-accessible (0775). Force them to 0700 so no other local
	// user — including ARTEX's dropped, unprivileged agents — can reach the DB socket. This 0700 is
	// one of the two controls (with password auth below) that lets ARTEX's isolation self-test pass.
	for _, d := range []string{sockDir, dataDir} {
		if err := os.Chmod(d, 0o700); err != nil {
			return fmt.Errorf("tighten %s to 0700: %w", d, err)
		}
	}
	asRoot := os.Geteuid() == 0 // -1 on platforms without euid (e.g. Windows): never "root"
	if asRoot {
		// Hand the dirs to the pg user so the dropped tools can read/write them (NIST AC-6, CWE-250).
		if err := runCmd(ctx, "chown", "-R", pgRunUser+":"+pgRunUser, dataDir, sockDir); err != nil {
			return fmt.Errorf("chown pg dirs: %w", err)
		}
	}
	// pgArgv prepends `runuser -u <pgRunUser> --` when we are root, else runs the tool directly.
	pgArgv := func(args ...string) []string {
		if asRoot {
			return append([]string{"runuser", "-u", pgRunUser, "--"}, args...)
		}
		return args
	}
	if _, err := os.Stat(dataDir + "/PG_VERSION"); errors.Is(err, os.ErrNotExist) {
		// SECURITY: initialise with password auth (scram-sha-256), NOT trust — ARTEX refuses to start
		// if an unprivileged agent could open its DB without a credential (CWE-306). The superuser
		// password is supplied through a 0600 pwfile that is removed immediately, never on the argv
		// (so it cannot leak via the process list, CWE-214). UTF-8 encoding+locale so ARTEX can seed
		// its record_fact tool (SQL_ASCII, the initdb default in a C-locale image, breaks it).
		pwPath, err := writePwFile(pwDir, dbPassword, asRoot)
		if err != nil {
			return err
		}
		a := pgArgv("initdb", "-D", dataDir, "-U", "artex", "--auth=scram-sha-256",
			"--pwfile="+pwPath, "--encoding=UTF8", "--locale=C.UTF-8")
		runErr := runCmd(ctx, a[0], a[1:]...)
		_ = os.Remove(pwPath) // SECURITY: drop the plaintext password file as soon as initdb read it.
		if runErr != nil {
			return runErr
		}
	}
	// -h '' disables TCP; -k sets the unix socket directory.
	a := pgArgv("pg_ctl", "-D", dataDir, "-w", "-o", "-k "+sockDir+" -h ''", "start")
	if err := runCmd(ctx, a[0], a[1:]...); err != nil {
		return err
	}
	// Create the database (ignore "already exists"). PGPASSWORD lets the dropped tool authenticate.
	a = pgArgv("createdb", "-h", sockDir, "-U", "artex", db)
	_ = runCmdEnv(ctx, []string{"PGPASSWORD=" + dbPassword}, a[0], a[1:]...)
	return nil
}

// stopPostgres shuts the local PostgreSQL down. `pg_ctl start` launches the postmaster as a DAEMON, so
// it is NOT a child of this process and does not die when the driver's context is cancelled; left
// running it keeps the job's inherited stdout/stderr pipe open, so the lab runner never sees EOF and
// records a spurious exit code even after a clean finish (PC e2e fault). This is called just before the
// driver exits. SECURITY: best-effort cleanup (CWE-404); runs on a fresh short context (the run's own
// context is already cancelled by then) and, as root, through `runuser` as the unprivileged pg user so
// shutdown never runs as root. `-m immediate` so it never blocks on connections.
func stopPostgres(dataDir string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	args := []string{"pg_ctl", "-D", dataDir, "-m", "immediate", "-w", "-t", "10", "stop"}
	if os.Geteuid() == 0 {
		args = append([]string{"runuser", "-u", pgRunUser, "--"}, args...)
	}
	if err := runCmd(ctx, args[0], args[1:]...); err != nil {
		log.Printf("p2plab-artex: PostgreSQL shutdown (non-fatal): %v", err)
	}
}

// writePwFile writes the PostgreSQL superuser password to a 0600 file for initdb --pwfile, so it is
// never passed on the command line (CWE-214). When running as root it is chowned to the pg user
// (initdb runs as that user via runuser and must be able to read it).
//
// dir must NOT be the data directory: initdb refuses a data directory that holds any file, even a
// dot file. SECURITY: os.CreateTemp makes a new 0600 file with an unpredictable name and O_EXCL, so
// nothing planted at a known path is followed or reused (CWE-377, CWE-59).
func writePwFile(dir, password string, asRoot bool) (string, error) {
	f, err := os.CreateTemp(dir, ".pgpw-*")
	if err != nil {
		return "", err
	}
	p := f.Name()
	_, werr := f.WriteString(password + "\n")
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	if asRoot {
		cmd := exec.Command("chown", pgRunUser+":"+pgRunUser, p)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			_ = os.Remove(p)
			return "", fmt.Errorf("chown pwfile: %w", err)
		}
	}
	return p, nil
}

// startTargetApp launches the person's own app in the background (dynamic mode). It runs under the
// lab budget ctx and is killed when the run ends. SECURITY: this executes the person's own code,
// which is only acceptable inside the no-egress lab (section 8.3); the command comes from the runner
// config, not from a job field.
func startTargetApp(ctx context.Context, command string) {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Stdout = os.Stderr // its output goes to the operator log, never into the report
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("p2plab-artex: target app failed to start: %v", err)
		return
	}
	log.Printf("p2plab-artex: started target app")
}

// waitForListen blocks until url's host:port accepts a TCP connection or the deadline passes.
func waitForListen(ctx context.Context, url string, d time.Duration) {
	hp := labartexHostPort(url)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		c, err := net.DialTimeout("tcp", hp, 2*time.Second)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	log.Printf("p2plab-artex: target %s did not come up in %s; continuing", hp, d)
}

func labartexHostPort(url string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(url, "http://"), "https://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if !strings.ContainsRune(s, ':') {
		s += ":80"
	}
	return s
}

func runCmd(ctx context.Context, name string, args ...string) error {
	return runCmdEnv(ctx, nil, name, args...)
}

// runCmdEnv runs a command with extra environment entries appended to the parent environment.
// SECURITY: used to pass PGPASSWORD to pg tools via the environment rather than the argv, so the
// secret never appears in the process list (CWE-214). Output goes to the operator log, not the report.
func runCmdEnv(ctx context.Context, extraEnv []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.Run()
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// grantAgentRead walks the target source tree at root and ADDS read on regular files (g+r, o+r) and
// read+traverse on directories (g+rx, o+rx), for GROUP and OTHERS, leaving owner and write/execute-on-
// file bits untouched. The group bits matter because ARTEX drops its agents to a user whose group owns
// the workspace tree: when a process's GID matches a file's group, the kernel uses the GROUP permission
// bits and ignores the (more permissive) OTHER bits, so o+r alone left the agents locked out. Any path
// equal to one of skip (absolute dir paths) is left alone and its whole subtree is not descended, so the
// lab's own scratch and output directories keep their tight 0700.
//
// Parameters: root is the directory to widen (the target's own source); skip is the set of directories
// to leave at their current mode (the scratch and report-output trees). Returns the first error from
// stat/chmod, or a walk error (fail-closed: if we cannot make the source readable, the caller fails
// the run rather than silently assessing nothing).
//
// SECURITY: only the read and search bits are ever set, never write or execute-on-files, and only
// under root (CWE-732, NIST AC-6). Symlinks, sockets, pipes and devices are not followed or chmod'd
// (CWE-59). This widening is acceptable ONLY inside the sealed, no-network lab container, where the
// sole other local users are ARTEX's own dropped agents and the Postgres role, all contained by the
// netns and the egress canaries (ADR-063 section 8.3). Caller gates this on being container-root.
func grantAgentRead(root string, skip ...string) error {
	skipSet := make(map[string]bool, len(skip))
	for _, s := range skip {
		if s != "" {
			skipSet[filepath.Clean(s)] = true
		}
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if skipSet[filepath.Clean(p)] {
			if d.IsDir() {
				return fs.SkipDir // do not descend into or widen the lab's own scratch/out
			}
			return nil
		}
		// SECURITY (CWE-59): never follow or alter a symlink, socket, pipe or device; only regular
		// files and directories carry source the review needs to open.
		if d.Type()&(fs.ModeSymlink|fs.ModeSocket|fs.ModeNamedPipe|fs.ModeDevice|fs.ModeIrregular) != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode().Perm()
		if d.IsDir() {
			mode |= 0o055 // g+rx, o+rx: group (the agents' own group) and others may list and traverse
		} else {
			mode |= 0o044 // g+r, o+r: group (the agents' own group) and others may read
		}
		return os.Chmod(p, mode)
	})
}

// resolveUnder returns p if it is absolute, else base/p. Used so a relative P2P_LAB_OUT (the
// gateway sends "out") lands inside the Landlock-confined job workspace, while an operator may still
// pass an absolute path for a local developer run.
func resolveUnder(base, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

func atoiDefault(s string, def, lo, hi int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < lo || n > hi {
		return def
	}
	return n
}

func portOf(addr string) (int, error) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(p)
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
