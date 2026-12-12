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
//	P2P_LAB_OUT           output folder for the report (default /work/out)
//	P2P_LAB_TARGET        short label of the target (its name/path), for the task + report
//	P2P_LAB_TARGET_URL    dynamic mode: where the person's app listens on loopback (default http://127.0.0.1:8080)
//	P2P_LAB_TARGET_CMD    dynamic mode: optional command to start that app inside the lab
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
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/labartex"
)

func main() {
	if err := run(); err != nil {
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
	out := envOr("P2P_LAB_OUT", "/work/out")
	targetDesc := envOr("P2P_LAB_TARGET", "your own code")
	targetURL := envOr("P2P_LAB_TARGET_URL", "http://127.0.0.1:8080")
	artexBin := envOr("P2P_LAB_ARTEX_BIN", "/usr/local/bin/artex")
	maxFindings := atoiDefault(os.Getenv("P2P_LAB_MAX_FINDINGS"), 2000, 1, 10000)
	wallS := atoiDefault(os.Getenv("P2P_LAB_MAX_WALL_S"), 1800, 1, 86400)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(wallS)*time.Second)
	defer cancel()

	// Per-run secrets. SECURITY: CSPRNG (NIST SC-13); never logged (CWE-532).
	password, err := randHex(24)
	if err != nil {
		return err
	}
	bridgeToken, err := randHex(24)
	if err != nil {
		return err
	}

	// (1) the broker->OpenAI bridge on a free loopback port.
	bridge, err := labartex.New(broker, model, bridgeToken)
	if err != nil {
		return err
	}
	addrCh := make(chan string, 1)
	go func() { _ = bridge.ListenAndServe(ctx, 0, addrCh) }()
	bridgeAddr := <-addrCh
	bridgePort, err := portOf(bridgeAddr)
	if err != nil {
		return err
	}
	log.Printf("p2plab-artex: inference bridge on %s (mode %s)", bridgeAddr, mode)

	// (2) local PostgreSQL on a unix socket only. The helper is image-specific; a failure here is a
	// hard error (ARTEX cannot run without its store).
	pgSockDir := "/work/artex-pg"
	if err := startPostgres(ctx, pgSockDir, "artex"); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}

	// (3) dynamic mode: start the person's own app on loopback, if a command was given.
	if mode == "dynamic" && strings.TrimSpace(os.Getenv("P2P_LAB_TARGET_CMD")) != "" {
		startTargetApp(ctx, os.Getenv("P2P_LAB_TARGET_CMD"))
		waitForListen(ctx, targetURL, 30*time.Second)
	}

	// (4) ARTEX, sealed + degraded. Capture stderr to read its one-time setup token.
	artexAddr := "127.0.0.1:8787"
	setupToken, err := startArtex(ctx, artexBin, artexAddr, labartex.ArtexEnv(labartex.ArtexEnvInput{
		Addr:        artexAddr,
		BridgeURL:   labartex.LoopbackURL(bridgePort),
		BridgeToken: bridgeToken,
		Model:       model,
		PGSocketDir: pgSockDir,
		PGDBName:    "artex",
		PGUser:      "artex", // the superuser startPostgres gives initdb
		StateDir:    "/work/artex-state",
	}))
	if err != nil {
		return fmt.Errorf("start artex: %w", err)
	}

	// (5) drive one task and write the report.
	client := labartex.NewArtexClient("http://" + artexAddr)
	if err := client.WaitReady(ctx, 60*time.Second); err != nil {
		return err
	}
	rep, err := labartex.Drive(ctx, client, labartex.DriveConfig{
		Mode:        mode,
		SetupToken:  setupToken,
		Password:    password,
		TargetURL:   targetURL,
		TargetDesc:  targetDesc,
		MaxFindings: maxFindings,
		PollEvery:   5 * time.Second,
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	if err := lab.WriteReport(out, rep); err != nil {
		return err
	}
	fmt.Printf("p2plab-artex: %d findings; report in %s\n", len(rep.Findings), out)
	return nil
}

// startArtex launches ARTEX with env (its traffic proxy disabled) and returns the setup token it
// prints to stderr. SECURITY: the token line is matched and consumed; it is not re-logged (CWE-532).
func startArtex(ctx context.Context, bin, addr string, env []string) (string, error) {
	// -proxy "" disables ARTEX's recording MITM proxy (not usable with no network).
	cmd := exec.CommandContext(ctx, bin, "-addr", addr, "-data", "/work/artex-data", "-proxy", "")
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

// startPostgres initialises (first run) and starts a local PostgreSQL that listens on a unix socket
// in sockDir only (no TCP). It is image-specific (expects initdb/pg_ctl/createdb on PATH).
// SECURITY: listen_addresses=” means the database is never on the network, even loopback TCP.
func startPostgres(ctx context.Context, sockDir, db string) error {
	dataDir := "/work/pgdata"
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(dataDir + "/PG_VERSION"); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return err
		}
		if err := runCmd(ctx, "initdb", "-D", dataDir, "-U", "artex", "--auth=trust"); err != nil {
			return err
		}
	}
	// -h '' disables TCP; -k sets the unix socket directory.
	if err := runCmd(ctx, "pg_ctl", "-D", dataDir, "-w", "-o", "-k "+sockDir+" -h ''", "start"); err != nil {
		return err
	}
	// Create the database (ignore "already exists").
	_ = runCmd(ctx, "createdb", "-h", sockDir, "-U", "artex", db)
	return nil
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
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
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
