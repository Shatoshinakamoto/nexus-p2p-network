// Command p2pshard is the head node of a split ("sharded") model session started by the gateway
// (docs/features/split-sessions.md, docs/commands/p2pshard.md).
//
// It registers with the gateway as a "distributed" node for one model, accepts the gateway's signed /api/chat
// requests and answers each one by running p2p_stage_head (P2P-AI-Distributed/CPP) with the single-use plan the
// gateway signed for that request. The tail stage (p2p_stage_worker) runs separately and stays up.
//
//	p2pshard serve --config p2pshard.json
//	    Serves until SIGINT/SIGTERM, then deregisters.
//	p2pshard check --config p2pshard.json
//	    Validates the config and that every file it names exists, then exits (no network).
//	p2pshard version
//
// Exit codes: 0 success; 1 runtime failure (listen, TLS files); 2 invalid arguments or config, or running as root.
//
// Security: fails closed on any config problem (NIST CM-6); never runs as root (CWE-250); secrets are read from
// owner-only files and never logged (CWE-522, CWE-532); request handling is in internal/shard (signature, replay,
// bounds). Dependencies: Go standard library and this module's internal/shard.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/shard"
)

const version = "0.1.0"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run is main without os.Exit, so tests can call it.
func run(args []string, stdout, stderr io.Writer) int {
	// SECURITY: the head needs no privilege (port above 1024, files it owns); refuse root (CWE-250). Geteuid is -1
	// on Windows.
	if os.Geteuid() == 0 && os.Getenv("P2PSHARD_TEST_ALLOW_ROOT") != "1" {
		fmt.Fprintln(stderr, "p2pshard: refusing to run as root")
		return 2
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: p2pshard serve|check --config FILE [--engine cpp|nexus] | p2pshard version")
		return 2
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(stdout, "p2pshard", version)
		return 0
	case "serve", "check":
	default:
		fmt.Fprintf(stderr, "p2pshard: unknown command %q\n", sanitize(args[0]))
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the p2pshard JSON config (required)")
	// ADR-038 E5: overrides head.engine (cpp = p2p_stage_head, nexus = nexus-runtime stage head).
	engine := fs.String("engine", "", "head stage engine: cpp or nexus (default: the config's head.engine, else cpp)")
	if err := fs.Parse(args[1:]); err != nil || *cfgPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "p2pshard: --config FILE is required")
		return 2
	}
	if *engine != "" && *engine != shard.EngineCPP && *engine != shard.EngineNexus {
		fmt.Fprintln(stderr, "p2pshard: --engine must be cpp or nexus")
		return 2
	}
	cfg, err := shard.LoadConfigEngine(*cfgPath, *engine)
	if err != nil {
		fmt.Fprintln(stderr, "p2pshard:", err)
		return 2
	}
	if err := checkFiles(cfg); err != nil {
		fmt.Fprintln(stderr, "p2pshard:", err)
		return 2
	}
	key, err := shard.ReadSecret(cfg.SigningKeyFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2pshard: signing_key_file:", err)
		return 2
	}
	enroll, err := shard.ReadSecret(cfg.EnrollTokenFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2pshard: enroll_token_file:", err)
		return 2
	}
	// SECURITY: SP 800-107 / RFC 2104: an HMAC-SHA256 key shorter than 32 bytes is refused (CWE-326).
	if len(key) < 32 {
		fmt.Fprintln(stderr, "p2pshard: signing_key_file must hold at least 32 characters (GATEWAY_SIGNING_KEY)")
		return 2
	}
	if args[0] == "check" {
		fmt.Fprintln(stdout, "p2pshard: config ok for model", cfg.Model.Name, "engine", cfg.Head.Engine)
		return 0
	}
	return serve(cfg, []byte(key), enroll, stderr)
}

// checkFiles makes sure every path the config names is there before the node registers, so a typo fails the start
// instead of every request. The head binary is looked up on PATH when it has no directory part.
func checkFiles(c *shard.Config) error {
	if _, err := exec.LookPath(c.Head.Binary); err != nil {
		return fmt.Errorf("head.binary %q not found or not executable", c.Head.Binary)
	}
	files := map[string]string{"model.path": c.Model.Path, "head.ca": c.Head.CA, "head.cert": c.Head.Cert,
		"head.key": c.Head.Key, "head.identity_seed": c.Head.IdentitySeed, "head.trust": c.Head.Trust}
	if c.Head.CRL != "" {
		files["head.crl"] = c.Head.CRL
	}
	if c.GatewayCA != "" {
		files["gateway_ca"] = c.GatewayCA
	}
	if c.TLSCert != "" {
		files["tls_cert"], files["tls_key"] = c.TLSCert, c.TLSKey
	}
	for field, p := range files {
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("%s: %s is not a readable regular file", field, p)
		}
	}
	return nil
}

func serve(cfg *shard.Config, key []byte, enroll string, stderr io.Writer) int {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	var caPEM []byte
	if cfg.GatewayCA != "" {
		b, err := os.ReadFile(cfg.GatewayCA)
		if err != nil || len(b) > 1<<20 {
			fmt.Fprintln(stderr, "p2pshard: cannot read gateway_ca")
			return 2
		}
		caPEM = b
	}
	reg, err := shard.NewRegistrar(cfg, enroll, caPEM, log)
	if err != nil {
		fmt.Fprintln(stderr, "p2pshard:", err)
		return 2
	}
	// The head runner: resident (default) keeps one p2p_stage_head with its layers loaded; per_request starts one
	// for every request. With head.layers set, the layers load now, before the node registers, so the gateway
	// only sends requests to a head that can answer at once.
	var runner shard.Runner = &shard.HeadRunner{Cfg: cfg}
	if cfg.Head.Mode == "resident" {
		res := &shard.ResidentRunner{Cfg: cfg, Log: log}
		defer res.Close()
		if cfg.Head.Layers != "" {
			log.Info("loading the head's layers", "layers", cfg.Head.Layers)
			lctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Head.LoadTimeoutS)*time.Second)
			err := res.Start(lctx)
			cancel()
			if err != nil {
				fmt.Fprintln(stderr, "p2pshard: the head could not load its layers:", err)
				return 1
			}
		}
		runner = res
	}
	// The computer's own limits over all programs that lend (DSV-72). p2psplit starts this program, so it follows them too.
	lend, err := lendlimits.Open(func(f string, a ...any) { log.Info(fmt.Sprintf(f, a...)) })
	if err != nil {
		fmt.Fprintln(stderr, "p2pshard:", err)
		return 2
	}
	defer lend.Close()
	handler := shard.NewServer(cfg, key, runner, log)
	handler.Lend = lend
	srv := &http.Server{
		Handler: handler,
		// SECURITY: header and idle timeouts against slow clients (CWE-400). No write timeout: one answer can take
		// as long as run_timeout_s, which bounds the handler itself.
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	if cfg.TLSCert != "" {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: NIST SC-8, TLS 1.2 minimum
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintln(stderr, "p2pshard: cannot listen on", cfg.Listen)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			errc <- srv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	log.Info("p2pshard serving", "version", version, "listen", ln.Addr().String(), "model", cfg.Model.Name,
		"tls", cfg.TLSCert != "")
	regDone := make(chan struct{})
	go func() { reg.Loop(ctx); close(regDone) }()
	code := 0
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server stopped", "error", err.Error())
			code = 1
		}
		stop()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	<-regDone
	return code
}

// sanitize keeps an operator-typed word printable and short before it is echoed (CWE-117).
func sanitize(s string) string {
	out := []rune{}
	for _, r := range s {
		if len(out) >= 64 {
			break
		}
		if r >= 0x20 && r < 0x7f {
			out = append(out, r)
		}
	}
	return string(out)
}
