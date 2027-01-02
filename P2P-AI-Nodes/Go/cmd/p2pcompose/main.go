//go:build linux

// Command p2pcompose is the compose broker of a volunteer node (docs/features/compose-broker.md,
// docs/commands/p2pcompose.md). It runs in its own container with no network at all and is the only part of the
// node stack that holds the Docker engine's socket. It serves gateway-signed compose_up_test commands, forwarded
// by the node, on a Unix socket: it checks the compose document again, runs it on isolated networks, runs one
// check, reports, and removes everything the test made.
//
// Usage: p2pcompose [--check] [--healthcheck] [--socket-gid] [--remove-spaces] [--version]
//
// --remove-spaces removes every space and snapshot from the engine and exits (stop the broker first).
//
// The broker also starts its own image as the helper that carries a space's web preview, with the arguments
// relay-idle, relay-dial HOST PORT and hosts-add NAME:ADDRESS... (relay.go); they are not for people.
//
// --socket-gid prints the group id of P2P_COMPOSE_DOCKER_SOCKET and exits; setup runs it in a throw-away container
// to learn the group the broker needs (on Docker Desktop the socket's group exists only inside its VM).
//
// Configuration is read from the environment (trust boundary: the volunteer who runs the node):
//
//	P2P_COMPOSE_GATEWAY_ID           the gateway's GATEWAY_ID (required)
//	P2P_COMPOSE_GATEWAY_PUBKEY_FILE  file with the gateway's node-command public key, 64 hex (required)
//	P2P_COMPOSE_SOCKET               the broker's Unix socket (default /run/p2p-compose/compose.sock)
//	P2P_COMPOSE_DOCKER_SOCKET        the engine's Unix socket (default /var/run/docker.sock; a rootless engine's
//	                                 socket is the safer choice)
//	P2P_COMPOSE_REGISTRIES           registries images may come from, comma-separated DNS names, 1-16
//	                                 (default docker.io,ghcr.io,quay.io,registry.access.redhat.com)
//	P2P_COMPOSE_MAX_SERVICES         services in one test, 1-16 (default 5)
//	P2P_COMPOSE_MAX_TIMEOUT_S        longest test, 60-600 seconds (default 600)
//	P2P_COMPOSE_MEMORY_BUDGET_MB     memory of all services of a test, 256-65536 (default 4096)
//	P2P_COMPOSE_CPU_BUDGET           CPUs of all services of a test, 1-64 (default 4)
//	P2P_COMPOSE_DISK_BUDGET_MB       bytes the containers may write to their own layers, 256-65536 (default 2048)
//	P2P_COMPOSE_IMAGE_BUDGET_MB      size of all images of a test, 256-65536 (default 4096)
//	P2P_COMPOSE_VOLUME_MB            size of each volume and in-memory mount (tmpfs), 8-1024 (default 64)
//	P2P_COMPOSE_MAX_CONCURRENT       tests at the same time, 1-2 (default 1)
//	P2P_COMPOSE_KEEP_IMAGES          0 (default: remove the images a test pulled) | 1 (keep them as a cache)
//	P2P_COMPOSE_SPACES               spaces (workspaces that stay) at the same time, 0-32 (default 0: not offered)
//	P2P_COMPOSE_SPACES_MEMORY_MB     memory of all spaces together, 256-1048576 (default 4096)
//	P2P_COMPOSE_SPACES_CPUS          CPUs of all spaces together, 1-256 (default 4)
//	P2P_COMPOSE_SPACES_DISK_MB       what all spaces together may write to disk, 256-10485760 (default 10240)
//	P2P_COMPOSE_SPACES_MAX_TTL_S     longest life of a space, 300-2592000 seconds (default 86400)
//	P2P_COMPOSE_SPACES_MAX_IDLE_S    longest time an unused space keeps running before it is frozen, 60-86400 (default 3600)
//	P2P_COMPOSE_SPACES_SNAPSHOTS     snapshots kept, 0-64 (default 4)
//	P2P_COMPOSE_SPACES_SNAPSHOT_DAYS days a snapshot is kept, 1-90 (default 7)
//	P2P_COMPOSE_SPACES_ISOLATION     weakest isolation accepted: container (default) | gvisor | vm; the last two need
//	                                 the runtime runsc or Kata Containers in the engine
//	P2P_COMPOSE_SPACES_VM_IMAGE      local image for virtual machines (deploy/vm/Dockerfile); empty: not offered
//	P2P_COMPOSE_SPACES_PACKAGES      container name of the package proxy workspaces may use (default: none, no way out)
//	P2P_COMPOSE_SPACES_DATA          NAME=VOLUME pairs, comma-separated, at most 8: volumes a space may mount read-only
//	P2P_COMPOSE_SPACES_RELAY_IMAGE   image that carries web previews (default: the image this broker runs from)
//	P2P_COMPOSE_ALLOW_NETWORK        0 (default) | 1 -- 1 is INSECURE, DEV ONLY: start although the container has
//	                                 a network interface besides loopback (nodes then do not use the broker)
//
// Exit codes: 0 clean stop, --check ok or --healthcheck ok; 1 runtime failure or an unhealthy broker; 2 invalid
// configuration or an unsafe environment (root, a network interface).
//
// Security: fails closed on every setting (NIST CM-6); never runs as root (CWE-250); refuses to start with a
// network interface (NIST SC-7: the broker needs none, so a bug in it cannot reach anything); verifies every
// command's gateway signature itself (CWE-345); sends no registry credentials (CWE-522); holds no secret (the
// gateway's key is public). The Docker socket it holds is root on the host: that accepted risk, and why the
// broker is the only holder, is in docs/SECURITY-LOG.md (2026-11-12, compose broker).
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/composebroker"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

var (
	gatewayIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	registryRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	ipLikeRe    = regexp.MustCompile(`^[0-9.]+$`)
)

// envInt reads an integer setting inside [lo, hi]; an empty value gives def.
// SECURITY: a value out of range is an error, never silently clamped (fail closed, CWE-20).
func envInt(name string, def, lo, hi int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", name, lo, hi)
	}
	return n, nil
}

// envBool reads a 0/1 setting.
func envBool(name string) (bool, error) {
	switch os.Getenv(name) {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, fmt.Errorf("%s must be 0 or 1", name)
}

// sockPath validates an absolute Unix socket path.
func sockPath(name, def string) (string, error) {
	p := os.Getenv(name)
	if p == "" {
		p = def
	}
	if !strings.HasPrefix(p, "/") || len(p) > 100 || strings.Contains(p, "..") {
		return "", fmt.Errorf("%s must be an absolute path of at most 100 bytes", name)
	}
	return p, nil
}

// registries reads P2P_COMPOSE_REGISTRIES.
// SECURITY: plain DNS names only; no address, port or localhost, so the list cannot point the engine at the LAN
// (CWE-918).
func registries() ([]string, error) {
	v := strings.TrimSpace(os.Getenv("P2P_COMPOSE_REGISTRIES"))
	if v == "" {
		return composebroker.DefaultLimits().Registries, nil
	}
	var out []string
	for _, r := range strings.Split(v, ",") {
		r = strings.TrimSpace(r)
		if !registryRe.MatchString(r) || ipLikeRe.MatchString(r) || len(out) >= 16 {
			return nil, errors.New("P2P_COMPOSE_REGISTRIES must be 1-16 comma-separated registry DNS names (no addresses, ports or localhost)")
		}
		out = append(out, r)
	}
	return out, nil
}

// onlyLoopback reports whether every network interface that is up is a loopback one.
func onlyLoopback() (bool, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			return false, nil
		}
	}
	return true, nil
}

// healthcheck asks the running broker for its info record over its socket (the image has no shell).
func healthcheck(sock string) error {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
	res, err := c.Get("http://compose/v1/compose/info")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return nil
}

// limits reads every limit setting.
func limits() (composebroker.Limits, error) {
	lim := composebroker.DefaultLimits()
	var err error
	var n int64
	if n, err = envInt("P2P_COMPOSE_MAX_SERVICES", 5, 1, 16); err != nil {
		return lim, err
	}
	lim.MaxServices = int(n)
	if n, err = envInt("P2P_COMPOSE_MAX_TIMEOUT_S", 600, 60, 600); err != nil {
		return lim, err
	}
	lim.MaxTimeout = time.Duration(n) * time.Second
	if n, err = envInt("P2P_COMPOSE_MEMORY_BUDGET_MB", 4096, 256, 65536); err != nil {
		return lim, err
	}
	lim.MemoryBudget = n << 20
	if n, err = envInt("P2P_COMPOSE_CPU_BUDGET", 4, 1, 64); err != nil {
		return lim, err
	}
	lim.CPUBudget = float64(n)
	if n, err = envInt("P2P_COMPOSE_DISK_BUDGET_MB", 2048, 256, 65536); err != nil {
		return lim, err
	}
	lim.DiskBudget = n << 20
	if n, err = envInt("P2P_COMPOSE_IMAGE_BUDGET_MB", 4096, 256, 65536); err != nil {
		return lim, err
	}
	lim.ImageBudget = n << 20
	if n, err = envInt("P2P_COMPOSE_VOLUME_MB", 64, 8, 1024); err != nil {
		return lim, err
	}
	lim.TmpfsBytes = n << 20
	if lim.KeepImages, err = envBool("P2P_COMPOSE_KEEP_IMAGES"); err != nil {
		return lim, err
	}
	if lim.Registries, err = registries(); err != nil {
		return lim, err
	}
	return lim, nil
}

func main() {
	// SECURITY: the helper modes come first and touch neither the engine nor any setting (relay.go).
	if len(os.Args) > 1 && (os.Args[1] == "relay-idle" || os.Args[1] == "relay-dial") {
		os.Exit(relay(os.Args[1:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "hosts-add" {
		os.Exit(hostsAdd("/etc/hosts", os.Args[2:]))
	}
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("p2pcompose", flag.ContinueOnError)
	check := fs.Bool("check", false, "validate the configuration and environment, print the info record, exit")
	health := fs.Bool("healthcheck", false, "ask the running broker for its info record and exit 0 or 1")
	ver := fs.Bool("version", false, "print the version and exit")
	removeSpaces := fs.Bool("remove-spaces", false, "remove every space and snapshot from the engine and exit")
	gidOf := fs.Bool("socket-gid", false, "print the group id of the engine socket and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if *ver {
		fmt.Println("p2pcompose " + composebroker.Version)
		return 0
	}
	if *gidOf {
		dsock, err := sockPath("P2P_COMPOSE_DOCKER_SOCKET", "/var/run/docker.sock")
		if err != nil {
			fmt.Fprintln(os.Stderr, "p2pcompose:", err)
			return 2
		}
		var st syscall.Stat_t
		if err := syscall.Stat(dsock, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
			fmt.Fprintln(os.Stderr, "p2pcompose: the engine socket is missing or not a socket")
			return 1
		}
		fmt.Println(st.Gid)
		return 0
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	die := func(code int, err error) int {
		fmt.Fprintln(os.Stderr, "p2pcompose:", err)
		return code
	}
	sock, err := sockPath("P2P_COMPOSE_SOCKET", "/run/p2p-compose/compose.sock")
	if err != nil {
		return die(2, err)
	}
	if *health {
		if err := healthcheck(sock); err != nil {
			return 1
		}
		return 0
	}
	// SECURITY: never as root (CWE-250, CIS Docker 4.1). The engine socket is reached through its group.
	if os.Geteuid() == 0 {
		return die(2, errors.New("refusing to run as root; run as a dedicated non-root UID in the socket's group"))
	}
	// SECURITY: the broker needs no network (both of its sockets are files). With an interface it could be
	// reached, or reach out, if it had a bug; it refuses to start (NIST SC-7, fail closed).
	network := "none"
	lo, err := onlyLoopback()
	allowNet, berr := envBool("P2P_COMPOSE_ALLOW_NETWORK")
	if berr != nil {
		return die(2, berr)
	}
	if err != nil || !lo {
		if !allowNet {
			return die(2, errors.New("the broker has a network interface; run it with network_mode: none"))
		}
		// SECURITY-WARNING: INSECURE - DEV ONLY. Reported in info; nodes do not use a broker that is not "none".
		network = "attached"
		log.Printf("p2pcompose: WARNING: a network interface is present; continuing because P2P_COMPOSE_ALLOW_NETWORK=1 (INSECURE, DEV ONLY)")
	}
	gid := os.Getenv("P2P_COMPOSE_GATEWAY_ID")
	if !gatewayIDRe.MatchString(gid) {
		return die(2, errors.New("P2P_COMPOSE_GATEWAY_ID is missing or invalid"))
	}
	raw, err := os.ReadFile(os.Getenv("P2P_COMPOSE_GATEWAY_PUBKEY_FILE"))
	if err != nil {
		return die(2, errors.New("P2P_COMPOSE_GATEWAY_PUBKEY_FILE is missing or unreadable"))
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(pub) != 32 {
		return die(2, errors.New("P2P_COMPOSE_GATEWAY_PUBKEY_FILE must hold 64 hex characters"))
	}
	dsock, err := sockPath("P2P_COMPOSE_DOCKER_SOCKET", "/var/run/docker.sock")
	if err != nil {
		return die(2, err)
	}
	lim, err := limits()
	if err != nil {
		return die(2, err)
	}
	conc, err := envInt("P2P_COMPOSE_MAX_CONCURRENT", 1, 1, 2)
	if err != nil {
		return die(2, err)
	}
	spaces, err := spaceConfig()
	if err != nil {
		return die(2, err)
	}
	eng := composebroker.NewEngine(dsock)
	runner := composebroker.NewRunner(eng, lim)
	srv := composebroker.NewServer(runner, node.NewEnvelopeVerifier(gid, pub), network, int(conc))
	srv.Spaces = composebroker.NewSpaces(runner, spaces)
	if *removeSpaces {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := eng.Negotiate(ctx); err != nil {
			return die(1, errors.New("the Docker engine is not reachable"))
		}
		if err := srv.Spaces.RemoveAll(ctx); err != nil {
			return die(1, errors.New("some spaces or snapshots could not be removed"))
		}
		return 0
	}
	if *check {
		out, _ := json.MarshalIndent(srv.Info(), "", "  ")
		fmt.Println(string(out))
		return 0
	}
	// Leftovers of a crashed or killed broker are removed before the first test.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	if err := eng.Negotiate(ctx); err != nil {
		log.Printf("p2pcompose: the Docker engine is not reachable yet; tests are refused until it is")
	} else if err := composebroker.Sweep(ctx, eng); err != nil {
		log.Printf("p2pcompose: %v", err)
	}
	cancel()
	// A socket left by an earlier run is removed; anything else at that path is refused.
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return die(2, errors.New("P2P_COMPOSE_SOCKET exists and is not a socket"))
		}
		_ = os.Remove(sock)
	}
	old := syscall.Umask(0o117) // socket created 0660: the node's group may connect, others not
	ln, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return die(1, fmt.Errorf("listen: %w", err))
	}
	hs := &http.Server{Handler: srv,
		// SECURITY: bounded request headers and slow-client timeouts (CWE-400). No write timeout: a test may take
		// the volunteer's whole time limit, and its own context bounds it.
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	// Spaces are watched as long as the broker runs, and frozen when it stops.
	wctx, wstop := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() { defer close(watched); srv.Spaces.Start(wctx) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		wstop()
		// Running tests clean up in their own contexts; Shutdown waits for their answers up to 100 s.
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
	}()
	log.Printf("p2pcompose %s: serving on %s, engine %s (API %s), network %s, registries %s", composebroker.Version,
		sock, orDash(eng.Server), orDash(eng.APIVersion()), network, strings.Join(lim.Registries, ","))
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("p2pcompose: %v", err)
		wstop()
		<-watched
		return 1
	}
	<-watched
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
