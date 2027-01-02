// Command p2pegress is the egress proxy of a volunteer node's internet tools
// (docs/features/egress-proxy.md, docs/commands/p2pegress.md).
//
// It is the only container of the node that has both the internal network of the web runner and
// a way out. It lets the web runner reach the public internet on ports 80 and 443 and refuses
// the volunteer's LAN, the host, other containers and cloud metadata addresses.
//
// Usage: p2pegress [--check] [--healthcheck] [--version]
//
// Configuration is read from the environment (trust boundary: the volunteer who runs the node):
//
//	P2P_EGRESS_MODE            docs | open | gateway | socket (required; there is no default, so the volunteer chooses)
//	P2P_EGRESS_LISTEN          listen address (default :3128)
//	P2P_EGRESS_ALLOW_HOSTS     mode docs: hosts added to the built-in list (comma or space separated;
//	                           `.example.org` also covers every name below it)
//	P2P_EGRESS_ALLOW_DEFAULTS  mode docs: 1 (default) keeps the built-in list, 0 uses only ALLOW_HOSTS
//	P2P_EGRESS_BLOCK_HOSTS     both modes: hosts that are always refused
//	P2P_EGRESS_RATE_PER_MIN    new requests and tunnels per minute, 1-6000 (default 60)
//	P2P_EGRESS_MAX_MB_PER_DAY  megabytes in both directions per UTC day, 1-102400 (default 500)
//	P2P_EGRESS_MAX_CONNS       requests and tunnels at the same time, 1-256 (default 32)
//	P2P_EGRESS_MAX_CONN_S      seconds one request or tunnel may live, 5-14400 (default 120; the Windows VM's
//	                           first download sets 14400, docs/features/volunteer-windows-vm.md)
//
// Mode gateway (added 2026-11-12) runs the gateway relay instead (internal/egress/relay.go): CONNECT tunnels
// to the node's gateway and nothing else, for the all-in-one stack's remote mode. It reads:
//
//	P2P_EGRESS_GATEWAY_TARGETS        host:port of the gateway's node port, 1-8 entries (required)
//	P2P_EGRESS_GATEWAY_ALLOW_PRIVATE  1 lets a target be on a private address (a gateway on the LAN or on
//	                                  this host's Docker bridge); default 0 (public addresses only)
//	P2P_EGRESS_RATE_PER_MIN           new tunnels per minute, 1-6000 (default 120 in this mode)
//	P2P_EGRESS_MAX_CONNS              tunnels at the same time, 1-256 (default 16 in this mode)
//	P2P_EGRESS_IDLE_S                 seconds a tunnel may stay silent before it is closed, 30-3600 (default 300)
//	P2P_EGRESS_LISTEN                 as above
//	P2P_EGRESS_REACH_RELAYS           1-4 https relay URLs (ADR-026 phase 1). A target named
//	                                  <gateway id>.reach.p2p-ai.invalid:<port> is then reached through these relays
//	                                  (a gateway behind NAT with no port forwarding); default empty (off)
//	P2P_EGRESS_REACH_CA               optional PEM file of CAs for the relays; default the system roots
//	P2P_EGRESS_REACH_RENDEZVOUS       0-4 https rendezvous URLs (ADR-026 phase 3b): punch signaling over HTTPS, tried
//	                                  after the relays, or the only signaling when no relay is set (then
//	                                  P2P_EGRESS_REACH_STUN is required and the punched QUIC path is the only path)
//	P2P_EGRESS_REACH_STUN             0-4 extra STUN servers HOST:PORT; the relays also answer STUN
//	P2P_EGRESS_REACH_DIALER_KEY_FILE  SHP-N2/N4 (2026-12-22): this device's Ed25519 key (64 hex seed, owner-only file),
//	                                  proved to relays in dial allow-list mode; with it P2P_EGRESS_REACH_GATEWAY_KEY,
//	                                  the base64 public key of the one gateway P2P_EGRESS_REACH_RELAYS leads to. Relays
//	                                  only: punching is off for that gateway, no rendezvous. Not used for _EXTRA entries.
//	P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM  SHP-N3 (2026-12-22): 1 refuses every session with a gateway behind NAT that
//	                                  has no post-quantum key exchange; default 0 (the log line names it either way).
//	                                  It counts for relay-name targets only; the node's own reach.require_post_quantum
//	                                  covers every path.
//	P2P_EGRESS_REACH_EXTRA            ADR-039 follow-up (2026-12-07): more gateways behind NAT, each with its own relays
//	                                  and rendezvous services (a node's extra upstreams, for example a Dev-Orchestrator
//	                                  at home). 0-7 entries separated by ';', each GATEWAY_ID|RELAYS|RENDEZVOUS with
//	                                  comma-separated https URLs (either list may be empty, not both). A target whose
//	                                  relay name carries that id uses that entry; any other relay name the entry of
//	                                  P2P_EGRESS_REACH_RELAYS/_RENDEZVOUS. CA, STUN and punch settings are shared.
//
// Mode socket (added 2026-11-12) runs the socket bridge instead (internal/egress/bridge.go, socket.go): a Unix
// socket shared with a node, every connection carried to one private host:port, the Windows runner in the VM of the
// "with Windows" release. It reads P2P_EGRESS_SOCKET, P2P_EGRESS_SOCKET_TARGET, P2P_EGRESS_RATE_PER_MIN (default
// 120), P2P_EGRESS_MAX_CONNS (1-64, default 8) and P2P_EGRESS_IDLE_S (60-7200, default 3900); --healthcheck checks
// that the socket exists.
//
// Exit codes: 0 clean stop, --check ok or --healthcheck ok; 1 runtime failure or an unhealthy
// proxy; 2 invalid configuration or running as root.
//
// Security: fails closed on every setting (an unknown mode, a host entry that does not parse or a
// limit out of range stops the start, NIST CM-6); never runs as root (CWE-250); has no secrets;
// logs host names only (CWE-532). The address rules live in internal/egress.
package main

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/egress"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const version = "0.1.0"

// maxConnSeconds is the highest P2P_EGRESS_MAX_CONN_S: 4 hours.
const maxConnSeconds = 14400

// envInt reads an integer setting inside [lo, hi]; an empty value gives def.
// SECURITY: a value out of range is an error, never silently clamped (fail closed, CWE-20).
func envInt(name string, def, lo, hi int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", name, lo, hi)
	}
	return n, nil
}

// listenAddr reads P2P_EGRESS_LISTEN (default :3128).
func listenAddr() (string, error) {
	listen := strings.TrimSpace(os.Getenv("P2P_EGRESS_LISTEN"))
	if listen == "" {
		listen = ":3128"
	}
	if _, port, err := net.SplitHostPort(listen); err != nil || port == "" {
		return "", errors.New("P2P_EGRESS_LISTEN must be host:port or :port")
	}
	return listen, nil
}

// loadRelayConfig builds the gateway relay's configuration (mode gateway) from the environment.
// SECURITY: every setting fails closed (NIST CM-6); the private-address switch takes only 0 or 1.
func loadRelayConfig() (egress.RelayConfig, string, error) {
	var cfg egress.RelayConfig
	var err error
	if cfg.Targets, err = egress.ParseRelayTargets(os.Getenv("P2P_EGRESS_GATEWAY_TARGETS")); err != nil {
		return cfg, "", fmt.Errorf("P2P_EGRESS_GATEWAY_TARGETS: %w", err)
	}
	switch strings.TrimSpace(os.Getenv("P2P_EGRESS_GATEWAY_ALLOW_PRIVATE")) {
	case "", "0":
	case "1":
		cfg.AllowPrivate = true
	default:
		return cfg, "", errors.New("P2P_EGRESS_GATEWAY_ALLOW_PRIVATE must be 0 or 1")
	}
	if cfg.RatePerMinute, err = envInt("P2P_EGRESS_RATE_PER_MIN", 120, 1, 6000); err != nil {
		return cfg, "", err
	}
	if cfg.MaxConns, err = envInt("P2P_EGRESS_MAX_CONNS", 16, 1, 256); err != nil {
		return cfg, "", err
	}
	idle, err := envInt("P2P_EGRESS_IDLE_S", 300, 30, 3600)
	if err != nil {
		return cfg, "", err
	}
	cfg.IdleTimeout = time.Duration(idle) * time.Second
	if cfg.ReachDial, err = loadReachDial(cfg.AllowPrivate); err != nil {
		return cfg, "", err
	}
	listen, err := listenAddr()
	return cfg, listen, err
}

// reachShared holds the reach settings every relayed gateway shares: punch switch, STUN servers, relay CA and the
// post-quantum switch.
type reachShared struct {
	punch     bool
	stun      []string
	pool      *x509.CertPool
	requirePQ bool
}

// maxReachExtra is the most extra relayed gateways (P2P_EGRESS_REACH_EXTRA): a node's 7 extra upstreams.
const maxReachExtra = 7

// requirePQSetting reads P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM.
// Security: 0 or 1; any other text stops the start, so a typo cannot leave the check off (CWE-20, NIST CM-6).
func requirePQSetting() (bool, error) {
	switch strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM")) {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, errors.New("P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM must be 0 or 1")
}

// loadReachShared reads P2P_EGRESS_REACH_PUNCH, P2P_EGRESS_REACH_STUN, P2P_EGRESS_REACH_CA and
// P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM.
// Security: strict values (CWE-20); the CA file is read once and certificate checks stay on (CWE-295).
func loadReachShared() (reachShared, error) {
	var sh reachShared
	// Phase 2: a direct QUIC path through both NATs after the first relayed connection, on unless
	// P2P_EGRESS_REACH_PUNCH=0 (for example where UDP is blocked and the attempts only add log lines).
	punch := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_PUNCH"))
	if punch != "" && punch != "0" && punch != "1" {
		return sh, errors.New("P2P_EGRESS_REACH_PUNCH must be 0 or 1")
	}
	sh.punch = punch != "0"
	stun := strings.FieldsFunc(strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_STUN")), func(r rune) bool { return r == ',' || r == ' ' })
	if len(stun) > 4 {
		return sh, errors.New("P2P_EGRESS_REACH_STUN: at most 4 servers")
	}
	for _, e := range stun {
		// SECURITY: HOST:PORT with a port in range; a STUN answer only ever becomes this proxy's own candidate (CWE-20).
		h, p, err := net.SplitHostPort(e)
		n, perr := strconv.Atoi(p)
		if err != nil || h == "" || perr != nil || n < 1 || n > 65535 {
			return sh, fmt.Errorf("P2P_EGRESS_REACH_STUN: bad server %q (want HOST:PORT)", e)
		}
	}
	sh.stun = stun
	if caFile := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_CA")); caFile != "" {
		pool, err := reach.LoadCAFile(caFile)
		if err != nil {
			return sh, fmt.Errorf("P2P_EGRESS_REACH_CA: %w", err)
		}
		sh.pool = pool
	}
	var err error
	sh.requirePQ, err = requirePQSetting()
	return sh, err
}

// buildReachDialer makes one gateway's dialer from its relay and rendezvous lists (comma or space separated).
// what names the setting in errors. Security: https URLs only, at most 4 of each, private addresses only with the
// private-address switch (CWE-918); rendezvous signaling needs punching and, without relays, STUN (fail closed).
func buildReachDialer(what, relaysText, rvText string, sh reachShared, allowPrivate bool) (*reach.Dialer, error) {
	sep := func(r rune) bool { return r == ',' || r == ' ' }
	entries := strings.FieldsFunc(strings.TrimSpace(relaysText), sep)
	if len(entries) > 4 {
		return nil, fmt.Errorf("%s: at most 4 relays", what)
	}
	d := &reach.Dialer{Punch: sh.punch, Logf: log.Printf, STUN: sh.stun, RootCAs: sh.pool, RequirePostQuantum: sh.requirePQ,
		PublicOnly: !allowPrivate}
	for _, e := range entries {
		ep, err := reach.ParseRelayURL(e, allowPrivate)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		d.Relays = append(d.Relays, ep)
	}
	// Phase 3b: rendezvous URLs (https only, same private-address rule as the relays, CWE-918).
	rvs := strings.FieldsFunc(strings.TrimSpace(rvText), sep)
	if len(rvs) > 4 {
		return nil, fmt.Errorf("%s: at most 4 rendezvous URLs", what)
	}
	for _, e := range rvs {
		ep, err := reach.ParseRendezvousURL(e, allowPrivate)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		d.Rendezvous = append(d.Rendezvous, ep)
	}
	if len(rvs) > 0 && !sh.punch {
		return nil, fmt.Errorf("%s: rendezvous carries punch signaling only, so it needs P2P_EGRESS_REACH_PUNCH=1", what)
	}
	if len(d.Relays) == 0 && len(sh.stun) == 0 {
		return nil, fmt.Errorf("%s: P2P_EGRESS_REACH_STUN is required for a gateway without relays", what)
	}
	return d, nil
}

// loadReachDial builds the relay dialer of mode gateway: the default one from P2P_EGRESS_REACH_RELAYS and
// _RENDEZVOUS, plus one per gateway in P2P_EGRESS_REACH_EXTRA (ADR-039 follow-up). It returns nil when nothing is
// configured. The returned function picks the dialer by the target's relay name: an extra gateway's own entry when
// its id is listed, else the default; with no dialer for the target it refuses the connection.
//
// Security: the relay still checks every target against P2P_EGRESS_GATEWAY_TARGETS first (exact allow-list, CWE-441);
// one gateway's relays are never used for another listed gateway (each hub names its own relays in its signed advert);
// an id listed twice, a malformed entry or more than 7 entries stop the start (fail closed, NIST CM-6, CWE-770).
func loadReachDial(allowPrivate bool) (func(context.Context, string) (net.Conn, error), error) {
	text := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_RELAYS"))
	rvText := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_RENDEZVOUS"))
	extraText := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_EXTRA"))
	dkFile := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_DIALER_KEY_FILE"))
	gwKey := strings.TrimSpace(os.Getenv("P2P_EGRESS_REACH_GATEWAY_KEY"))
	// SECURITY: both or neither, and only with relays alone: no other path checks the gateway's list, and a missing
	// half must not turn into an anonymous dial (NIST AC-3, CWE-636).
	if (dkFile == "") != (gwKey == "") || (dkFile != "" && (text == "" || rvText != "")) {
		return nil, errors.New("P2P_EGRESS_REACH_DIALER_KEY_FILE and P2P_EGRESS_REACH_GATEWAY_KEY go together and need P2P_EGRESS_REACH_RELAYS without P2P_EGRESS_REACH_RENDEZVOUS")
	}
	if text == "" && rvText == "" && extraText == "" {
		// SECURITY: the switch guards relay-name targets only; without one it would promise a check nobody makes (CWE-636).
		if on, err := requirePQSetting(); on || err != nil {
			return nil, cmp.Or(err, errors.New("P2P_EGRESS_REACH_REQUIRE_POST_QUANTUM=1 needs P2P_EGRESS_REACH_RELAYS, _RENDEZVOUS or _EXTRA"))
		}
		return nil, nil
	}
	sh, err := loadReachShared()
	if err != nil {
		return nil, err
	}
	var main *reach.Dialer
	if text != "" || rvText != "" {
		if main, err = buildReachDialer("P2P_EGRESS_REACH_RELAYS", text, rvText, sh, allowPrivate); err != nil {
			return nil, err
		}
		if dkFile != "" {
			if main.DialerKey, err = reach.LoadSeedKey(dkFile); err != nil {
				return nil, fmt.Errorf("P2P_EGRESS_REACH_DIALER_KEY_FILE: %w", err)
			}
			if main.Target, err = reach.ParsePublicKey(gwKey); err != nil {
				return nil, fmt.Errorf("P2P_EGRESS_REACH_GATEWAY_KEY: %w", err)
			}
			main.Punch = false
		}
	}
	extra := map[string]*reach.Dialer{}
	if extraText != "" {
		parts := strings.Split(extraText, ";")
		if len(parts) > maxReachExtra {
			return nil, fmt.Errorf("P2P_EGRESS_REACH_EXTRA: at most %d gateways", maxReachExtra)
		}
		for i, part := range parts {
			f := strings.Split(strings.TrimSpace(part), "|")
			// SECURITY: exactly ID|RELAYS|RENDEZVOUS; the id is the 40-hex gateway id of a relay name (CWE-20).
			if len(f) != 3 {
				return nil, fmt.Errorf("P2P_EGRESS_REACH_EXTRA: entry %d is not GATEWAY_ID|RELAYS|RENDEZVOUS", i+1)
			}
			id, ok := reach.ParseRelayName(f[0] + reach.ReachSuffix)
			if !ok || id != f[0] {
				return nil, fmt.Errorf("P2P_EGRESS_REACH_EXTRA: entry %d has a bad gateway id", i+1)
			}
			if _, dup := extra[id]; dup {
				return nil, fmt.Errorf("P2P_EGRESS_REACH_EXTRA: gateway %d is listed twice", i+1)
			}
			if strings.TrimSpace(f[1]) == "" && strings.TrimSpace(f[2]) == "" {
				return nil, fmt.Errorf("P2P_EGRESS_REACH_EXTRA: entry %d has neither relays nor rendezvous", i+1)
			}
			d, err := buildReachDialer(fmt.Sprintf("P2P_EGRESS_REACH_EXTRA entry %d", i+1), f[1], f[2], sh, allowPrivate)
			if err != nil {
				return nil, err
			}
			extra[id] = d
		}
	}
	return func(ctx context.Context, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if id, ok := reach.ParseRelayName(host); ok {
			if d := extra[id]; d != nil {
				return d.DialContext(ctx, address)
			}
		}
		if main == nil {
			return nil, errors.New("reach: no relay configured for this gateway")
		}
		return main.DialContext(ctx, address)
	}, nil
}

// loadConfig builds the proxy configuration and the listen address from the environment.
func loadConfig() (egress.Config, string, error) {
	var cfg egress.Config
	mode := egress.Mode(strings.TrimSpace(os.Getenv("P2P_EGRESS_MODE")))
	if mode != egress.ModeDocs && mode != egress.ModeOpen {
		return cfg, "", errors.New("P2P_EGRESS_MODE must be docs, open, gateway or socket")
	}
	cfg.Policy.Mode = mode
	allowText := os.Getenv("P2P_EGRESS_ALLOW_HOSTS")
	switch strings.TrimSpace(os.Getenv("P2P_EGRESS_ALLOW_DEFAULTS")) {
	case "", "1":
		allowText = egress.DefaultDocsHosts + " " + allowText
	case "0":
	default:
		return cfg, "", errors.New("P2P_EGRESS_ALLOW_DEFAULTS must be 0 or 1")
	}
	var err error
	if cfg.Policy.Allow, err = egress.ParseHostList(allowText); err != nil {
		return cfg, "", fmt.Errorf("P2P_EGRESS_ALLOW_HOSTS: %w", err)
	}
	if cfg.Policy.Block, err = egress.ParseHostList(os.Getenv("P2P_EGRESS_BLOCK_HOSTS")); err != nil {
		return cfg, "", fmt.Errorf("P2P_EGRESS_BLOCK_HOSTS: %w", err)
	}
	if cfg.RatePerMinute, err = envInt("P2P_EGRESS_RATE_PER_MIN", 60, 1, 6000); err != nil {
		return cfg, "", err
	}
	mb, err := envInt("P2P_EGRESS_MAX_MB_PER_DAY", 500, 1, 102400)
	if err != nil {
		return cfg, "", err
	}
	cfg.MaxBytesPerDay = int64(mb) << 20
	if cfg.MaxConns, err = envInt("P2P_EGRESS_MAX_CONNS", 32, 1, 256); err != nil {
		return cfg, "", err
	}
	// The ceiling was 900 s until 2026-11-12. The Windows VM's one-time download (5-8 GB from Microsoft through its own
	// proxy instance, compose.windows.yml) needs hours on a slow line, so the ceiling is 4 h. The default stays
	// 120 s, and the daily byte budget still bounds what any tunnel can move (CWE-400).
	secs, err := envInt("P2P_EGRESS_MAX_CONN_S", 120, 5, maxConnSeconds)
	if err != nil {
		return cfg, "", err
	}
	cfg.MaxConnTime = time.Duration(secs) * time.Second
	listen, err := listenAddr()
	return cfg, listen, err
}

// healthcheck asks the running proxy for /healthz on the loopback address. The image has no shell
// and no curl, so the binary checks itself (used by the compose healthcheck).
func healthcheck(listen string) error {
	_, port, _ := net.SplitHostPort(listen)
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// notLending is the proxy's question to the limits file (DSV-72). The proxy does not see which gateway a request belongs
// to. When the person named gateways of their own, only the node in front can tell their work from other people's; it asks
// the same file before every job, so the proxy leaves the answer to it instead of cutting the person off.
// SECURITY: an unreadable file still stops the proxy (CWE-636).
func notLending(g *lendlimits.Guard) func() string {
	return func() string {
		why := g.Refuse(lendlimits.Web)
		if why != "" && why != "limits_unreadable" && len(g.Now().OwnGateways) > 0 {
			return ""
		}
		return why
	}
}

func main() {
	check := flag.Bool("check", false, "validate the configuration and exit")
	health := flag.Bool("healthcheck", false, "ask the running proxy for /healthz and exit 0 or 1")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)
	if *showVersion {
		fmt.Println("p2pegress " + version)
		return
	}
	// Mode socket (the bridge to the Windows runner, socket.go) has its own settings, listener and health check.
	if egress.Mode(strings.TrimSpace(os.Getenv("P2P_EGRESS_MODE"))) == egress.ModeSocket {
		os.Exit(runSocket(*check, *health))
	}
	gatewayMode := egress.Mode(strings.TrimSpace(os.Getenv("P2P_EGRESS_MODE"))) == egress.ModeGateway
	var (
		cfg    egress.Config
		relay  egress.RelayConfig
		listen string
		err    error
	)
	if gatewayMode {
		relay, listen, err = loadRelayConfig()
	} else {
		cfg, listen, err = loadConfig()
	}
	if err != nil {
		log.Printf("p2pegress: configuration: %v", err)
		os.Exit(2)
	}
	if *health {
		if err := healthcheck(listen); err != nil {
			os.Exit(1)
		}
		return
	}
	// SECURITY: the proxy needs no privilege (it listens above port 1024), so root is refused
	// (CWE-250, CIS Docker 4.1). On Windows Geteuid returns -1.
	if os.Geteuid() == 0 {
		log.Printf("p2pegress: refusing to run as root")
		os.Exit(2)
	}
	var handler http.Handler
	if gatewayMode {
		handler, err = egress.NewRelay(relay)
	} else {
		// Only docs and open read websites. Mode gateway is the node's own way to its gateway and is never cut here.
		var lend *lendlimits.Guard
		if lend, err = lendlimits.Open(log.Printf); err == nil {
			cfg.NotLending = notLending(lend)
			handler, err = egress.New(cfg)
		}
	}
	if err != nil {
		log.Printf("p2pegress: configuration: %v", err)
		os.Exit(2)
	}
	if *check {
		if gatewayMode {
			fmt.Printf("p2pegress: configuration ok (mode gateway, %d targets, private addresses %v)\n",
				len(relay.Targets), relay.AllowPrivate)
		} else {
			fmt.Printf("p2pegress: configuration ok (mode %s, %d allowed, %d blocked)\n",
				cfg.Policy.Mode, cfg.Policy.Allow.Len(), cfg.Policy.Block.Len())
		}
		return
	}
	srv := &http.Server{
		Addr:    listen,
		Handler: handler,
		// SECURITY: bounded request headers and slow-client timeouts (CWE-400, slowloris).
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if gatewayMode {
		names := make([]string, 0, len(relay.Targets))
		for _, t := range relay.Targets {
			names = append(names, t.String())
		}
		// The targets are the volunteer's own validated settings, so they may be logged (CWE-117).
		log.Printf("p2pegress %s: listening on %s, mode gateway, targets %s, private addresses %v",
			version, listen, strings.Join(names, ","), relay.AllowPrivate)
	} else {
		allowed := "every public host"
		if cfg.Policy.Mode == egress.ModeDocs {
			allowed = strconv.Itoa(cfg.Policy.Allow.Len()) + " allowed hosts"
		}
		log.Printf("p2pegress %s: listening on %s, mode %s, %s, %d blocked hosts",
			version, listen, cfg.Policy.Mode, allowed, cfg.Policy.Block.Len())
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("p2pegress: %v", err)
		os.Exit(1)
	}
}
