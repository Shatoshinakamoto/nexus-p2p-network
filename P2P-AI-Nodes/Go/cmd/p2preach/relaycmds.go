package main

// relaycmds.go: the phase 1 subcommands of p2preach (ADR-026): relay, serve and dial.
//
//	p2preach relay --name relay.example.org --cert cert.pem --key key.pem [--listen :8443] [--allow-ids file]
//	               [--max-gateways 256] [--dials-per-min 120]
//	               [--dial-allow-list off|on] [--max-per-source 16] [--route-bytes-per-sec 8388608]   (SHP-N2)
//	    Runs a relay (an opt-in role of a public gateway or hub, decision Q5).
//	p2preach serve --relay https://relay.example.org/ --key-file /data/discovery-key --forward 8090=gateway:8090
//	               [--ca ca.pem] [--max-conns 64] [--allow-private-relay]
//	    Gateway side: holds a tunnel to the relay and forwards dialers to the listed local ports only.
//	p2preach dial --relay https://relay.example.org/[,...] --to <gateway id>.reach.p2p-ai.invalid:8090
//	              [--listen 127.0.0.1:18090] [--ca ca.pem] [--allow-private-relay]
//	    Node side: a loopback listener whose every connection is carried to the gateway through a relay.
//	SHP-N2 dial allow-list (docs/features/relay-dial-allow-list.md): `relay --dial-allow-list on` (or
//	P2P_REACH_RELAY_DIAL_ALLOWLIST=on), `serve --dial-allow FILE` (device public keys; re-read on SIGHUP, removals
//	end those devices' sessions at once; or --dial-allow-fleet LOG --dial-allow-fleet-id ID, the members of a verified
//	SHP-N1 fleet log, fleetallow.go) and `dial --dialer-key-file FILE --to-key KEY`.
//	SHP-N4 signed relay list (docs/features/relay-directory.md): `serve --relays-file relays.json --relays-key KEY`
//	listens on every relay of the list, `dial --relays-file ... [--to-relays NAME,...]` tries the target's relays; both
//	accept a relay only by its pin (relaylistcmds.go).
//	SHP-N3 (docs/features/reach-post-quantum.md): serve, dial and forward take --require-post-quantum on|off. The log
//	lines about sessions name the key exchange either way (key_exchange=).
//	serve and dial also take --rendezvous URL[,...] (phase 3b: HTTPS signaling as a fallback, or the only signaling
//	when no --relay is given) and --stun HOST:PORT[,...] (extra STUN servers; needed without a relay).
//	serve also takes --portmap off|auto|ROUTER (phase 4: map the punch socket's UDP port on the home router with PCP
//	or NAT-PMP; off by default) and --punch-tcp (phase 4b: a TLS-over-TCP listener on the punch port number, for
//	dialers whose network blocks UDP; with --portmap it is mapped on the router too; off by default).
//	p2preach rendezvous --cert cert.pem --key key.pem [--listen :8444] [--host name[:port]] [--max-gateways 1024]
//	                    [--connects-per-min 30]
//	    Runs a standalone HTTPS rendezvous (the same /v1/reach/* protocol as the hub and the directory).
//
// Security: every flag fails closed (NIST CM-6); TLS verification to relays is always on and cannot be turned off
// (CWE-295); the key file is only read, never created (the gateway owns it); the dial listener binds loopback only,
// so it is not an open relay for the LAN (CWE-441); logs carry gateway ids, ports and counts, never addresses
// (CWE-532); --require-post-quantum on refuses sessions that recorded traffic could one day give away (CWE-757).

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// validHostName checks a lower-case DNS host name for --name (letters, digits, hyphens and dots, 1-253
// characters, not a relay name), so the signed relay name is unambiguous (CWE-20).
func validHostName(h string) bool { return reach.ValidHostName(h) }

func relayCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":8443", "TCP address to accept gateways and dialers on")
	name := fs.String("name", "", "this relay's public host name (must match the certificate)")
	certFile := fs.String("cert", "", "PEM certificate chain for --name")
	keyFile := fs.String("key", "", "PEM private key of the certificate")
	allowFile := fs.String("allow-ids", "", "file of gateway ids (40 hex, one per line) that may register; empty = any")
	maxGW := fs.Int("max-gateways", 256, "registered gateways at once, 1-10000")
	dpm := fs.Int("dials-per-min", 120, "dials per minute per source /24 or /56, 1-6000")
	stun := fs.Bool("stun", true, "also answer STUN Binding on the same port over UDP (for hole punching, phase 2)")
	selfSigned := fs.String("self-signed", "", "volunteer relay (2026-12-07): state folder for a self-signed certificate "+
		"made on first start; the relay prints its pinned URL https://NAME:PORT/pin/<sha256>. Not with --cert/--key")
	publicPort := fs.Int("public-port", 0, "the port gateways reach this relay on, for the printed URL (a forwarded port); default the --listen port")
	// SHP-N2 (relayallow.go): off by default; the environment variable is the default so a container can turn it on.
	dialAllow := fs.String("dial-allow-list", envOr("P2P_REACH_RELAY_DIAL_ALLOWLIST", "off"),
		"off or on: gateways are reachable only by the device keys they list; every other dialer hears offline "+
			"(default $P2P_REACH_RELAY_DIAL_ALLOWLIST, else off)")
	maxPerSource := fs.Int("max-per-source", 16, "live allow-listed sessions per source /24 or /56, 1-1000")
	routeBPS := fs.Int64("route-bytes-per-sec", 8<<20, "bytes per second of all streams of one route, 65536-1073741824")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	// SECURITY: fail closed on any other value (NIST CM-6, CWE-20).
	if *dialAllow != "off" && *dialAllow != "on" || *maxPerSource < 1 || *maxPerSource > 1000 ||
		*routeBPS < 64<<10 || *routeBPS > 1<<30 {
		fmt.Fprintln(stderr, "p2preach: --dial-allow-list must be off or on; --max-per-source 1-1000; --route-bytes-per-sec 65536-1073741824")
		return 2
	}
	n := strings.ToLower(strings.TrimSpace(*name))
	// SECURITY: a volunteer relay may be named by its public IP address (no domain needed); a pinned certificate
	// then names that address (relaycert.go). Exactly one certificate source (CWE-636).
	nameOK := validHostName(n) || (*selfSigned != "" && net.ParseIP(n) != nil)
	certOK := (*selfSigned != "" && *certFile == "" && *keyFile == "") || (*selfSigned == "" && *certFile != "" && *keyFile != "")
	if !nameOK || !certOK || *maxGW < 1 || *maxGW > 10000 || *dpm < 1 || *dpm > 6000 || *publicPort < 0 || *publicPort > 65535 {
		fmt.Fprintln(stderr, "p2preach: relay needs --name (a host name, or an IP address with --self-signed) and either --cert and --key or --self-signed DIR; limits in range")
		return 2
	}
	var cert tls.Certificate
	var err error
	pin := ""
	if *selfSigned != "" {
		if cert, pin, err = reach.LoadOrCreateRelayCert(*selfSigned, n); err != nil {
			fmt.Fprintln(stderr, "p2preach:", err)
			return 2
		}
	} else if cert, err = tls.LoadX509KeyPair(*certFile, *keyFile); err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot load the certificate or key")
		return 2
	}
	var allow map[string]bool
	if *allowFile != "" {
		if allow, err = loadAllowIDs(*allowFile); err != nil {
			fmt.Fprintln(stderr, "p2preach: --allow-ids:", err)
			return 2
		}
	}
	r, err := reach.NewRelay(reach.RelayConfig{Name: n, TLS: &tls.Config{Certificates: []tls.Certificate{cert}},
		MaxGateways: *maxGW, DialsPerMin: *dpm, AllowIDs: allow, DialAllowList: *dialAllow == "on",
		MaxPerSource: *maxPerSource, RouteBytesPerSec: *routeBPS})
	if err != nil {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 2
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot listen:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.SetOutput(stderr)
	if *stun {
		// SECURITY: the responder answers only well-formed Binding requests, at most 2.2x their size, within per-source
		// and global budgets (CWE-406, CWE-400); see internal/reach/responder.go.
		pc, err := net.ListenPacket("udp", *listen)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: cannot listen for STUN (use --stun=false to turn it off):", err)
			return 1
		}
		defer pc.Close()
		go func() { _ = reach.NewResponder(reach.ResponderConfig{}).Serve(ctx, pc) }()
	}
	log.Printf("p2preach %s: relay %s on %s (STUN %v, dial allow-list %s)", version, n, ln.Addr(), *stun, *dialAllow)
	// The value a signed relay list carries for this relay (SHP-N4); public (CWE-532).
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		log.Printf("p2preach relay spki_sha256=%s", reach.SPKIPin(leaf))
	}
	if pin != "" {
		port := *publicPort
		if port == 0 {
			port = ln.Addr().(*net.TCPAddr).Port
		}
		// The URL gateways put in GATEWAY_REACH_SERVE_RELAY / --relay and their adverts; public values only (CWE-532).
		log.Printf("p2preach relay url=%s", reach.PinnedRelayURL(n, port, pin))
	}
	if err := r.Serve(ctx, ln); err != nil && !errors.Is(err, net.ErrClosed) {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 1
	}
	return 0
}

// loadAllowIDs reads gateway ids, one per line; '#' starts a comment. Any other line is an error (fail closed).
func loadAllowIDs(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read file")
	}
	if len(b) > 1<<20 {
		return nil, errors.New("file too large")
	}
	out := map[string]bool{}
	for i, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, ok := reach.ParseRelayName(line + reach.ReachSuffix); !ok {
			return nil, fmt.Errorf("line %d is not a 40-hex gateway id", i+1)
		}
		out[line] = true
	}
	if len(out) == 0 {
		return nil, errors.New("no gateway id in file")
	}
	return out, nil
}

// loadRoots returns the CA pool of --ca, or nil (system roots) when it is empty.
func loadRoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	return reach.LoadCAFile(caFile)
}

// parseRendezvousList reads 0 to 4 rendezvous URLs (comma or space separated).
func parseRendezvousList(text string, allowPrivate bool) ([]reach.RendezvousEndpoint, error) {
	entries := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' })
	if len(entries) > 4 {
		return nil, errors.New("at most 4 URLs")
	}
	var out []reach.RendezvousEndpoint
	for _, e := range entries {
		ep, err := reach.ParseRendezvousURL(e, allowPrivate)
		if err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, nil
}

// parseSTUNList reads 0 to 4 STUN servers as HOST:PORT (comma or space separated).
//
// SECURITY: a host name or an address with a port from 1 to 65535; STUN answers are only ever used as this agent's
// own candidate (CWE-20).
func parseSTUNList(text string) ([]string, error) {
	entries := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' })
	if len(entries) > 4 {
		return nil, errors.New("at most 4 servers")
	}
	for _, e := range entries {
		h, p, err := net.SplitHostPort(e)
		n, perr := strconv.Atoi(p)
		if err != nil || h == "" || perr != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("bad server %q (want HOST:PORT)", e)
		}
	}
	return entries, nil
}

// parseForward reads "PORT=HOST:PORT[,PORT=HOST:PORT...]", 1 to 8 entries.
func parseForward(text string) (map[int]string, error) {
	out := map[int]string{}
	for _, e := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' }) {
		p, target, ok := strings.Cut(e, "=")
		port, err := strconv.Atoi(p)
		if !ok || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != p {
			return nil, fmt.Errorf("bad entry %q", e)
		}
		host, tp, err := net.SplitHostPort(target)
		tport, perr := strconv.Atoi(tp)
		if err != nil || host == "" || perr != nil || tport < 1 || tport > 65535 {
			return nil, fmt.Errorf("bad target in %q", e)
		}
		if _, dup := out[port]; dup {
			return nil, fmt.Errorf("port %d listed twice", port)
		}
		out[port] = target
	}
	if len(out) == 0 || len(out) > 8 {
		return nil, errors.New("1 to 8 entries")
	}
	return out, nil
}

func serveCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	relayURL := fs.String("relay", "", "https URL of the relay")
	keyFile := fs.String("key-file", "", "the gateway's discovery key (64 hex seed); read only")
	forward := fs.String("forward", "", "PORT=HOST:PORT entries that dialers may reach, 1-8")
	caFile := fs.String("ca", "", "PEM CA bundle for the relay; default the system roots")
	maxConns := fs.Int("max-conns", 64, "forwarded connections at once, 1-1024")
	allowPrivate := fs.Bool("allow-private-relay", false, "allow a relay on a private or loopback address (LAN, tests)")
	punch := fs.Bool("punch", true, "offer a direct QUIC path to dialers through both NATs (phase 2); relay stays the fallback")
	punchBind := fs.String("punch-bind", ":0", "UDP address for STUN and QUIC (phase 2)")
	connect := fs.String("connect", "", "HOST:PORT to connect to instead of the URL's own (split DNS, tests); "+
		"TLS and the registration still use the URL's name")
	rvList := fs.String("rendezvous", "", "https URLs of rendezvous services, 0-4 (phase 3b); with no --relay the only signaling")
	stunList := fs.String("stun", "", "extra STUN servers HOST:PORT, 0-4; required without --relay")
	portMap := fs.String("portmap", "off", "router port mapping of the punch socket with PCP/NAT-PMP (phase 4): off, auto, "+
		"or the router's private IPv4 address; needs --punch and the host's own network (not a Docker bridge)")
	punchTCP := fs.Bool("punch-tcp", false, "also offer the direct path as TLS over TCP on the punch port number "+
		"(phase 4b), for dialers whose network blocks UDP; with --portmap the TCP port is mapped too; needs --punch")
	// Phase 7 (turn.go, docs/features/turn-relay.md): operator-run TURN, off by default.
	turnURLs := fs.String("turn", "", "TURN servers this operator runs, 0-4, comma separated: turn:HOST[:PORT][?transport=udp|tcp] "+
		"or turns:HOST[:PORT]; the agent keeps an allocation on each and offers it as a direct-path candidate; needs --punch")
	turnSecret := fs.String("turn-secret-file", "", "file with the TURN servers' shared secret (coturn static-auth-secret); "+
		"short-lived credentials are made from it, the secret itself never leaves this host")
	turnTTL := fs.Duration("turn-ttl", 0, "lifetime of each TURN credential, 2m-1h (default 10m)")
	turnCA := fs.String("turn-ca", "", "PEM CA bundle for turns: servers; default the system roots")
	turnLend := fs.Bool("turn-lend", false, "lend short-lived TURN credentials to dialers that ask (nodes on UDP-blocked networks)")
	turnLendAllow := fs.String("turn-lend-allow", "", "lend only to dialers whose public address is in these CIDR prefixes; empty = any")
	turnPeers := fs.Bool("turn-peers", false, "accept dialers' own TURN relayed candidates (always on with --turn)")
	turnPeerAllow := fs.String("turn-peer-allow", "", "accept dialers' TURN relayed candidates only in these CIDR prefixes; empty = any public")
	// SHP-N2: the device keys allowed to dial this agent through an allow-list relay; re-read on SIGHUP.
	dialAllowFile := fs.String("dial-allow", "", "file of device public keys (base64 Ed25519, one per line, at most 64) allowed "+
		"to dial; needs a relay started with --dial-allow-list on; turns the punch path off; re-read on SIGHUP")
	// SHP-N1 (fleetallow.go): the same list, taken from the owner's signed fleet log.
	dialAllowFleet := fs.String("dial-allow-fleet", "", "fleet log file (from p2pnode --fleet-op sync): its live members may dial, instead of "+
		"--dial-allow; verified op by op, re-read on SIGHUP; needs --dial-allow-fleet-id")
	dialAllowFleetID := fs.String("dial-allow-fleet-id", "", "the fleet id (64 hex) the --dial-allow-fleet log must have")
	listFlags := addRelayListFlags(fs) // SHP-N4 (relaylistcmds.go)
	pfFlags := addPortForwardFlags(fs) // SHP-N15 (forwardcmds.go)
	requirePQ := addRequirePQFlag(fs)  // SHP-N3
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	listed, bad := listFlags.on()
	// SECURITY: a list is the only source of relays and pins, and only its relays are used: no direct path, no
	// rendezvous, no other CA (fail closed, CWE-636).
	if bad || (listed && (*relayURL != "" || *connect != "" || *caFile != "" || *rvList != "" || *stunList != "" ||
		*turnURLs != "" || *turnPeers || *portMap != "off" || *punchTCP)) {
		fmt.Fprintln(stderr, "p2preach: --relays-file and --relays-key go together and cannot be used with --relay, --connect, --ca, --rendezvous, --stun, --turn, --turn-peers, --portmap or --punch-tcp")
		return 2
	}
	if listed {
		*punch = false
	}
	// SECURITY: one source for the list, and a fleet log only with its pinned id (fail closed, CWE-636, CWE-345).
	if (*dialAllowFleet == "") != (*dialAllowFleetID == "") || (*dialAllowFleet != "" && *dialAllowFile != "") {
		fmt.Fprintln(stderr, "p2preach: give --dial-allow, or --dial-allow-fleet together with --dial-allow-fleet-id")
		return 2
	}
	var dialAllow *reach.DialAllowList
	loadAllow := func() ([]ed25519.PublicKey, error) { return reach.LoadDialAllowFile(*dialAllowFile) }
	if *dialAllowFleet != "" {
		src, err := newFleetAllow(*dialAllowFleet, *dialAllowFleetID)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --dial-allow-fleet-id:", err)
			return 2
		}
		loadAllow = src.load
	}
	if *dialAllowFile != "" || *dialAllowFleet != "" {
		// SECURITY: only an allow-list relay checks dialers' keys, so every path around it is off (NIST AC-3).
		if *rvList != "" || *turnURLs != "" || *turnPeers || *portMap != "off" || *punchTCP || (*relayURL == "" && !listed) {
			fmt.Fprintln(stderr, "p2preach: --dial-allow and --dial-allow-fleet need --relay or --relays-file and cannot be used with --rendezvous, --turn, --turn-peers, --portmap or --punch-tcp")
			return 2
		}
		keys, err := loadAllow()
		if err == nil {
			dialAllow, err = reach.NewDialAllowList(keys)
		}
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --dial-allow:", err)
			return 2
		}
		*punch = false
	}
	// SECURITY: TURN is opt-in (NIST CM-7); the secret comes from a file only (CWE-214); lending and peers are
	// separately opt-in with allow-lists (NIST AC-3).
	turnCfg, err := reach.TURNSetup{URLs: *turnURLs, SecretFile: *turnSecret, TTL: *turnTTL, CAFile: *turnCA,
		Lend: *turnLend, LendAllow: *turnLendAllow}.Config()
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --turn:", err)
		return 2
	}
	peerAllow, err := reach.ParsePrefixList(*turnPeerAllow)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --turn-peer-allow:", err)
		return 2
	}
	if (turnCfg != nil || *turnPeers) && !*punch {
		fmt.Fprintln(stderr, "p2preach: --turn and --turn-peers add direct-path candidates, so they need --punch")
		return 2
	}
	// SECURITY: opt-in (default off): one more listener, the same pinned TLS and forward map as QUIC (NIST CM-7).
	if *punchTCP && !*punch {
		fmt.Fprintln(stderr, "p2preach: --punch-tcp shares the punch port and answer, so it needs --punch")
		return 2
	}
	// SECURITY: opt-in (default off, decision Q4a); only a private router is accepted and only the punch socket's own
	// UDP port (and, with --punch-tcp, its own TCP listener on the same number) is ever mapped, with a short lease
	// deleted on stop (risk R9, CWE-918).
	pm, err := reach.ParsePortMap(*portMap)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --portmap:", err)
		return 2
	}
	if pm.IsValid() && !*punch {
		fmt.Fprintln(stderr, "p2preach: --portmap maps the punch socket, so it needs --punch")
		return 2
	}
	rvs, err := parseRendezvousList(*rvList, *allowPrivate)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --rendezvous:", err)
		return 2
	}
	stun, err := parseSTUNList(*stunList)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --stun:", err)
		return 2
	}
	var ep reach.RelayEndpoint
	if *relayURL != "" || (len(rvs) == 0 && !listed) {
		if ep, err = reach.ParseRelayURL(*relayURL, *allowPrivate); err != nil {
			fmt.Fprintln(stderr, "p2preach: --relay:", err)
			return 2
		}
	}
	if len(rvs) > 0 && !*punch {
		fmt.Fprintln(stderr, "p2preach: --rendezvous carries punch signaling only, so it needs --punch")
		return 2
	}
	if *relayURL == "" && len(stun) == 0 && !listed {
		fmt.Fprintln(stderr, "p2preach: without --relay, give at least one --stun server")
		return 2
	}
	if *connect != "" && *relayURL == "" {
		fmt.Fprintln(stderr, "p2preach: --connect needs --relay")
		return 2
	}
	if *connect != "" {
		// SECURITY: only where to connect changes; the certificate is still checked for the URL's name and the
		// signed registration still names it, so a wrong address fails closed (CWE-295). The address passes the
		// same private-address rule as the URL (CWE-918).
		cep, cerr := reach.ParseRelayURL("https://"+*connect+"/", *allowPrivate)
		if cerr != nil || !strings.Contains(*connect, ":") {
			fmt.Fprintln(stderr, "p2preach: --connect: want HOST:PORT", cerr)
			return 2
		}
		ep.Addr = cep.Addr
	}
	fw := map[int]string{}
	// With the port-forward service on, --forward may be empty: the service is then the only thing dialers reach.
	if *forward != "" || !pfFlags.on() {
		if fw, err = parseForward(*forward); err != nil {
			fmt.Fprintln(stderr, "p2preach: --forward:", err)
			return 2
		}
	}
	if *maxConns < 1 || *maxConns > 1024 {
		fmt.Fprintln(stderr, "p2preach: --max-conns must be 1-1024")
		return 2
	}
	key, err := reach.LoadSeedKey(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --key-file:", err)
		return 2
	}
	roots, err := loadRoots(*caFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --ca:", err)
		return 2
	}
	var book *reach.RelayBook
	if listed {
		if book, err = listFlags.book("", *allowPrivate, log.Printf); err != nil {
			fmt.Fprintln(stderr, "p2preach:", err)
			return 2
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.SetOutput(stderr)
	// SHP-N15: the port-forward service adds its own entry to the forward map (a loopback listener of this process).
	if code := pfFlags.start(ctx, key, fw, dialAllow, requirePQ.on(), stderr); code != 0 {
		return code
	}
	requirePQ.announce()
	id := reach.GatewayIDOf(key.Public().(ed25519.PublicKey))
	if dialAllow != nil {
		go reloadDialAllowOnHUP(ctx, loadAllow, dialAllow)
		// Public values only: the route dialers' relays know this agent by, and the list size (CWE-532).
		log.Printf("p2preach %s: dial allow-list on: route %s, %d device keys", version,
			reach.RouteIDOf(key.Public().(ed25519.PublicKey)), dialAllow.Len())
	}
	if book != nil {
		log.Printf("p2preach %s: serving gateway %s through every relay of the signed list (nodes dial %s)", version, id, reach.RelayName(id))
		if err := reach.RunTunnels(ctx, reach.TunnelConfig{Key: key, Forward: fw, MaxConns: *maxConns, DialAllow: dialAllow,
			RequirePostQuantum: requirePQ.on(), OwnTLS: pfFlags.ownTLS(), Logf: log.Printf}, book, hupChan(ctx)); err != nil {
			fmt.Fprintln(stderr, "p2preach:", err)
			return 2
		}
		return 0
	}
	if ep.Addr != "" {
		log.Printf("p2preach %s: serving gateway %s through relay %s (nodes dial %s)", version, id, ep.Name, reach.RelayName(id))
	} else {
		// SECURITY-WARNING: with no relay there is no fallback path; a symmetric NAT on either side means no connection.
		log.Printf("p2preach %s: serving gateway %s by hole punching only, %d rendezvous, no relay fallback (nodes dial %s)",
			version, id, len(rvs), reach.RelayName(id))
	}
	if err := reach.RunTunnel(ctx, reach.TunnelConfig{RelayAddr: ep.Addr, RelayName: ep.Name, RelayPin: ep.Pin, RootCAs: roots, Key: key,
		Forward: fw, MaxConns: *maxConns, Punch: *punch, PunchBind: *punchBind, Rendezvous: rvs, STUN: stun,
		PortMap: pm, PunchTCP: *punchTCP, TURN: turnCfg, TURNPeers: *turnPeers, TURNPeerAllow: peerAllow,
		DialAllow: dialAllow, RequirePostQuantum: requirePQ.on(), OwnTLS: pfFlags.ownTLS(), Logf: log.Printf}); err != nil {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 2
	}
	return 0
}

// requirePQFlag is the value of --require-post-quantum on|off of serve, dial and forward (SHP-N3,
// docs/features/reach-post-quantum.md).
//
// Security: any other text ends the command with exit code 2, so a typo cannot leave the check off (NIST CM-6).
type requirePQFlag bool

func addRequirePQFlag(fs *flag.FlagSet) *requirePQFlag {
	v := new(requirePQFlag)
	fs.Var(v, "require-post-quantum", "on or off: with on, refuse every session between the two machines that has no post-quantum "+
		"key exchange (X25519 with ML-KEM-768), and a program that speaks no TLS 1.3 through a relay; with off such sessions "+
		"work and the log names them (key_exchange=)")
	return v
}

func (v *requirePQFlag) on() bool { return bool(*v) }

// String and Set make it a flag.Value.
func (v *requirePQFlag) String() string {
	if v != nil && v.on() {
		return "on"
	}
	return "off"
}

func (v *requirePQFlag) Set(text string) error {
	on, err := reach.ParseRequirePostQuantum(text)
	if err == nil {
		*v = requirePQFlag(on)
	}
	return err
}

// announce logs that the switch is on, so the log says why a session was refused later.
func (v *requirePQFlag) announce() {
	if v.on() {
		log.Printf("p2preach %s: sessions without a post-quantum key exchange are refused (--require-post-quantum on)", version)
	}
}

// dialSetup is what the dial flags give: the dialer and where it goes. `dial` and `forward` (SHP-N15,
// forwardcmds.go) share it, so both reach a gateway by exactly the same rules.
type dialSetup struct {
	d      *reach.Dialer
	to     string            // <gateway id>.reach.p2p-ai.invalid:<port>
	host   string            // the relay name in to
	gwID   string            // the 40-hex gateway id in to
	port   int               // the port in to
	target ed25519.PublicKey // --to-key, or nil
	listen netip.AddrPort    // --listen, when given

	requirePQ *requirePQFlag // --require-post-quantum
}

// parseDialSetup reads the flags of `dial` (and of name's own flags, added by extra) and builds the dialer. The
// second result is the exit code when the first is nil. defaultListen "" means the caller picks the listener.
//
// Security: every flag fails closed (NIST CM-6); the listener is loopback only (CWE-441).
func parseDialSetup(name string, args []string, stderr io.Writer, defaultListen string, extra func(*flag.FlagSet)) (*dialSetup, int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if extra != nil {
		extra(fs)
	}
	relays := fs.String("relay", "", "https URLs of the gateway's relays, 1-4, comma separated")
	to := fs.String("to", "", "<gateway id>.reach.p2p-ai.invalid:<port>")
	listen := fs.String("listen", defaultListen, "loopback address to accept local connections on")
	caFile := fs.String("ca", "", "PEM CA bundle for the relays; default the system roots")
	allowPrivate := fs.Bool("allow-private-relay", false, "allow relays on private or loopback addresses (LAN, tests)")
	punch := fs.Bool("punch", true, "try a direct QUIC path through both NATs after the first relayed connection (phase 2)")
	rvList := fs.String("rendezvous", "", "https URLs of the gateway's rendezvous services, 0-4 (phase 3b)")
	stunList := fs.String("stun", "", "extra STUN servers HOST:PORT, 0-4; required without --relay")
	// Phase 7 (turn.go): this node operator's own TURN servers, and borrowing the gateway's; both off by default.
	turnURLs := fs.String("turn", "", "this operator's own TURN servers, 0-4, comma separated (turn:/turns: URLs); needs --punch")
	turnSecret := fs.String("turn-secret-file", "", "file with the shared secret of the --turn servers")
	turnTTL := fs.Duration("turn-ttl", 0, "lifetime of each TURN credential, 2m-1h (default 10m)")
	turnCA := fs.String("turn-ca", "", "PEM CA bundle for turns: servers (own and borrowed); default the system roots")
	turnBorrow := fs.Bool("turn-borrow", false, "ask the gateway for short-lived TURN credentials (UDP-blocked networks); needs --punch")
	// SHP-N2: dial through an allow-list relay, proving this device's key.
	dialerKeyFile := fs.String("dialer-key-file", "", "this device's key (64 hex seed, mode 0600) for allow-list relays; needs --to-key")
	toKey := fs.String("to-key", "", "the gateway's public key (base64 Ed25519); must match the id in --to; needs --dialer-key-file")
	listFlags := addRelayListFlags(fs) // SHP-N4 (relaylistcmds.go)
	toRelays := fs.String("to-relays", "", "names of the --relays-file relays the target listens on, comma separated; default all of them")
	requirePQ := addRequirePQFlag(fs) // SHP-N3
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return nil, 2
	}
	listed, bad := listFlags.on()
	// SECURITY: as for serve: only the list's relays, by their pins (CWE-636).
	if bad || (!listed && *toRelays != "") || (listed && (*relays != "" || *caFile != "" || *rvList != "" || *stunList != "" ||
		*turnURLs != "" || *turnBorrow)) {
		fmt.Fprintln(stderr, "p2preach: --relays-file and --relays-key go together (--to-relays needs them) and cannot be used with --relay, --ca, --rendezvous, --stun, --turn or --turn-borrow")
		return nil, 2
	}
	if listed {
		*punch = false
	}
	d := &reach.Dialer{Punch: *punch, Logf: log.Printf, TURNBorrow: *turnBorrow, RequirePostQuantum: requirePQ.on(),
		PublicOnly: !*allowPrivate}
	var err error
	var target ed25519.PublicKey
	if (*dialerKeyFile == "") != (*toKey == "") {
		fmt.Fprintln(stderr, "p2preach: --dialer-key-file and --to-key go together")
		return nil, 2
	}
	if *dialerKeyFile != "" {
		// SECURITY: the allow-list path is the relay alone (no punch, rendezvous or TURN), like the gateway side.
		if *rvList != "" || *turnURLs != "" || *turnBorrow {
			fmt.Fprintln(stderr, "p2preach: --dialer-key-file cannot be used with --rendezvous, --turn or --turn-borrow")
			return nil, 2
		}
		if d.DialerKey, err = reach.LoadSeedKey(*dialerKeyFile); err != nil {
			fmt.Fprintln(stderr, "p2preach: --dialer-key-file:", err)
			return nil, 2
		}
		if target, err = reach.ParsePublicKey(*toKey); err != nil {
			fmt.Fprintln(stderr, "p2preach: --to-key:", err)
			return nil, 2
		}
		d.Punch, d.Target = false, target
	}
	if d.TURN, err = (reach.TURNSetup{URLs: *turnURLs, SecretFile: *turnSecret, TTL: *turnTTL, CAFile: *turnCA}).Config(); err != nil {
		fmt.Fprintln(stderr, "p2preach: --turn:", err)
		return nil, 2
	}
	if *turnCA != "" {
		if d.TURNRootCAs, err = reach.LoadCAFile(*turnCA); err != nil {
			fmt.Fprintln(stderr, "p2preach: --turn-ca:", err)
			return nil, 2
		}
	}
	if (d.TURN != nil || d.TURNBorrow) && !*punch {
		fmt.Fprintln(stderr, "p2preach: --turn and --turn-borrow use the direct path, so they need --punch")
		return nil, 2
	}
	if d.Rendezvous, err = parseRendezvousList(*rvList, *allowPrivate); err != nil {
		fmt.Fprintln(stderr, "p2preach: --rendezvous:", err)
		return nil, 2
	}
	if d.STUN, err = parseSTUNList(*stunList); err != nil {
		fmt.Fprintln(stderr, "p2preach: --stun:", err)
		return nil, 2
	}
	entries := strings.FieldsFunc(*relays, func(r rune) bool { return r == ',' || r == ' ' })
	if len(entries) > 4 || len(entries) == 0 && len(d.Rendezvous) == 0 && !listed {
		fmt.Fprintln(stderr, "p2preach: --relay needs 1 to 4 URLs (or give --rendezvous for hole punching only)")
		return nil, 2
	}
	if len(entries) == 0 && !listed && (!*punch || len(d.STUN) == 0) {
		fmt.Fprintln(stderr, "p2preach: without --relay, --punch and at least one --stun server are needed")
		return nil, 2
	}
	for _, e := range entries {
		ep, err := reach.ParseRelayURL(e, *allowPrivate)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --relay:", err)
			return nil, 2
		}
		d.Relays = append(d.Relays, ep)
	}
	host, portText, err := net.SplitHostPort(*to)
	gwID, isReach := reach.ParseRelayName(host)
	port, perr := strconv.Atoi(portText)
	if err != nil || !isReach || perr != nil || port < 1 || port > 65535 {
		fmt.Fprintln(stderr, "p2preach: --to must be <gateway id>.reach.p2p-ai.invalid:<port>")
		return nil, 2
	}
	// SECURITY: the key named by --to-key must be the one --to names, so the TLS name and the route agree (CWE-345).
	if target != nil && reach.GatewayIDOf(target) != gwID {
		fmt.Fprintln(stderr, "p2preach: --to-key does not match the gateway id in --to")
		return nil, 2
	}
	// SECURITY: loopback only, so the forwarder is not a relay for the LAN (CWE-441).
	var lap netip.AddrPort
	if *listen != "" {
		if lap, err = netip.ParseAddrPort(*listen); err != nil || !lap.Addr().IsLoopback() {
			fmt.Fprintln(stderr, "p2preach: --listen must be a loopback address and port")
			return nil, 2
		}
	}
	if d.RootCAs, err = loadRoots(*caFile); err != nil {
		fmt.Fprintln(stderr, "p2preach: --ca:", err)
		return nil, 2
	}
	if listed {
		book, err := listFlags.book(*toRelays, *allowPrivate, log.Printf)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach:", err)
			return nil, 2
		}
		d.RelaySource = book.Relays
	}
	return &dialSetup{d: d, to: *to, host: host, gwID: gwID, port: port, target: target, listen: lap, requirePQ: requirePQ}, 0
}

func dialCmd(args []string, stderr io.Writer) int {
	ds, code := parseDialSetup("dial", args, stderr, "127.0.0.1:18090", nil)
	if ds == nil {
		return code
	}
	d, to, host, gwID, lap := ds.d, &ds.to, ds.host, ds.gwID, ds.listen
	ln, err := net.Listen("tcp", lap.String())
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot listen:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	log.SetOutput(stderr)
	log.Printf("p2preach %s: %s reaches %s (connect with TLS server name %s)", version, ln.Addr(), *to, host)
	ds.requirePQ.announce()
	sem := make(chan struct{}, 64) // SECURITY: local connections at once (CWE-770)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			fmt.Fprintln(stderr, "p2preach:", err)
			return 1
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			start := time.Now()
			rc, err := d.DialContext(ctx, *to) // with a device key this proves it for Target only (DialDevice)
			if err != nil {
				log.Printf("p2preach dial outcome=failed err=%q gateway=%s", err.Error(), gwID)
				return
			}
			defer rc.Close()
			// The direct paths name themselves ("quic", or "tcp" since phase 4b); anything else came through a relay.
			path := "relay"
			if p, ok := rc.(interface{ DirectPath() string }); ok {
				path = p.DirectPath()
			}
			up, down := reach.Splice(c, rc, 5*time.Minute)
			// SHP-N3: one of the two sides requires a post-quantum key exchange and the session had none. The program
			// behind c has been told with a TLS alert; this line says it in plain words (a fixed text, CWE-117).
			if refused := reach.ConnRefusal(rc); refused != nil {
				log.Printf("p2preach dial outcome=failed err=%q gateway=%s", refused.Error(), gwID)
				return
			}
			// Phase 5b per-link stats (new fields after path=, so older readers still match): the gateway id (a public key hash, already in --to, never an address) and the
			// direct path's round trip at the end (QUIC smoothed RTT, or the TCP connect time); -1 when relayed.
			// SECURITY: only fixed words and numbers besides the validated 40-hex id (CWE-117, CWE-532).
			rtt := int64(-1)
			if r, ok := rc.(interface{ RTT() time.Duration }); ok {
				rtt = r.RTT().Milliseconds()
			}
			// PRC-B-38: net=lan|wan after gateway= tells a LAN direct path from an internet one (reach/netscope.go);
			// relayed connections are always wan. A fixed word only, never the address (CWE-532).
			scope := reach.ScopeWAN
			if n, ok := rc.(interface{ NetScope() string }); ok {
				scope = n.NetScope()
			}
			// SHP-N3: the key exchange of the session, one of three fixed words. On the relay path it is the program's own
			// TLS session with the gateway; "unknown" there means no TLS was seen, so the relay could read it.
			kex, _ := reach.ConnKeyExchange(rc)
			log.Printf("p2preach dial outcome=ok path=%s rtt_ms=%d bytes_up=%d bytes_down=%d ms=%d gateway=%s net=%s key_exchange=%q",
				path, rtt, up, down, time.Since(start).Milliseconds(), gwID, scope, kex)
		}()
	}
}

// keygenCmd creates (or reads) the agent's own key and prints its gateway id, then its relay name.
//
//	p2preach keygen --out FILE
//
// Used by deploy/volunteer/setup.sh for a gateway behind NAT: the id goes into the gateway certificate and the
// join files. Security: never overwrites a key (O_EXCL); prints only public values (CWE-532).
func keygenCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "key file to create, or to read when it exists (64 hex seed, mode 0600)")
	pubOut := fs.Bool("public-key", false, "also print the base64 public key (a third line), for gateways' --dial-allow files (SHP-N2)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" {
		fmt.Fprintln(stderr, "p2preach: keygen needs --out FILE")
		return 2
	}
	key, created, err := reach.LoadOrCreateSeedKey(*out)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: keygen:", err)
		return 1
	}
	id := reach.GatewayIDOf(key.Public().(ed25519.PublicKey))
	if created {
		fmt.Fprintln(stderr, "p2preach: created a new key")
	}
	fmt.Fprintln(stdout, id)
	fmt.Fprintln(stdout, reach.RelayName(id))
	if *pubOut {
		// A public value only (CWE-532): the line a gateway's --dial-allow file lists for this device.
		fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	}
	return 0
}

// reloadDialAllowOnHUP reads the list again (load: the --dial-allow file or the fleet log) on every SIGHUP and sends the new list to the relay, which
// closes removed devices' sessions at once (SHP-N2).
//
// Security: a file that does not parse leaves the current list in place and is logged without its content
// (fail safe: a typo never opens the gateway to everyone, CWE-20, CWE-532).
func reloadDialAllowOnHUP(ctx context.Context, load func() ([]ed25519.PublicKey, error), list *reach.DialAllowList) {
	reloadKeysOnHUP(ctx, "dial-allow", load, list)
}

// reloadKeysOnHUP is reloadDialAllowOnHUP for any key list; label is a fixed word for the log line (SHP-N15 uses
// it for --port-forward-keys, where a removed device loses its open forwards at once).
func reloadKeysOnHUP(ctx context.Context, label string, load func() ([]ed25519.PublicKey, error), list *reach.DialAllowList) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			keys, err := load()
			if err == nil {
				err = list.Set(keys)
			}
			if err != nil {
				log.Printf("p2preach %s kind=reload outcome=failed (list unchanged)", label)
				continue
			}
			log.Printf("p2preach %s kind=reload outcome=ok keys=%d", label, list.Len())
		}
	}
}

// rendezvousCmd runs a standalone HTTPS rendezvous (ADR-026 phase 3b): the /v1/reach/* protocol that the Go hub and
// the TypeScript directory also serve, for gateways behind NAT that want a signaling fallback beside their relays.
//
// SECURITY: TLS 1.2 or later only (NIST SC-8, SC-13); header and idle timeouts and small header limits (CWE-400);
// registrations are signed by the gateway's own key for this host and expire (CWE-294); connect requests are rate
// limited per source address; candidates that are not the requester's own address are dropped (CWE-918). Logs carry
// gateway ids and outcomes, never addresses (CWE-532).
func rendezvousCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("rendezvous", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":8444", "TCP address for HTTPS")
	certFile := fs.String("cert", "", "PEM certificate chain for this host")
	keyFile := fs.String("key", "", "PEM private key of the certificate")
	host := fs.String("host", "", "host[:port] that registrations must sign (default: the request's Host header)")
	maxGW := fs.Int("max-gateways", 1024, "registered gateways at once, 1-100000")
	cpm := fs.Int("connects-per-min", 30, "connect requests per minute per source address, 1-600")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	h := strings.ToLower(strings.TrimSpace(*host))
	if h != "" {
		name, port, err := net.SplitHostPort(h)
		if err != nil {
			name, port = h, ""
		}
		if n, perr := strconv.Atoi(port); !validHostName(name) || (port != "" && (perr != nil || n < 1 || n > 65535)) {
			fmt.Fprintln(stderr, "p2preach: --host must be a host name with an optional port")
			return 2
		}
	}
	if *certFile == "" || *keyFile == "" || *maxGW < 1 || *maxGW > 100000 || *cpm < 1 || *cpm > 600 {
		fmt.Fprintln(stderr, "p2preach: rendezvous needs --cert and --key; limits in range")
		return 2
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot load the certificate or key")
		return 2
	}
	log.SetOutput(stderr)
	rv := reach.NewRendezvous(reach.RendezvousConfig{MaxGateways: *maxGW, ConnectPerMin: *cpm, Host: h, Logf: log.Printf})
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot listen:", err)
		return 1
	}
	srv := &http.Server{Handler: rv,
		// SECURITY: TLS 1.2+ (NIST SC-8); the long poll needs a write timeout above 25 s, the rest stays short (CWE-400).
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 40 * time.Second,
		IdleTimeout: 90 * time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: log.New(io.Discard, "", 0)} // TLS handshake noise would carry client addresses (CWE-532)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("p2preach %s: rendezvous on %s", version, ln.Addr())
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 1
	}
	return 0
}
