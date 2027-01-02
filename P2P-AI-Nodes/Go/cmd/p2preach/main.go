// Command p2preach is the connectivity agent of ADR-026 (docs/features/nat-traversal-design.md,
// docs/commands/p2preach.md): it lets gateways, hubs and nodes in every language reach each other without port
// forwarding.
//
// Phase 0 (2026-11-16) added natcheck and stun-serve; phase 1 (0.2.0, the same day) added relay, serve and dial
// (relaycmds.go). Phase 2 added rendezvous and hole punching (the `rendezvous` command below).
//
//	p2preach natcheck [--stun host:port,...] [--use-public-stun] [--ip both|4|6] [--port 0] [--timeout 5s]
//	                  [--allow-private-stun] [--json]
//	    Runs the NAT check, once per IP family from one UDP socket each, and prints the NAT type of each:
//	    open, cone, symmetric, unknown or no_udp.
//	p2preach stun-serve [--listen :3478] [--per-source 10] [--global 2000]
//	    Answers STUN Binding requests (a rendezvous or hub's own STUN responder, decision Q2).
//	p2preach stuns / stuns-register
//	    P2P-AI-Stuns (0.4.0, ADR-032 phase 4): the responder plus a signed registration with the master registry
//	    (stunscmds.go).
//	p2preach relays keygen|pin|sign|show
//	    The signed relay directory (SHP-N4, relaylistcmds.go); serve and dial take it with --relays-file.
//	p2preach forward / forwards list|close
//	    Forward a loopback port of a serving agent's machine to this one (SHP-N15, forwardcmds.go); serve exposes
//	    ports with --port-forward-ports.
//	p2preach version
//
// Environment: P2P_REACH_STUN_SERVERS (natcheck, used when --stun is not given); STUNS_* (stuns, stunscmds.go).
//
// Exit codes: 0 success (natcheck: the check ran, whatever the NAT type); 1 runtime failure; 2 invalid arguments
// or running as root.
//
// Security: fails closed on every argument (NIST CM-6); never runs as root (CWE-250); uses no public STUN server
// unless asked (--use-public-stun: those operators see this host's address, CWE-359); prints the public address
// only to the local operator's terminal and never logs it (CWE-532). Dependencies: Go standard library and this
// module's internal/reach.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const version = "0.4.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main without os.Exit, so tests can call it.
func run(args []string, stdout, stderr io.Writer) int {
	// SECURITY: fmt and the global logger (log.SetOutput below, in the serve commands) both write to stderr, from
	// different goroutines; one lock serialises them, and nothing reaches the caller's writer after run returns
	// (CWE-362). A connection goroutine can still log while the command is ending.
	guarded := &guardedWriter{w: stderr}
	defer guarded.close()
	stderr = guarded
	// SECURITY: refuse root; the agent needs no privilege (ports above 1024, no raw sockets) (CWE-250).
	if os.Geteuid() == 0 && os.Getenv("P2P_REACH_TEST_ALLOW_ROOT") != "1" {
		fmt.Fprintln(stderr, "p2preach: refusing to run as root")
		return 2
	}
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "natcheck":
		return natcheck(args[1:], stdout, stderr)
	case "stun-serve":
		return stunServe(args[1:], stderr)
	case "relay":
		return relayCmd(args[1:], stderr)
	case "serve":
		return serveCmd(args[1:], stderr)
	case "dial":
		return dialCmd(args[1:], stderr)
	case "rendezvous":
		return rendezvousCmd(args[1:], stderr)
	case "stuns":
		return stunsCmd(args[1:], stderr)
	case "stuns-register":
		return stunsRegisterCmd(args[1:], stdout, stderr)
	case "relays":
		return relaysCmd(args[1:], stdout, stderr)
	case "forward":
		return forwardCmd(args[1:], stderr)
	case "forwards":
		return forwardsCmd(args[1:], stdout, stderr)
	case "keygen":
		return keygenCmd(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "p2preach "+version)
		return 0
	default:
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: p2preach natcheck|stun-serve|stuns|stuns-register|relay|serve|dial|forward|forwards|rendezvous|keygen|relays|version [flags] (see docs/commands/p2preach.md)")
}

// natcheck runs the NAT check and prints a short text or JSON report.
func natcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("natcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stun := fs.String("stun", "", "STUN servers, host:port, comma separated (default: $P2P_REACH_STUN_SERVERS)")
	public := fs.Bool("use-public-stun", false, "also use the public STUN servers (Google, Cloudflare); they see this host's address")
	family := fs.String("ip", "both", "IP family to check: both, 4 or 6")
	port := fs.Int("port", 0, "local UDP port for the check, 0-65535 (0: any; set it to the port peers would punch)")
	bind := fs.String("bind", "", "local address to bind (default: all addresses of the family; tests use 127.0.0.1)")
	timeout := fs.Duration("timeout", 5*time.Second, "overall time limit, 1s to 30s")
	allowPrivate := fs.Bool("allow-private-stun", false, "allow STUN servers on private addresses (a LAN responder, tests)")
	asJSON := fs.Bool("json", false, "print the report as JSON (for the desktop app)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	if *family != "both" && *family != "4" && *family != "6" {
		fmt.Fprintln(stderr, "p2preach: --ip must be both, 4 or 6")
		return 2
	}
	if *port < 0 || *port > 65535 {
		fmt.Fprintln(stderr, "p2preach: --port must be 0-65535")
		return 2
	}
	if *bind != "" {
		if _, err := netip.ParseAddr(*bind); err != nil {
			fmt.Fprintln(stderr, "p2preach: --bind must be an IP address")
			return 2
		}
	}
	if *timeout < time.Second || *timeout > 30*time.Second {
		fmt.Fprintln(stderr, "p2preach: --timeout must be 1s to 30s")
		return 2
	}
	text := *stun
	if text == "" {
		text = os.Getenv("P2P_REACH_STUN_SERVERS")
	}
	var servers []string
	if strings.TrimSpace(text) != "" {
		s, err := reach.ParseServers(text)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach:", err)
			return 2
		}
		servers = s
	}
	if *public {
		servers = append(servers, reach.PublicSTUNServers...)
	}
	if len(servers) == 0 {
		fmt.Fprintln(stderr, "p2preach: no STUN server: give --stun (your hub or rendezvous), or --use-public-stun")
		return 2
	}
	if len(servers) > 8 {
		fmt.Fprintln(stderr, "p2preach: at most 8 STUN servers")
		return 2
	}
	families := []string{"4", "6"}
	if *family != "both" {
		families = []string{*family}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	results := map[string]reach.Report{}
	// The families run at the same time, so "both" takes no longer than one.
	type res struct {
		fam string
		rep reach.Report
		err error
	}
	ch := make(chan res, len(families))
	for _, fam := range families {
		go func(fam string) {
			host := *bind
			if host == "" {
				host = map[string]string{"4": "0.0.0.0", "6": "::"}[fam]
			}
			pc, err := net.ListenPacket("udp"+fam, net.JoinHostPort(host, strconv.Itoa(*port)))
			if err != nil {
				ch <- res{fam, reach.Report{NAT: reach.NATNoUDP}, nil} // no such family on this host
				return
			}
			defer pc.Close()
			rep, err := reach.Check(ctx, pc, reach.CheckOptions{Servers: servers, AllowPrivate: *allowPrivate, Family: fam})
			ch <- res{fam, rep, err}
		}(fam)
	}
	for range families {
		r := <-ch
		if r.err != nil {
			fmt.Fprintln(stderr, "p2preach:", r.err)
			return 1
		}
		results["ipv"+r.fam] = r.rep
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return 0
	}
	for _, fam := range families {
		rep := results["ipv"+fam]
		fmt.Fprintf(stdout, "IPv%s NAT: %s (%s)\n", fam, rep.NAT, explain(rep.NAT))
		if rep.Mapped.IsValid() {
			fmt.Fprintf(stdout, "  Public address: %s\n", rep.Mapped)
		}
		for _, s := range rep.Servers {
			if s.Mapped.IsValid() {
				fmt.Fprintf(stdout, "  %s saw %s in %d ms\n", s.Server, s.Mapped, s.RTTms)
			} else {
				fmt.Fprintf(stdout, "  %s: %s\n", s.Server, s.Error)
			}
		}
	}
	return 0
}

// explain gives one plain sentence per NAT type, the same words the desktop app shows.
func explain(nat string) string {
	switch nat {
	case reach.NATOpen:
		return "no address translation; a firewall may still block unsolicited traffic, which hole punching handles"
	case reach.NATCone:
		return "direct connections through hole punching should work"
	case reach.NATSymmetric:
		return "hole punching usually fails here; connections will use a relay"
	case reach.NATUnknown:
		return "only one STUN server answered; add a second to tell cone from symmetric"
	default:
		return "no STUN server answered: UDP may be blocked; connections will use a relay"
	}
}

// stunServe runs the STUN responder until SIGINT or SIGTERM.
func stunServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("stun-serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":3478", "UDP address to answer on")
	perSource := fs.Int("per-source", 10, "answers per second per source /24 (IPv4) or /56 (IPv6), 1-1000")
	global := fs.Int("global", 2000, "answers per second in total, 1-100000")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	// SECURITY: bounded limits only (NIST CM-6, SC-5).
	if *perSource < 1 || *perSource > 1000 || *global < 1 || *global > 100000 {
		fmt.Fprintln(stderr, "p2preach: --per-source must be 1-1000 and --global 1-100000")
		return 2
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot listen:", err)
		return 1
	}
	defer pc.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r := reach.NewResponder(reach.ResponderConfig{PerSourcePerSec: *perSource, GlobalPerSec: *global})
	fmt.Fprintf(stderr, "p2preach %s: STUN responder on %s\n", version, pc.LocalAddr())
	if err := r.Serve(ctx, pc); err != nil && !errors.Is(err, net.ErrClosed) {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 1
	}
	st := r.Stats()
	// SECURITY: counts only, never addresses (CWE-532).
	fmt.Fprintf(stderr, "p2preach: stopped; answered %d, dropped %d, rate-limited %d\n", st.Answered, st.Dropped, st.Limited)
	return 0
}

// guardedWriter lets one writer be shared by goroutines and closed when its owner is done with it.
//
// Security: prevents concurrent writes to a writer that is not safe for them, and writes that arrive after the
// command has returned and its caller reads the output (CWE-362, CWE-367).
type guardedWriter struct {
	mu     sync.Mutex
	w      io.Writer
	closed bool
}

// Write passes p on under the lock. After close it drops p and reports success, so a late log line is no error.
func (g *guardedWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return len(p), nil
	}
	return g.w.Write(p)
}

// close waits for a write in progress and drops every later one.
func (g *guardedWriter) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
}
