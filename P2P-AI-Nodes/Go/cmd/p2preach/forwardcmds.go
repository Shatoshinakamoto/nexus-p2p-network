package main

// forwardcmds.go: the port-forward commands of p2preach (plan row SHP-N15, docs/features/reach-port-forward.md).
//
//	p2preach serve ... --port-forward-ports 3000,5173 [--port-forward-keys FILE] [--port-forward-service 4700]
//	               [--port-forward-max 8] [--port-forward-max-per-device 0] [--port-forward-max-conns 16] [--port-forward-idle 10m]
//	               [--port-forward-admin /run/user/1000/p2preach/forwards.sock]
//	    Serving side: lets listed devices open forwards to the listed loopback ports of this machine. Off unless
//	    --port-forward-ports is given.
//	p2preach forward --to <gateway id>.reach.p2p-ai.invalid:4700 --remote-port 3000 --device-key-file FILE
//	                 --server-key KEY [--listen 127.0.0.1:3000] plus the relay flags of `dial`
//	    Device side: a loopback listener whose connections reach 127.0.0.1:3000 on the serving machine.
//	p2preach forwards list  --admin SOCKET [--json]
//	p2preach forwards close --admin SOCKET FORWARD_ID
//	    Serving side: show the open forwards (who opened each, when, with which key exchange) and close one.
//
// Inputs / trust boundaries: flags and files come from the local operator; the key list file holds public keys.
// Everything from the network is handled in internal/reach (portforward.go). The admin socket is a local boundary
// guarded by file permissions (portforwardadmin.go).
//
// Security: every flag fails closed (NIST CM-6); the service is off by default and exposes only the listed ports on
// loopback (CWE-918, NIST CM-7); `forward` binds loopback only and refuses any other address (CWE-668); TLS to
// relays and the pinned TLS to the serving agent cannot be turned off (CWE-295); key files are read with the owner-
// only check of reach.LoadSeedKey (CWE-732); output and logs carry ids, ports and fixed words, never addresses of
// other machines or key material (CWE-532).
// Exit codes: 0 stopped by the person; 1 runtime failure or refusal (the reason is printed in plain words); 2 bad
// arguments.
// Dependencies: Go standard library and this module's internal/reach.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// portForwardFlags are the serve flags of the port-forward service.
type portForwardFlags struct {
	ports, keys, admin                *string
	service, max, perDevice, maxConns *int
	idle                              *time.Duration
}

func addPortForwardFlags(fs *flag.FlagSet) *portForwardFlags {
	return &portForwardFlags{
		ports: fs.String("port-forward-ports", "", "loopback ports of this machine that listed devices may forward to "+
			"themselves, 1-16, comma separated (SHP-N15); empty = port forwarding off"),
		keys: fs.String("port-forward-keys", "", "file of device public keys (base64 Ed25519, one per line, at most 64) "+
			"allowed to open forwards; re-read on SIGHUP; default: the --dial-allow / --dial-allow-fleet list"),
		service: fs.Int("port-forward-service", reach.DefaultPortForwardService, "the tunnel port devices dial for the "+
			"port-forward service, 1-65535; must not be a --forward port"),
		max: fs.Int("port-forward-max", 8, "forwards open at once, 1-64"),
		perDevice: fs.Int("port-forward-max-per-device", 0, "forwards one device may have open at once, 1 to "+
			"--port-forward-max; 0 = all of them while one device is allowed, otherwise half"),
		maxConns: fs.Int("port-forward-max-conns", 16, "connections per forward at once, 1-256"),
		idle: fs.Duration("port-forward-idle", 10*time.Minute, "close a forward that carried nothing for this long, and a "+
			"connection silent this long, 1m-24h"),
		admin: fs.String("port-forward-admin", "", "path of a Unix socket for `p2preach forwards list|close`; its "+
			"directory must be closed to group and others (chmod 700)"),
	}
}

// on reports whether the operator turned port forwarding on.
func (p *portForwardFlags) on() bool { return *p.ports != "" }

// ownTLS is TunnelConfig.OwnTLS: the service port, whose TLS sessions end in this process. The service checks their
// key exchange itself, because only it knows the device's key id for the audit line (SHP-N3).
func (p *portForwardFlags) ownTLS() map[int]bool {
	if !p.on() {
		return nil
	}
	return map[int]bool{*p.service: true}
}

// start checks the flags and, when port forwarding is on, starts the service on a new loopback listener, adds the
// service port to fw and starts the admin socket and the key reload. requirePQ is --require-post-quantum. It returns 0,
// or the exit code after printing the reason.
//
// Security: off by default; a port-forward flag without --port-forward-ports is an error instead of being ignored,
// so a typo cannot leave the operator believing something is limited that is not (NIST CM-6). Without a key list
// nothing starts (deny by default, NIST AC-3).
func (p *portForwardFlags) start(ctx context.Context, key ed25519.PrivateKey, fw map[int]string, dialAllow *reach.DialAllowList,
	requirePQ bool, stderr io.Writer) int {
	if !p.on() {
		if *p.keys != "" || *p.admin != "" {
			fmt.Fprintln(stderr, "p2preach: --port-forward-keys and --port-forward-admin need --port-forward-ports")
			return 2
		}
		return 0
	}
	ports, err := reach.ParsePortList(*p.ports)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --port-forward-ports:", err)
		return 2
	}
	if *p.service < 1 || *p.service > 65535 {
		fmt.Fprintln(stderr, "p2preach: --port-forward-service must be 1-65535")
		return 2
	}
	if _, taken := fw[*p.service]; taken {
		fmt.Fprintln(stderr, "p2preach: --port-forward-service is already a --forward port; pick another number")
		return 2
	}
	if *p.max < 1 || *p.max > 64 || *p.maxConns < 1 || *p.maxConns > 256 {
		fmt.Fprintln(stderr, "p2preach: --port-forward-max must be 1-64 and --port-forward-max-conns 1-256")
		return 2
	}
	if *p.perDevice < 0 || *p.perDevice > *p.max {
		fmt.Fprintln(stderr, "p2preach: --port-forward-max-per-device must be 0 (automatic) or from 1 to --port-forward-max")
		return 2
	}
	if *p.idle < time.Minute || *p.idle > 24*time.Hour {
		fmt.Fprintln(stderr, "p2preach: --port-forward-idle must be 1m to 24h")
		return 2
	}
	keys := dialAllow // one list for "may dial" and "may open forwards", reloaded by serve's own SIGHUP loop
	if *p.keys != "" {
		file := *p.keys
		list, err := reach.LoadDialAllowFile(file)
		if err == nil {
			keys, err = reach.NewDialAllowList(list)
		}
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --port-forward-keys:", err)
			return 2
		}
		go reloadKeysOnHUP(ctx, "port-forward-keys", func() ([]ed25519.PublicKey, error) { return reach.LoadDialAllowFile(file) }, keys)
	}
	if keys == nil {
		fmt.Fprintln(stderr, "p2preach: port forwarding needs --port-forward-keys (or --dial-allow / --dial-allow-fleet): the devices that may open forwards")
		return 2
	}
	srv, err := reach.NewPortForwardServer(reach.PortForwardConfig{Key: key, Ports: ports, Keys: keys, MaxForwards: *p.max,
		MaxPerDevice: *p.perDevice, MaxConns: *p.maxConns, IdleTimeout: *p.idle, RequirePostQuantum: requirePQ, Logf: log.Printf})
	if err != nil {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 2
	}
	var admin net.Listener
	if *p.admin != "" {
		if admin, err = reach.ListenForwardAdmin(*p.admin); err != nil {
			fmt.Fprintln(stderr, "p2preach: --port-forward-admin:", err)
			return 2
		}
	}
	// SECURITY: the service listens on loopback only and on a port the kernel picks; devices reach it through the
	// tunnel's forward map, where it is one more fixed entry (CWE-668, CWE-441).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if admin != nil {
			_ = admin.Close()
		}
		fmt.Fprintln(stderr, "p2preach: cannot open the port-forward service:", err)
		return 1
	}
	fw[*p.service] = ln.Addr().String()
	go func() {
		if err := srv.Serve(ctx, ln); err != nil {
			log.Printf("p2preach port-forward kind=service outcome=stopped")
		}
	}()
	if admin != nil {
		go reach.ServeForwardAdmin(ctx, admin, srv)
	}
	// Public values only: ports and counts (CWE-532).
	log.Printf("p2preach %s: port forwarding on: service port %d, %d allowed ports, %d device keys, at most %d forwards",
		version, *p.service, len(ports), keys.Len(), *p.max)
	return 0
}

// forwardCmd is the device side: `p2preach forward`.
func forwardCmd(args []string, stderr io.Writer) int {
	var remotePort *int
	var deviceKeyFile, serverKey *string
	var idle *time.Duration
	ds, code := parseDialSetup("forward", args, stderr, "", func(fs *flag.FlagSet) {
		remotePort = fs.Int("remote-port", 0, "the loopback port on the serving machine to forward, 1-65535")
		deviceKeyFile = fs.String("device-key-file", "", "this device's key (64 hex seed, mode 0600; `p2preach keygen`); "+
			"default: --dialer-key-file")
		serverKey = fs.String("server-key", "", "the serving agent's public key (base64 Ed25519); must match the id in --to; "+
			"default: --to-key")
		idle = fs.Duration("idle", 10*time.Minute, "close a connection silent this long, 1m-24h")
	})
	if ds == nil {
		return code
	}
	if *remotePort < 1 || *remotePort > 65535 {
		fmt.Fprintln(stderr, "p2preach: --remote-port must be 1-65535")
		return 2
	}
	if *idle < time.Minute || *idle > 24*time.Hour {
		fmt.Fprintln(stderr, "p2preach: --idle must be 1m to 24h")
		return 2
	}
	// SECURITY: the serving agent is pinned by its key, which must be the key --to names (CWE-295, CWE-345).
	server := ds.target
	if *serverKey != "" {
		k, err := reach.ParsePublicKey(*serverKey)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --server-key:", err)
			return 2
		}
		if server != nil && !server.Equal(k) {
			fmt.Fprintln(stderr, "p2preach: --server-key and --to-key name different keys")
			return 2
		}
		server = k
	}
	if server == nil {
		fmt.Fprintln(stderr, "p2preach: forward needs --server-key (the serving agent's public key)")
		return 2
	}
	if reach.GatewayIDOf(server) != ds.gwID {
		fmt.Fprintln(stderr, "p2preach: --server-key does not match the gateway id in --to")
		return 2
	}
	key := ds.d.DialerKey
	if *deviceKeyFile != "" {
		k, err := reach.LoadSeedKey(*deviceKeyFile)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --device-key-file:", err)
			return 2
		}
		key = k
	}
	if key == nil {
		fmt.Fprintln(stderr, "p2preach: forward needs --device-key-file (this device's key)")
		return 2
	}
	// SECURITY: loopback only. parseDialSetup already refused a non-loopback --listen; ListenLoopback checks again
	// and Run checks the bound address a third time (CWE-668).
	listen := ds.listen
	if !listen.IsValid() {
		listen = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(*remotePort))
	}
	ln, err := reach.ListenLoopback(listen.String())
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: cannot listen:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.SetOutput(stderr)
	local := ln.Addr().String() // this machine's own loopback listener, shown to its own operator
	// SHP-N3: the forward's TLS session ends in this process, so it is checked here, where the serving side can be told
	// the reason in the forward's own words; the dialer keeps checking the direct path.
	ds.d.OwnTLS = true
	ds.requirePQ.announce()
	c := &reach.PortForwardClient{Key: key, ServerKey: server, RemotePort: *remotePort, IdleTimeout: *idle, Logf: log.Printf,
		RequirePostQuantum: ds.requirePQ.on(),
		Dial:               func(ctx context.Context) (net.Conn, error) { return ds.d.DialGateway(ctx, ds.gwID, ds.port) },
		OnOpen: func(id, keyExchange string) {
			log.Printf("p2preach %s: forward %s open: %s reaches port %d on gateway %s, key exchange: %s", version, id, local, *remotePort,
				ds.gwID, keyExchange)
		}}
	err = c.Run(ctx, ln)
	var refused *reach.ForwardRefused
	switch {
	case err == nil:
		return 0
	case errors.As(err, &refused):
		// SECURITY: a fixed word and our own sentence for it; the peer's text is never printed (CWE-117).
		fmt.Fprintf(stderr, "p2preach: forward refused (%s): %s\n", refused.Code, reach.ForwardRefusalText(refused.Code))
	case errors.Is(err, reach.ErrPostQuantumRequired):
		fmt.Fprintf(stderr, "p2preach: forward refused (%s): this device requires a post-quantum key exchange and the serving "+
			"machine has none; update p2preach there, or leave --require-post-quantum off\n", reach.FwdPostQuantum)
	case errors.Is(err, reach.ErrForwardClosed):
		fmt.Fprintln(stderr, "p2preach: the serving side closed the forward (operator, idle time, key removed or agent stopped)")
	case errors.Is(err, reach.ErrOffline):
		fmt.Fprintln(stderr, "p2preach: the serving agent is offline at its relays, or this device's key is not on its dial allow-list")
	default:
		fmt.Fprintln(stderr, "p2preach: forward failed:", err)
	}
	return 1
}

// forwardsCmd is the serving side's view: `p2preach forwards list|close --admin SOCKET`.
func forwardsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "list" && args[0] != "close") {
		fmt.Fprintln(stderr, "usage: p2preach forwards list --admin SOCKET [--json] | p2preach forwards close --admin SOCKET FORWARD_ID")
		return 2
	}
	fs := flag.NewFlagSet("forwards "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	admin := fs.String("admin", "", "the serving agent's admin socket (its --port-forward-admin path)")
	asJSON := fs.Bool("json", false, "list: print JSON (for a UI)")
	if err := fs.Parse(args[1:]); err != nil || *admin == "" {
		fmt.Fprintln(stderr, "p2preach: forwards needs --admin SOCKET")
		return 2
	}
	if args[0] == "close" {
		if fs.NArg() != 1 || *asJSON {
			fmt.Fprintln(stderr, "p2preach: forwards close takes one forward id")
			return 2
		}
		closed, err := reach.ForwardAdminClose(*admin, fs.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, "p2preach:", err)
			return 1
		}
		if !closed {
			fmt.Fprintln(stderr, "p2preach: no such forward is open")
			return 1
		}
		fmt.Fprintln(stdout, "closed")
		return 0
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "p2preach: forwards list takes no argument")
		return 2
	}
	list, err := reach.ForwardAdminList(*admin)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach:", err)
		return 1
	}
	if *asJSON {
		if list == nil {
			list = []reach.PortForwardInfo{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return 0
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no open forwards")
		return 0
	}
	fmt.Fprintln(stdout, "FORWARD                           PORT   OPENED (UTC)          CONNS  KEY EXCHANGE         OPENED BY (key id)")
	for _, f := range list {
		// Values from our own agent, of fixed shapes: hex ids, numbers, a time and a fixed word (CWE-117).
		fmt.Fprintf(stdout, "%-32s  %-5s  %-20s  %-5d  %-19s  %s\n", f.ID, strconv.Itoa(f.Port), f.Opened.UTC().Format(time.RFC3339), f.Conns,
			f.KeyExchange, f.KeyID)
	}
	return 0
}
