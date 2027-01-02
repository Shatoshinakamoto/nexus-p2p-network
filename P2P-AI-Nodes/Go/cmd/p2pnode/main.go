// Command p2pnode: p2pnode --config node.json [--once] [--print-capabilities] [--version]
//
//	p2pnode --contributor-proof FILE --gateway-id ID --challenge C
//	                        PRC-B-31 contributor accounts: read the EXISTING identity key in FILE (never creates one),
//	                        sign the gateway's single-use bind challenge and print {challenge, peer_id, public_key_hex,
//	                        signature_hex} as JSON for POST /v1/contributor/nodes. Prints only public values (CWE-532).
//	                        Exit 0 printed, 2 bad arguments or key file.
//
//	p2pnode --config F --contributor bind|status|unbind [--contributor-peer PEER]
//	                        Desktop contributor screen: read an account token with scope contribute (audience = the
//	                        config's gateway_id) from STANDARD INPUT, then talk to the config's gateway with the node's
//	                        own TLS settings: bind (challenge, sign with the existing identity key, post), status
//	                        (bound nodes and combined score) or unbind (this node, or PEER). Prints one JSON object
//	                        {ok, ...} or {ok:false, status, code, message}; never prints the token or the key.
//	                        Exit 0 done, 1 refused or unreachable, 2 bad arguments, config or token.
//
//	p2pnode --fleet-op key|show|devices|sync|keep|serve|dispatch|genesis|add|remove|label [--config F] [--fleet-...]
//	                        SHP-N1 fleet membership log (fleet.go, docs/commands/p2pnode-fleet.md): show and sign one
//	                        membership op with the EXISTING identity key, offline (--fleet-key, --fleet-log) or against
//	                        the config's gateway. The API key comes from P2P_FLEET_API_KEY or an owner-only file.
//	                        Exit 0 done, 1 refused, unreachable or not confirmed, 2 bad arguments, key, config or log.
//
//	p2pnode --teleport-op pack|send|accept|unpack|confirm|status [--fleet-key F] [--fleet-log F] [--teleport-...]
//	                        SHP-N7 move a git checkout with its unpushed commits and uncommitted changes to another
//	                        machine of the same fleet (teleport.go, docs/commands/p2pnode-teleport.md), over a reach
//	                        port forward or as a file. Never deletes the old copy, never writes over a folder.
//	                        Exit 0 done, 1 refused, unreachable or not confirmed, 2 bad arguments, key or log.
//
//	p2pnode --view-op layout-show|layout-set|layout-remove|layout-put|layout-watch|usage-show|usage-sync|serve [--view-...]
//	                        SHP-N11, SHP-N12 what the machines of one fleet show each other (view.go,
//	                        docs/commands/p2pnode-view.md): the workspaces and agent tabs of a machine, and an index of
//	                        agent sessions and token use. Nothing is shared before `serve` names it.
//	                        Exit 0 done, 1 refused, unreachable or changed meanwhile, 2 bad arguments, key or log.
//
//	p2pnode --ci-op offer|run|list|fetch|cancel|verify [--fleet-key F] [--fleet-log F] [--ci-...]
//	                        SHP-N14 my fleet as local CI runners (ci.go, docs/commands/p2pnode-ci.md): a machine whose
//	                        owner switched it on runs a check from its own allow-list for a commit of another device
//	                        and signs the result. Exit 0 passed or done, 1 refused, 2 bad arguments, 3 not passed.
//
//	p2pnode --host-op serve|sessions|end|can|ls|get|put|chats|chat|terminal [--host-...]
//	                        SHP-N10 chats, files and a terminal of a machine of the fleet without SSH; off by default, each
//	                        ability by itself from an access file (host.go, docs/commands/p2pnode-host.md). Exit 0 done,
//	                        1 refused or unreachable, 2 bad arguments; terminal: the exit code of the shell.
//
//	--relays-file FILE --relays-key KEY [--allow-private-relay]
//	                        with --view-op, --ci-op, --teleport-op and --host-op: open the way to the other machine over the
//	                        relays of a signed list (way.go, docs/features/fleet-way.md) instead of a listen or peer address.
//
//	p2pnode --share-op prepare|start|list|revoke|view|guest-key [--share-...]
//	                        SHP-N13 show a conversation with an agent to a guest, read-only and end-to-end encrypted, over a
//	                        gateway's settings-share relay (share.go, docs/commands/p2pnode-share.md). Needs no fleet and no
//	                        config. Exit 0 done, 1 refused, unreachable or not confirmed, 2 bad arguments.
//
//	p2pnode --keygen FILE   create the node identity key in FILE once (owner-only, keyfile*.go) or read the
//	                        existing one, print the node's peer id and exit. The volunteer setup uses it to name
//	                        the gateway's own tools node (GATEWAY_LOCAL_TOOL_PEERS, ADR-037 P3) before it starts.
//	                        Only the public peer id is printed, never the key (CWE-532).
//	p2pnode --config F --join-pick
//	                        ADR-037 P4: run discovery once (the config must say discovery "auto"), pick the best open
//	                        gateway by the auto-mode rule and print it as key=value lines (attach, gateway_id,
//	                        public_key, tls_pin, relays, rendezvous, advert_id, median_ms), then exit. Never connects for work
//	                        and never prints a token (there is none). The volunteer setup (--join auto) uses it once
//	                        and locks the node's relay to the gateway it picked. Exit 0 picked, 1 none qualifies,
//	                        2 bad config. Every printed value comes from a verified, signed advert and was checked
//	                        again here against its exact format, so a line cannot carry extra text (CWE-93, CWE-345).
//	p2pnode --config F --join-pick --join-pick-punch
//	                        2026-12-07: also allow a gateway reached by hole punching only (a rendezvous-only advert:
//	                        relays empty, rendezvous set). Without the flag such picks are skipped (at most 8 times)
//	                        and the next best is taken. The volunteer setup passes it only when it has STUN servers.
//	p2pnode --config F --join-pick-orch
//	                        ADR-039 M5: the same for a Dev-Orchestrator (needs discovery "auto" and
//	                        help_dev_orchestrators "auto"): only signed dev-orchestrator records with an open place this
//	                        node fits, named by a directory as published by a signed-in person (unless
//	                        help_dev_allow_unverified), best probe latency first. Prints the --join-pick lines plus
//	                        role=dev-orchestrator. Exit codes as --join-pick.
//	p2pnode --join-check    ADR-039 M1c: read a gateway's join file (p2p-join/1) on stdin, check every field (the
//	                        rules of the desktop app's join.rs) and print key=value lines (gateway_url, gateway_id,
//	                        public_key, tls_pins, ca_pem_b64, relays, rendezvous, expires, enroll_token), then exit.
//	                        Needs no config and no network. The volunteer setup (--also-join FILE) runs it in a
//	                        container with no network and writes the token into an owner-only secret file. Exit 0
//	                        valid, 2 invalid (the error names the field, never a value; CWE-117, CWE-532).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetci"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

func main() {
	// The supervisor of a --ci-op step and its sandbox helper are this program under another name.
	if code, handled := fleetci.HelperMain(); handled {
		os.Exit(code)
	}
	os.Exit(run())
}

// noStrayWords returns an error when the command line holds a word that belongs to no argument.
//
// Security: package flag stops at such a word and ignores everything behind it. "--fleet-yes no" would therefore mean
// yes, and a --teleport-leave-out behind it would not count. The commands that sign or send something refuse the whole
// line instead (CWE-20, CWE-636).
func noStrayWords(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		return nil
	}
	return fmt.Errorf("p2pnode: %q belongs to no argument, so nothing was done (arguments such as --fleet-yes and --teleport-yes take no value: leave them out for no)", fs.Arg(0))
}

func run() int {
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "config file")
	once := fs.Bool("once", false, "run one cycle and exit")
	caps := fs.Bool("print-capabilities", false, "print capabilities and exit")
	ver := fs.Bool("version", false, "print version")
	keygen := fs.String("keygen", "", "create (or read) the identity key in this file, print the peer id and exit")
	joinPick := fs.Bool("join-pick", false, "pick the best open gateway once (needs discovery=auto), print it as key=value lines and exit")
	joinPickPunch := fs.Bool("join-pick-punch", false, "with --join-pick or --join-pick-orch: also pick gateways reached by hole punching only (rendezvous-only adverts)")
	joinPickOrch := fs.Bool("join-pick-orch", false, "pick the best Dev-Orchestrator with an open place once (needs discovery=auto and help_dev_orchestrators=auto), print it and exit")
	joinCheck := fs.Bool("join-check", false, "check a gateway join file (p2p-join/1) on stdin and print it as key=value lines")
	disc := fs.Bool("discover", false, "list gateways found through the configured discovery directories, ranked by latency, and exit (needs discovery=suggest)")
	contribProof := fs.String("contributor-proof", "", "sign a contributor bind challenge with the identity key in this existing file and print the proof as JSON")
	contribGW := fs.String("gateway-id", "", "with --contributor-proof: the gateway id the challenge came from")
	contribCh := fs.String("challenge", "", "with --contributor-proof: the p2pcb1_ challenge from POST /v1/contributor/challenge")
	contribAction := fs.String("contributor", "", "with --config: bind, status or unbind this node at its gateway; the account token (scope contribute) is read from stdin")
	contribPeer := fs.String("contributor-peer", "", "with --contributor unbind: the peer id to unbind (default this node)")
	var fleetArgs fleetFlags
	fleetArgs.register(fs)
	var teleArgs teleportFlags
	teleArgs.register(fs)
	var viewing viewFlags
	viewing.register(fs)
	var ciArgs ciFlags
	ciArgs.register(fs)
	var boxing boxFlags
	boxing.register(fs)
	var sharing shareFlags
	sharing.register(fs)
	var hosting hostFlags
	hosting.register(fs)
	var way wayFlags
	way.register(fs)
	logJSON := fs.Bool("log-json", false, "write logs as one JSON object per line on stderr (also P2P_NODE_LOG_JSON=1)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	if jsonLogsWanted(*logJSON) {
		// SECURITY: JSON encoding escapes control characters, so log text cannot forge lines (CWE-117).
		enableJSONLogs(os.Stderr)
	}
	if *ver {
		fmt.Println("p2pnode-go " + node.Version)
		return 0
	}
	if *contribProof != "" {
		return contributorProof(*contribProof, *contribGW, *contribCh)
	}
	teleportGiven := teleArgs.given(fs)
	viewGiven := viewing.given(fs)
	ciGiven := ciArgs.given(fs)
	shareGiven := sharing.given(fs)
	boxGiven := boxing.given(fs)
	hostGiven := hosting.given(fs)
	if teleportGiven || viewGiven || ciGiven || shareGiven || hostGiven || boxGiven || way != (wayFlags{}) || fleetArgs != (fleetFlags{}) {
		if err := noStrayWords(fs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	// SECURITY: each command knows only its own arguments. One that was given for another command would be ignored without
	// a word, so two at a time are refused (NIST SI-10).
	commands := 0
	for _, given := range []bool{teleportGiven, viewGiven, ciGiven, shareGiven, hostGiven, boxGiven} {
		if given {
			commands++
		}
	}
	if commands > 1 || (shareGiven && (fleetArgs != (fleetFlags{}) || *cfgPath != "")) {
		fmt.Fprintln(os.Stderr, "p2pnode: --teleport-*, --view-*, --ci-*, --share-*, --host-* and --box-* arguments are different commands: use one at a time (--share-* also without --config and --fleet-*)")
		return 2
	}
	if way != (wayFlags{}) && (commands == 0 || shareGiven) {
		fmt.Fprintln(os.Stderr, "p2pnode: --relays-file and --relays-key go with --view-op, --ci-op, --teleport-op, --host-op or --box-op")
		return 2
	}
	viewing.way, ciArgs.way, teleArgs.way, hosting.way = way, way, way, way
	boxing.way = way
	if boxGiven {
		return boxRun(boxing, fleetArgs, *cfgPath, os.Stdout, os.Stderr)
	}
	if hostGiven {
		return hostRun(hosting, fleetArgs, *cfgPath, os.Stdin, os.Stdout, os.Stderr)
	}
	if shareGiven {
		return shareRun(sharing, os.Stdin, os.Stdout, os.Stderr)
	}
	if viewGiven {
		return viewRun(viewing, fleetArgs, *cfgPath, os.Stdout, os.Stderr)
	}
	if ciGiven {
		return ciRun(ciArgs, fleetArgs, *cfgPath, os.Stdin, os.Stdout, os.Stderr)
	}
	if teleportGiven {
		// Checked as a whole there: an unknown action, a missing one, and any --fleet-op beside it are errors.
		return teleportRun(teleArgs, fleetArgs, *cfgPath, os.Stdin, os.Stdout, os.Stderr)
	}
	if fleetArgs.op != "" {
		return fleetRun(fleetArgs, *cfgPath, os.Stdin, os.Stdout, os.Stderr)
	}
	if fleetArgs != (fleetFlags{}) {
		fmt.Fprintln(os.Stderr, "fleet: the --fleet-* arguments need --fleet-op, --teleport-op, --view-op, --ci-op, --host-op or --box-op")
		return 2
	}
	if *keygen != "" {
		// SECURITY: the same file checks as a normal start (permissions, no links, size; keyfile*.go).
		id, err := node.LoadOrCreateIdentity(*keygen)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		fmt.Println(id.PeerID)
		return 0
	}
	if *joinCheck {
		jf, err := node.ParseJoinFile(os.Stdin, time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, "join file:", err)
			return 2
		}
		fmt.Print(jf.JoinCheckLines())
		return 0
	}
	cfg, err := node.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	for _, n := range cfg.Notes { // fixed text about numbers in the owner's own file: safe to print (CWE-532)
		fmt.Fprintln(os.Stderr, "config:", n)
	}
	if *contribAction != "" {
		return contributorRun(cfg, *contribAction, *contribPeer)
	}
	if *disc {
		// Suggest mode only: list, never connect (docs/features/node-discovery.md).
		if cfg.Discovery != "suggest" && cfg.Discovery != "auto" {
			fmt.Fprintln(os.Stderr, `discovery is off: set "discovery": "suggest" (or "auto") and "discovery_directories" in the config`)
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		list, rejected := node.Discover(ctx, cfg, time.Now, nil, false)
		b, _ := json.MarshalIndent(map[string]any{"gateways": list, "rejected": rejected}, "", " ")
		fmt.Println(string(b))
		return 0
	}
	if *joinPick {
		return pickOnce(cfg, *joinPickPunch)
	}
	if *joinPickOrch {
		return pickOrchOnce(cfg, *joinPickPunch)
	}
	auto := cfg.Discovery == "auto"
	base := cfg // the config as written (no gateway yet): every re-selection starts from it
	currentID := ""
	if auto {
		var ok bool
		if cfg, currentID, ok = pickGateway(base, nil); !ok {
			return 1
		}
	}
	if cfg.Lend, err = lendlimits.Open(func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }); err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		return 2
	}
	base.Lend = cfg.Lend
	stop := make(chan struct{}) // closed by SIGINT/SIGTERM: the process is ending, not switching gateways
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()
	for {
		n, err := node.NewNode(cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "init error:", err)
			return 2
		}
		if jsonLogsWanted(*logJSON) {
			node.JobLogJSON, node.JobLogPeerID = true, n.Ident.PeerID // PRC-E-11: structured job log fields
		}
		if *caps {
			b, _ := json.MarshalIndent(n.Capabilities(), "", " ")
			fmt.Println(string(b))
			n.Shutdown()
			return 0
		}
		switched := make(chan struct{})
		runDone := make(chan struct{})
		if auto && !*once {
			// Re-check the discovery directories every reselectEvery; a clearly better open gateway (or the loss of the
			// current one) drains this node gracefully and joins the better one. Same hysteresis as the first choice.
			// cur and curCfg are the gateway in use and its config, so a renewed certificate pin on the same gateway
			// is seen as a change (ADR-037 P4).
			go func(cur string, curCfg node.Config) {
				t := time.NewTicker(reselectEvery)
				defer t.Stop()
				for {
					select {
					case <-runDone:
						return
					case <-stop:
						return
					case <-t.C:
						ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
						_, pick, changed, rerr := node.ReselectAuto(ctx, curCfg, cur, time.Now, nil, false)
						cancel()
						if rerr == nil && changed {
							fmt.Fprintf(os.Stderr, "discovery: switching to gateway %s (%.0f ms)\n", pick.GatewayID, pick.MedianMS)
							close(switched)
							n.Shutdown()
							return
						}
					}
				}
			}(currentID, cfg)
		}
		go func() {
			select {
			case <-stop:
				n.Shutdown()
			case <-runDone:
			}
		}()
		code := n.Run(*once)
		close(runDone)
		n.Shutdown() // stops the workspace toolkit and removes its folder; idempotent
		n.Exec.FlushUse()
		select {
		case <-switched:
			var ok bool // the watcher already applied the hysteresis rule
			if cfg, currentID, ok = pickGateway(base, stop); !ok {
				return 0
			}
			continue
		default:
			return code
		}
	}
}

// reselectEvery is how often an auto-mode node looks at the discovery directories again.
const reselectEvery = 15 * time.Minute

// pickGateway returns base with the best open gateway filled in, retrying with a growing pause until one qualifies, and that
// gateway's advert id.
func pickGateway(base node.Config, stop <-chan struct{}) (node.Config, string, bool) {
	wait := 5 * time.Second
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		c2, pick, _, rerr := node.ReselectAuto(ctx, base, "", time.Now, nil, false)
		cancel()
		if rerr == nil {
			fmt.Fprintf(os.Stderr, "discovery: joining gateway %s (%.0f ms, region %q) without a token; this node will be public trust there\n", pick.GatewayID, pick.MedianMS, pick.Region)
			return c2, pick.GatewayID, true
		}
		fmt.Fprintf(os.Stderr, "discovery: %v; retrying in %s\n", rerr, wait)
		select { // a SIGINT/SIGTERM during the pause ends the process
		case <-stop:
			return base, "", false
		case <-time.After(wait):
		}
		if wait < 5*time.Minute {
			wait *= 2
		}
	}
}

// pickOrchOnce is --join-pick-orch (ADR-039 M5): one Dev-Orchestrator pick, printed like pickOnce plus a role line.
// A hub behind NAT is printed with its relays and rendezvous (ADR-039 follow-up, 2026-12-07); one reached by hole
// punching only is skipped unless allowPunch (--join-pick-punch: the setup has STUN servers), as in pickOnce.
// Returns the exit code (0 picked, 1 nothing qualifies, 2 config not auto / no opt-in).
// Security: only verified, probed, account-verified hubs with an open place (DiscoverOrchestrators, CWE-345, NIST
// IA-2); every printed value re-checked against its exact pattern (CWE-93).
func pickOrchOnce(cfg node.Config, allowPunch bool) int {
	if cfg.Discovery != "auto" || cfg.HelpDevOrchestrators != node.HelpDevAuto {
		fmt.Fprintln(os.Stderr, `--join-pick-orch needs "discovery": "auto", "discovery_directories" and "help_dev_orchestrators": "auto" in the config`)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for i := 0; i < 8; i++ {
		got, pick, err := node.PickOrchestrator(ctx, cfg, time.Now, nil, false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "discovery: %v\n", err)
			return 1
		}
		if !allowPunch && node.PunchOnly(got, pick) {
			cfg.DiscoveryDenylist = append(cfg.DiscoveryDenylist, pick.GatewayID)
			continue
		}
		lines, err := node.JoinPickOrchLines(got, pick)
		if err != nil {
			fmt.Fprintf(os.Stderr, "discovery: %v\n", err)
			return 1
		}
		fmt.Print(lines)
		return 0
	}
	fmt.Fprintln(os.Stderr, "discovery: only Dev-Orchestrators reached by hole punching qualified; they need STUN servers (setup --stun public or --stun-servers)")
	return 1
}

// pickOnce is --join-pick: one discovery round with the auto-mode rule, printed as key=value lines for the volunteer
// setup. allowPunch also allows a gateway reached by hole punching only (--join-pick-punch). Returns the exit code
// (0 picked, 1 nothing qualifies, 2 config not auto).
// Security: ResolveAuto keeps only verified, probed, open gateways (CWE-345); each value is re-checked here against a
// strict pattern before printing so no line break or shell text can reach the caller's parser (CWE-93, CWE-20).
func pickOnce(cfg node.Config, allowPunch bool) int {
	if cfg.Discovery != "auto" {
		fmt.Fprintln(os.Stderr, `--join-pick needs "discovery": "auto" and "discovery_directories" in the config`)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// A gateway reached by hole punching only (a rendezvous-only advert, 2026-12-07) needs STUN servers on the volunteer
	// setup's relay sidecar: unless the setup says it has them (allowPunch), skip it (denylist for this pick only) and
	// take the next best, at most 8 times.
	for i := 0; i < 8; i++ {
		got, pick, err := node.ResolveAuto(ctx, cfg, time.Now, nil, false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "discovery: %v\n", err)
			return 1
		}
		if !allowPunch && node.PunchOnly(got, pick) {
			cfg.DiscoveryDenylist = append(cfg.DiscoveryDenylist, pick.GatewayID)
			continue
		}
		lines, err := node.JoinPickLines(got, pick)
		if err != nil {
			fmt.Fprintf(os.Stderr, "discovery: %v\n", err)
			return 1
		}
		fmt.Print(lines)
		return 0
	}
	fmt.Fprintln(os.Stderr, "discovery: only gateways reached by hole punching qualified; they need STUN servers (setup --stun public or --stun-servers)")
	return 1
}

// contributorProof prints the PRC-B-31 bind proof. SECURITY: the key file must already exist (a typo must not create
// a new identity and bind that); the same file checks as a node start apply (keyfile*.go).
func contributorProof(file, gatewayID, challenge string) int {
	if _, err := os.Lstat(file); err != nil {
		fmt.Fprintln(os.Stderr, "contributor proof: the identity key file does not exist")
		return 2
	}
	id, err := node.LoadOrCreateIdentity(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	p, err := node.MakeContributorProof(id, gatewayID, challenge)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contributor proof:", err)
		return 2
	}
	b, _ := json.MarshalIndent(p, "", " ")
	fmt.Println(string(b))
	return 0
}

// contributorRun is --contributor (node.ContributorAction): token from stdin, one JSON object on stdout.
func contributorRun(cfg node.Config, action, peer string) int {
	tok, err := node.ReadContributorToken(os.Stdin) // SECURITY: never argv or env (CWE-214, CWE-526)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contributor:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := node.ContributorAction(ctx, cfg, tok, action, peer)
	if err != nil {
		var ce *node.ContributorError
		res := map[string]any{"ok": false, "message": err.Error()}
		if errors.As(err, &ce) {
			res["status"], res["code"] = ce.Status, ce.Code
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return 1
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}
