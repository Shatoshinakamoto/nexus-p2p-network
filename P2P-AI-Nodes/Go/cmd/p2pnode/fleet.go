package main

// fleet.go -- `p2pnode --fleet-op ACTION`: this node as a signer of its owner's fleet log (SHP-N1;
// docs/commands/p2pnode-fleet.md, docs/features/fleet-membership-log.md).
//
//	key       print this node's public key (what another member adds)
//	show      verify a log (file, gateway or both) and print its ops and state; signs nothing, writes nothing
//	devices   print the devices and labels of --fleet-log as this machine verified them; no network, no key
//	sync      one round with the gateway: its removals first, then the rest, into --fleet-log; then send the gateway
//	          the ops it lacks (removals first); signs nothing
//	keep      sync again every --fleet-interval until stopped (the unattended keeper; needs a pinned fleet)
//	serve     answer the two fleet log calls from --fleet-log on a loopback address, for another of your machines
//	          that reaches it over a reach port forward (no gateway takes part)
//	dispatch  ask the gateway which of my machines fits a job best (SHP-N6, dispatch.go); starts nothing
//	genesis | add | remove | label   show one op, ask, sign it with the identity key, store and send it
//
// Without --config it works offline: the key is --fleet-key, the log is --fleet-log, and the signed op is printed as
// {"ops":[...]} for POST /v1/fleet/log. With --config node.json the key, TLS, proxy and reach settings are the node's,
// and the log is fetched, verified here, and the op posted. --fleet-log then is this device's own copy, merged first,
// so a gateway that hides removals or offers another fleet is caught.
//
// The log file is this machine's own copy (internal/fleet/keeper.go): every op verified before it is stored, only
// ever added to (no rollback), written under a file lock, and one fleet per file. Audit lines ("fleet audit: ...",
// fixed words, ids and counts) go to stderr.
//
// Security: the person sees the exact signed text and must answer "yes" on standard input (or pass --fleet-yes in a
// script they wrote); the prompt goes to stderr, only JSON of public values to stdout (CWE-532); the API key never
// comes from argv (CWE-214); the identity key file must already exist (a typo never makes a new device).
// Exit codes: 0 done, 1 refused, unreachable or not confirmed, 2 bad arguments, key, config or log.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// fleetFlags are the --fleet-* arguments.
type fleetFlags struct {
	op, key, device, label, log, id, gateway, apiKeyFile, listen string
	interval                                                     time.Duration
	yes                                                          bool
	dispatchFlags
	// rounds stops `keep` after that many rounds; 0 (always, outside tests) means until the process is stopped.
	rounds int
}

// Bounds of --fleet-interval: often enough that a removal arrives soon, never a busy loop against the gateway.
const (
	fleetMinInterval = 30 * time.Second
	fleetMaxInterval = 24 * time.Hour
)

// register adds the flags to fs.
func (a *fleetFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&a.op, "fleet-op", "", "fleet membership log: key, show, devices, sync, keep, serve, dispatch, genesis, add, remove or label")
	fs.StringVar(&a.key, "fleet-key", "", "with --fleet-op and no --config: this node's existing identity key file")
	fs.StringVar(&a.device, "fleet-device", "", "with --fleet-op add, remove or label: the device's public key (64 hex, from --fleet-op key there)")
	fs.StringVar(&a.label, "fleet-label", "", "with --fleet-op genesis, add or label: "+strings.Join(fleet.Labels, ", ")+", or empty for none")
	fs.StringVar(&a.log, "fleet-log", "", "this device's own copy of the fleet log (JSON file); created or updated by every action but key and show")
	fs.StringVar(&a.id, "fleet-id", "", "the fleet id (64 hex) the log must have")
	fs.StringVar(&a.gateway, "fleet-gateway", "", "with --config: the gateway's API address https://host[:port] when gateway_url is its node port")
	fs.StringVar(&a.apiKeyFile, "fleet-api-key-file", "", "with --config: owner-only file with the gateway API key (default: environment "+node.FleetAPIKeyEnv+")")
	fs.DurationVar(&a.interval, "fleet-interval", 0, "with --fleet-op keep: time between sync rounds, 30s to 24h (default 5m)")
	fs.StringVar(&a.listen, "fleet-listen", "", "with --fleet-op serve: loopback address to answer on, for example 127.0.0.1:7946")
	fs.StringVar(&a.model, "fleet-model", "", "with --fleet-op dispatch: the model the job needs")
	fs.IntVar(&a.vramGB, "fleet-min-vram-gb", 0, "with --fleet-op dispatch: only machines that report at least this much GPU memory")
	fs.BoolVar(&a.json, "json", false, "with --fleet-op dispatch: print JSON instead of a table")
	fs.BoolVar(&a.yes, "fleet-yes", false, "sign without asking (for scripts); the op is still printed on stderr")
}

// fleetRun runs one --fleet-op action and returns the exit code. keep and serve end on SIGINT or SIGTERM.
func fleetRun(a fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fleetRunCtx(ctx, a, configPath, stdin, stdout, stderr)
}

// lockedWriter lets the audit lines of concurrent requests (serve) share one writer.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// fleetRunCtx is fleetRun with the context that ends keep and serve.
func fleetRunCtx(parent context.Context, a fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	stderr = &lockedWriter{w: stderr}
	bad := func(err error) int { fmt.Fprintln(stderr, "fleet:", err); return 2 }
	emit := func(v any) {
		b, _ := json.MarshalIndent(v, "", " ")
		fmt.Fprintln(stdout, string(b))
	}
	// SECURITY: audit lines are built from fixed words, ids and counts (internal/node/fleet_keep.go), never from
	// the carrier's text (CWE-117).
	audit := func(line string) { fmt.Fprintln(stderr, line) }
	signs := false
	switch a.op {
	case node.KindGenesis, fleet.KindAdd, fleet.KindRemove, fleet.KindLabel:
		signs = true
	case "devices":
		// SECURITY: CWE-20; the filter is allow-listed like the labels themselves.
		if a.device != "" || !fleet.ValidLabel(a.label) {
			return bad(errors.New("devices takes no --fleet-device; --fleet-label must be one of " + strings.Join(fleet.Labels, ", ")))
		}
	case "key", "show", "sync", "keep", "serve":
		if a.device != "" || a.label != "" {
			return bad(errors.New("--fleet-device and --fleet-label go with an action that signs (or --fleet-label with devices)"))
		}
	case "dispatch": // its arguments are checked below
	default:
		return bad(errors.New("--fleet-op must be key, show, devices, sync, keep, serve, dispatch, genesis, add, remove or label"))
	}
	online := configPath != ""
	if err := a.checkDispatch(online); err != nil {
		return bad(err)
	}
	switch {
	case online && a.key != "":
		return bad(errors.New("with --config the key is identity_key_file: drop --fleet-key"))
	case (a.interval != 0) != (a.op == "keep" && a.interval != 0), (a.listen != "") != (a.op == "serve"):
		return bad(errors.New("--fleet-interval goes with keep, --fleet-listen with serve (which needs it)"))
	case a.op == "serve" && (online || a.gateway != "" || a.log == "" || a.key != ""):
		return bad(errors.New("serve needs --fleet-log and --fleet-listen, and takes no --config, --fleet-key or --fleet-gateway"))
	case a.op == "devices" && (online || a.log == "" || a.key != "" || a.gateway != "" || a.apiKeyFile != ""):
		return bad(errors.New("devices reads --fleet-log only: give it, and no --config, key or gateway arguments"))
	case !online && a.op != "serve" && (a.gateway != "" || a.apiKeyFile != ""):
		return bad(errors.New("--fleet-gateway and --fleet-api-key-file need --config"))
	case (a.op == "sync" || a.op == "keep") && (!online || a.log == ""):
		return bad(errors.New(a.op + " needs --config and --fleet-log"))
	case !online && a.op != "key" && a.log == "":
		return bad(errors.New("give --fleet-log (offline) or --config (talk to the gateway)"))
	}
	var cfg node.Config
	if online {
		var err error
		if cfg, err = node.LoadConfig(configPath); err != nil {
			return bad(err)
		}
		a.key = cfg.IdentityKeyFile
	}
	var id *node.Identity
	if signs || a.op == "key" || a.op == "dispatch" {
		// SECURITY: an existing key only (as --contributor-proof), read with the node's own file checks.
		if _, err := os.Lstat(a.key); err != nil {
			return bad(errors.New("the identity key file does not exist (--fleet-key, or identity_key_file in the config)"))
		}
		var err error
		if id, err = node.LoadOrCreateIdentity(a.key); err != nil {
			return bad(err)
		}
	}
	if a.op == "key" {
		// public_key_base64 is the form p2preach's --dial-allow files use.
		emit(map[string]any{"public_key_hex": hex.EncodeToString(id.Pub), "public_key_base64": base64.StdEncoding.EncodeToString(id.Pub), "device_id": id.PeerID})
		return 0
	}

	// 1. This device's own copy, verified. Only actions that may create the file accept a missing one. show only
	// reads, so it takes any readable file; every action that may write goes through the keeper (owner-only file,
	// file lock, add-only).
	now := time.Now()
	l := fleet.New()
	var keeper *fleet.Keeper
	if a.log != "" {
		var err error
		if keeper, err = fleet.NewKeeper(a.log, a.id); err != nil {
			return bad(err)
		}
		if _, serr := os.Lstat(a.log); errors.Is(serr, os.ErrNotExist) {
			if !online && a.op != node.KindGenesis && a.op != "serve" {
				return bad(errors.New("the --fleet-log file does not exist"))
			}
		} else if a.op == "show" {
			if l, err = fleet.LoadFile(a.log, now); err != nil {
				return bad(err)
			}
		} else if l, err = keeper.Load(now); err != nil {
			return bad(err)
		}
	}
	pinned := a.id != "" || l.Len() > 0
	if err := node.CheckFleetID(l, a.id); err != nil {
		return bad(err)
	}
	switch a.op {
	case "devices":
		return fleetDevices(l, a.label, emit)
	case "serve":
		return fleetServe(parent, a, keeper, emit, audit, bad)
	}

	// 2. The gateway's copy, verified here and merged.
	var carrier *node.FleetCarrier
	remote := fleet.New()
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	refused := func(err error, extra map[string]any) int {
		res := map[string]any{"ok": false, "action": a.op, "message": err.Error()}
		var ce *node.ContributorError
		if errors.As(err, &ce) {
			res["status"], res["code"] = ce.Status, ce.Code
		}
		for k, v := range extra {
			res[k] = v
		}
		emit(res)
		return 1
	}
	if online {
		apiKey, err := node.ReadFleetAPIKey(a.apiKeyFile)
		if err != nil {
			return bad(err)
		}
		if carrier, err = node.NewFleetCarrier(cfg, a.gateway, apiKey); err != nil {
			return bad(err)
		}
		if a.op == "sync" || a.op == "keep" {
			return fleetKeep(parent, a, keeper, carrier, pinned, emit, audit, stdout, stderr, bad)
		}
		if a.op == "dispatch" {
			return fleetDispatch(ctx, a, id, l, carrier, emit, stdout, refused)
		}
		if remote, err = carrier.Fetch(ctx, now); err != nil {
			return refused(err, nil)
		}
		// SECURITY: the pin is checked on the gateway's log as well; Absorb refuses a different genesis (CWE-345).
		if err = node.CheckFleetID(remote, a.id); err == nil {
			err = l.Absorb(remote.Ops(), now)
		}
		if err != nil {
			return refused(fmt.Errorf("the gateway's log was refused: %w", err), nil)
		}
	}
	if a.op == "show" {
		emit(map[string]any{"ok": true, "fleet_id": l.ID(), "state": l.State(), "ops": l.Ops()})
		return 0
	}

	// 3. Show, ask, sign.
	var op fleet.Op
	if signs {
		var err error
		op, err = node.PrepareFleetOp(id, l, node.FleetRequest{Action: a.op, Device: a.device, Label: a.label, FleetID: a.id}, now)
		if err != nil {
			return bad(err)
		}
		fmt.Fprint(stderr, node.DescribeFleetOp(op, l, pinned))
		if !a.yes {
			fmt.Fprint(stderr, `Type "yes" to sign: `)
			line, _ := bufio.NewReader(io.LimitReader(stdin, 64)).ReadString('\n')
			if strings.TrimSpace(line) != "yes" { // SECURITY: anything else, or no input, signs nothing (CWE-636)
				fmt.Fprintln(stderr, "\nfleet: not signed")
				return 1
			}
		}
		// Asking may take a while: the op keeps the time that was shown, and Sign re-checks every rule.
		if op, err = node.SignFleetOp(id, l, op, time.Now()); err != nil {
			return bad(err)
		}
	}
	// 4. Keep it before sending it, so a remove survives a gateway that does not answer (run sync again later).
	// SECURITY: merged into the file under its lock, never written over it, so a second program that wrote the
	// file since step 1 loses nothing (CWE-362) and the file never loses an op (CWE-294).
	if keeper != nil && l.Len() > 0 {
		keeper.FirstUse = true // a person signed on this fleet a moment ago, or asked for it by --fleet-id
		merged, err := keeper.Update(time.Now(), func(disk *fleet.Log) error { return disk.Absorb(l.Ops(), time.Now()) })
		if err != nil {
			return bad(err)
		}
		l = merged
	}
	if !online {
		fmt.Fprintf(stderr, "fleet: signed; fleet id %s\n", l.ID())
		emit(map[string]any{"ops": []fleet.Op{op}})
		return 0
	}

	// 5. Send what the gateway lacks: the new op and any older op only this device had.
	res, err := carrier.Push(ctx, node.FleetMissing(l, remote))
	out := map[string]any{"ok": true, "action": a.op, "fleet_id": l.ID(), "state": l.State(),
		"accepted": res.Accepted, "duplicate": res.Duplicate, "rejected": res.Rejected}
	if signs {
		out["op"], out["result"] = op, res.Status[op.Hash()]
	}
	if err != nil {
		return refused(err, map[string]any{"op": out["op"]})
	}
	if signs && out["result"] != fleet.Accepted && out["result"] != fleet.Duplicate {
		return refused(fmt.Errorf("the gateway rejected the op: %s", out["result"]), map[string]any{"op": op})
	}
	emit(out)
	return 0
}

// fleetDevices prints the fleet as this machine verified it: live devices with labels (only label, when given),
// removed keys, and whether the fleet is locked. It reads the file only.
func fleetDevices(l *fleet.Log, label string, emit func(any)) int {
	st := l.State()
	list := make([]fleet.Member, 0, len(st.Members))
	for _, m := range st.Members {
		if label == "" || m.Label == label {
			list = append(list, m)
		}
	}
	removed := make([]map[string]string, 0, len(st.Removed))
	for _, d := range st.Removed {
		removed = append(removed, map[string]string{"device": d, "id": fleet.DeviceID(d)})
	}
	emit(map[string]any{"ok": true, "fleet_id": st.FleetID, "label": label, "devices": list, "removed": removed,
		"locked": st.Locked && st.FleetID != "", "head_seq": st.HeadSeq, "ops": st.Ops})
	return 0
}

// fleetKeep runs sync (one round) or keep (a round every --fleet-interval until ctx ends) against one carrier.
//
// Security: keep is unattended, so it never takes a first fleet on trust: it needs --fleet-id or a log file that
// already holds the fleet. sync is run by a person and may (trust on first use, as before); it says so.
func fleetKeep(ctx context.Context, a fleetFlags, keeper *fleet.Keeper, carrier *node.FleetCarrier, pinned bool,
	emit func(any), audit func(string), stdout, stderr io.Writer, bad func(error) int) int {
	every := a.interval
	if a.op == "keep" {
		if every == 0 {
			every = 5 * time.Minute
		}
		if every < fleetMinInterval || every > fleetMaxInterval {
			return bad(errors.New("--fleet-interval must be between 30s and 24h"))
		}
		if !pinned {
			return bad(errors.New("keep needs a pinned fleet: give --fleet-id, or run sync once by hand and compare the fleet id"))
		}
	} else if !pinned {
		keeper.FirstUse = true
		fmt.Fprintln(stderr, "fleet: NOT PINNED: this device takes the first fleet the gateway shows. Compare the fleet id with another of your devices, or give --fleet-id")
	}
	round := func() (map[string]any, int) {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		rep, err := node.FleetSync(rctx, keeper, carrier, time.Now(), audit)
		out := map[string]any{"ok": err == nil && rep.Refused == "", "action": a.op, "fleet_id": rep.FleetID, "pulled": rep.Pulled,
			"pushed": rep.Pushed, "push_rejected": rep.PushRejected, "carrier_behind": rep.Behind, "skipped": rep.Skipped,
			"removed_now": rep.Removed, "refused": rep.Refused, "members": len(rep.State.Members), "removed": len(rep.State.Removed),
			"locked": rep.State.Locked && rep.FleetID != ""}
		if rep.Removed == nil {
			out["removed_now"] = []string{}
		}
		if err != nil {
			out["message"] = err.Error()
			var ce *node.ContributorError
			if errors.As(err, &ce) {
				out["status"], out["code"] = ce.Status, ce.Code
			}
			return out, 1
		}
		if rep.Refused != "" {
			out["message"] = "the carrier's log was refused: " + rep.Refused
			return out, 1
		}
		return out, 0
	}
	if a.op == "sync" {
		out, code := round()
		if code == 0 {
			l, err := keeper.Load(time.Now())
			if err != nil {
				return bad(err)
			}
			out["state"] = l.State()
		}
		emit(out)
		return code
	}
	// keep: one compact JSON line per round on stdout; a failed round is reported and the next one still runs.
	for n := 1; ; n++ {
		out, _ := round()
		var line bytes.Buffer
		_ = json.NewEncoder(&line).Encode(out)
		_, _ = stdout.Write(line.Bytes())
		if a.rounds > 0 && n >= a.rounds {
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(every):
		}
	}
}

// fleetServe answers the fleet log calls from this machine's keeper on a loopback address until ctx ends.
//
// Security: loopback only (node.FleetPeerListen); callers need the shared token from the environment or an
// owner-only file, never argv; every op offered is verified before it is stored (internal/node/fleet_peer.go).
func fleetServe(ctx context.Context, a fleetFlags, keeper *fleet.Keeper, emit func(any), audit func(string), bad func(error) int) int {
	token, err := node.ReadFleetAPIKey(a.apiKeyFile)
	if err != nil {
		return bad(err)
	}
	peer, err := node.NewFleetPeer(keeper, token, audit)
	if err != nil {
		return bad(err)
	}
	ln, err := node.FleetPeerListen(a.listen)
	if err != nil {
		return bad(err)
	}
	srv := peer.Server()
	emit(map[string]any{"ok": true, "action": "serve", "listening": ln.Addr().String()})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		return 0
	case <-done:
		return 1
	}
}
