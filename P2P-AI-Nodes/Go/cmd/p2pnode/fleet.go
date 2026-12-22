package main

// fleet.go -- `p2pnode --fleet-op ACTION`: this node as a signer of its owner's fleet log (SHP-N1;
// docs/commands/p2pnode-fleet.md, docs/features/fleet-membership-log.md).
//
//	key       print this node's public key (what another member adds)
//	show      verify a log (file, gateway or both) and print its ops and state; signs nothing, writes nothing
//	sync      merge the gateway's log into --fleet-log and send the gateway the ops it lacks; signs nothing
//	genesis | add | remove | label   show one op, ask, sign it with the identity key, store and send it
//
// Without --config it works offline: the key is --fleet-key, the log is --fleet-log, and the signed op is printed as
// {"ops":[...]} for POST /v1/fleet/log. With --config node.json the key, TLS, proxy and reach settings are the node's,
// and the log is fetched, verified here, and the op posted. --fleet-log then is this device's own copy, merged first,
// so a gateway that hides removals or offers another fleet is caught.
//
// Security: the person sees the exact signed text and must answer "yes" on standard input (or pass --fleet-yes in a
// script they wrote); the prompt goes to stderr, only JSON of public values to stdout (CWE-532); the API key never
// comes from argv (CWE-214); the identity key file must already exist (a typo never makes a new device).
// Exit codes: 0 done, 1 refused, unreachable or not confirmed, 2 bad arguments, key, config or log.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// fleetFlags are the --fleet-* arguments.
type fleetFlags struct {
	op, key, device, label, log, id, gateway, apiKeyFile string
	yes                                                  bool
}

// register adds the flags to fs.
func (a *fleetFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&a.op, "fleet-op", "", "fleet membership log: key, show, sync, genesis, add, remove or label")
	fs.StringVar(&a.key, "fleet-key", "", "with --fleet-op and no --config: this node's existing identity key file")
	fs.StringVar(&a.device, "fleet-device", "", "with --fleet-op add, remove or label: the device's public key (64 hex, from --fleet-op key there)")
	fs.StringVar(&a.label, "fleet-label", "", "with --fleet-op genesis, add or label: "+strings.Join(fleet.Labels, ", ")+", or empty for none")
	fs.StringVar(&a.log, "fleet-log", "", "this device's own copy of the fleet log (JSON file); created or updated by every action but key and show")
	fs.StringVar(&a.id, "fleet-id", "", "the fleet id (64 hex) the log must have")
	fs.StringVar(&a.gateway, "fleet-gateway", "", "with --config: the gateway's API address https://host[:port] when gateway_url is its node port")
	fs.StringVar(&a.apiKeyFile, "fleet-api-key-file", "", "with --config: owner-only file with the gateway API key (default: environment "+node.FleetAPIKeyEnv+")")
	fs.BoolVar(&a.yes, "fleet-yes", false, "sign without asking (for scripts); the op is still printed on stderr")
}

// fleetRun runs one --fleet-op action and returns the exit code.
func fleetRun(a fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	bad := func(err error) int { fmt.Fprintln(stderr, "fleet:", err); return 2 }
	emit := func(v any) {
		b, _ := json.MarshalIndent(v, "", " ")
		fmt.Fprintln(stdout, string(b))
	}
	signs := false
	switch a.op {
	case node.KindGenesis, fleet.KindAdd, fleet.KindRemove, fleet.KindLabel:
		signs = true
	case "key", "show", "sync":
		if a.device != "" || a.label != "" {
			return bad(errors.New("--fleet-device and --fleet-label go with an action that signs"))
		}
	default:
		return bad(errors.New("--fleet-op must be key, show, sync, genesis, add, remove or label"))
	}
	online := configPath != ""
	switch {
	case online && a.key != "":
		return bad(errors.New("with --config the key is identity_key_file: drop --fleet-key"))
	case !online && (a.gateway != "" || a.apiKeyFile != ""):
		return bad(errors.New("--fleet-gateway and --fleet-api-key-file need --config"))
	case a.op == "sync" && (!online || a.log == ""):
		return bad(errors.New("sync needs --config and --fleet-log"))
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
	if signs || a.op == "key" {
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

	// 1. This device's own copy, verified. Only actions that may create the file accept a missing one.
	now := time.Now()
	l := fleet.New()
	if a.log != "" {
		got, err := fleet.LoadFile(a.log, now)
		switch {
		case err == nil:
			l = got
		case errors.Is(err, os.ErrNotExist) && (online || a.op == node.KindGenesis):
		case errors.Is(err, os.ErrNotExist):
			return bad(errors.New("the --fleet-log file does not exist"))
		default:
			return bad(err)
		}
	}
	pinned := a.id != "" || l.Len() > 0
	if err := node.CheckFleetID(l, a.id); err != nil {
		return bad(err)
	}

	// 2. The gateway's copy, verified here and merged.
	var carrier *node.FleetCarrier
	remote := fleet.New()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
	if a.log != "" && l.Len() > 0 {
		if err := l.SaveFile(a.log); err != nil {
			return bad(err)
		}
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
