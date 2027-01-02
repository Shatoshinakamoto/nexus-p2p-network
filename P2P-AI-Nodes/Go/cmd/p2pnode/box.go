package main

// box.go -- `p2pnode --box-op ACTION`: claim a sandbox box on this machine or borrow one on another machine of the fleet
// (SHP-N8; docs/commands/p2pnode-box.md, docs/features/fleet-borrow-box.md).
//
//	claim    take a free box here (--box-rules); when all are taken, or without rules, borrow one from --box-to
//	run      run one command in a box, here or borrowed
//	release  give the box back
//	list     the boxes of this device, here and borrowed
//	lend     lend boxes to the devices listed in the rules until stopped (off by default)
//
// Inputs / trust boundaries: arguments, the rules file and the input file come from the person at this machine; everything
// from another machine is untrusted and judged in internal/fleetci. Outputs: JSON on stdout, words for a person on stderr.
//
// Security: nothing is lent without --box-accept on and rules that name the borrowers (CWE-1188); a box is borrowed only from
// a device named by key or id that is a live member of the fleet, never by a label (CWE-290); the gateway API key must not be
// in the environment of a lender (CWE-526); the identity key is read with the node's file checks (CWE-732). Exit codes: 0 done
// (run: the command passed), 1 refused or unreachable, 2 bad arguments, key, log or rules, 3 the command did not pass.
//
// Dependencies: Go standard library; internal/fleet, internal/fleetci, internal/fleetway, internal/hostapi, internal/node,
// internal/teleport.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetci"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetway"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/hostapi"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const boxPrefix = "box-"

// boxFlags are the --box-* arguments. set holds the names of the ones that were given, without the prefix.
type boxFlags struct {
	op, rules, accept, listen, dir, id, stdin string
	to, peers, argv                           stringList
	lease                                     int
	set                                       []string
	way                                       wayFlags
}

// boxArgs says for every action which arguments it takes; the ones before the "|" are needed.
var boxArgs = map[string]string{
	"lend":    "accept rules listen | dir",
	"claim":   "| rules to peer lease dir",
	"run":     "id arg | rules stdin peer dir",
	"release": "id | rules peer dir",
	"list":    "| rules to peer dir",
}

func (a *boxFlags) register(fs *flag.FlagSet) {
	str := func(p *string, name, usage string) { fs.StringVar(p, boxPrefix+name, "", usage) }
	str(&a.op, "op", "sandbox boxes of your fleet: claim, run, release, list or lend")
	str(&a.rules, "rules", "the file that says what a box of this machine may do and who may borrow one")
	str(&a.accept, "accept", "on or off (default off): lend starts only with on")
	str(&a.listen, "listen", "with lend: loopback address to answer on, for example 127.0.0.1:7960")
	str(&a.dir, "dir", "folder for the boxes (default: box next to --fleet-log)")
	str(&a.id, "id", "with run or release: the box id from claim (at least 8 characters)")
	str(&a.stdin, "stdin", "with run: a file the command gets as its standard input, at most 1 MiB")
	fs.Var(&a.to, boxPrefix+"to", "with claim or list: a machine to borrow from, by device key (64 hex) or device id (40 hex); can be repeated, tried in order")
	fs.Var(&a.peers, boxPrefix+"peer", "loopback address of a `p2preach forward` that ends at the other machine's lend; with several --box-to: DEVICE_ID=ADDRESS, repeated")
	fs.Var(&a.argv, boxPrefix+"arg", "with run: the program, then each argument, as one --box-arg each")
	fs.IntVar(&a.lease, boxPrefix+"lease", 0, "with claim: seconds the box is wanted for (default: as long as the rules allow)")
}

// given notes which --box-* arguments were on the command line. Call it after fs.Parse.
func (a *boxFlags) given(fs *flag.FlagSet) bool {
	fs.Visit(func(f *flag.Flag) {
		if n, ok := strings.CutPrefix(f.Name, boxPrefix); ok {
			a.set = append(a.set, n)
		}
	})
	return len(a.set) > 0
}

// validate holds the arguments to boxArgs and to their own rules.
func (a *boxFlags) validate(f fleetFlags) error {
	spec, ok := boxArgs[a.op]
	if !ok {
		return errors.New("--box-op must be claim, run, release, list or lend")
	}
	needed, more, _ := strings.Cut(spec, "|")
	for _, n := range a.way.needs(needed) {
		if !slices.Contains(a.set, n) {
			return fmt.Errorf("%s needs --box-%s", a.op, n)
		}
	}
	for _, n := range a.set {
		if n != "op" && !slices.Contains(strings.Fields(needed+more), n) {
			return fmt.Errorf("%s takes no --box-%s", a.op, n)
		}
	}
	if err := a.way.check(a.op == "lend" || a.op == "run" || a.op == "release" || len(a.to) > 0); err != nil {
		return err
	}
	switch {
	case f != fleetFlags{key: f.key, log: f.log, id: f.id}:
		return errors.New("--box-op takes --fleet-key, --fleet-log and --fleet-id")
	case f.log == "":
		return errors.New("--box-op needs --fleet-log, this machine's copy of the fleet log (p2pnode --fleet-op sync)")
	case a.op == "claim" && a.rules == "" && len(a.to) == 0:
		return errors.New("claim needs --box-rules (a box of this machine), --box-to (a box of another one), or both")
	case len(a.peers) > 0 && len(a.to) == 0 && (a.op == "claim" || a.op == "list"):
		return errors.New("--box-peer leads to a machine: name it with --box-to")
	case a.lease < 0:
		return errors.New("--box-lease is a number of seconds")
	case a.id != "" && (len(a.id) < 8 || len(a.id) > 32 || strings.Trim(a.id, "0123456789abcdef") != ""):
		return errors.New("--box-id is 8 to 32 characters of a box id")
	// SECURITY: CWE-1188; two decisions, not one: the action and the switch.
	case a.op == "lend" && a.accept != "on" && a.accept != "off":
		return errors.New("--box-accept must be on or off")
	case a.op == "lend" && a.accept == "off":
		return errors.New("this machine lends no box: --box-accept is off")
	case a.op == "lend" && os.Getenv(node.FleetAPIKeyEnv) != "":
		return errors.New("take " + node.FleetAPIKeyEnv + " out of the environment first: a borrower's command could read it from a program of this account")
	}
	return nil
}

// borrowed is what a machine remembers of a box it borrowed.
type borrowed struct {
	Box    fleetci.Box `json:"box"`
	Lender string      `json:"lender"` // device key, 64 hex
}

// boxCall is one run of --box-op.
type boxCall struct {
	boxFlags
	log    string
	ident  *node.Identity
	self   string
	keeper *fleet.Keeper
	local  *fleetci.Boxes // nil without --box-rules
	out    io.Writer
	err    io.Writer
}

func boxRun(a boxFlags, f fleetFlags, configPath string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return boxRunCtx(ctx, a, f, configPath, stdout, stderr)
}

func boxRunCtx(ctx context.Context, a boxFlags, f fleetFlags, configPath string, stdout, stderr io.Writer) int {
	stderr = &lockedWriter{w: stderr}
	bad := func(err error) int { fmt.Fprintln(stderr, "box:", err); return 2 }
	if err := a.validate(f); err != nil {
		return bad(err)
	}
	if (configPath != "") == (f.key != "") {
		return bad(errors.New("give either --config (its identity_key_file is used) or --fleet-key"))
	}
	c := &boxCall{boxFlags: a, log: f.log, out: &lockedWriter{w: stdout}, err: stderr}
	if configPath != "" {
		cfg, err := node.LoadConfig(configPath)
		if err != nil {
			return bad(err)
		}
		f.key = cfg.IdentityKeyFile
	}
	// SECURITY: an existing key only, read with the node's own file checks (CWE-732, CWE-59).
	if _, err := os.Lstat(f.key); err != nil {
		return bad(errors.New("the identity key file does not exist (--fleet-key, or identity_key_file in the config)"))
	}
	var err error
	if c.ident, err = node.LoadOrCreateIdentity(f.key); err != nil {
		return bad(err)
	}
	c.self = hex.EncodeToString(c.ident.Pub)
	if _, err := os.Lstat(f.log); err != nil {
		return bad(errors.New("the --fleet-log file does not exist: run p2pnode --fleet-op sync first"))
	}
	if c.keeper, err = fleet.NewKeeper(f.log, f.id); err != nil {
		return bad(err)
	}
	if c.dir == "" {
		c.dir = filepath.Join(filepath.Dir(f.log), "box")
	}
	if c.dir, err = filepath.Abs(c.dir); err != nil {
		return bad(errors.New("--box-dir cannot be used"))
	}
	if c.rules != "" {
		rules, err := fleetci.LoadBoxRules(c.rules)
		if err != nil {
			return bad(err)
		}
		c.local = &fleetci.Boxes{Key: c.ident.Priv, Fleet: c.keeper, Rules: rules, Dir: c.dir, Now: time.Now, Audit: func(line string) {
			fmt.Fprintln(c.err, time.Now().UTC().Format(time.RFC3339), line)
		}}
		if err := c.local.Prepare(); err != nil {
			return bad(err)
		}
		// SECURITY: CWE-94; the host server of this account (--host-op serve) gives none of this to another machine.
		if err := hostapi.NoteRunner(c.log, hostapi.Runner{Checks: c.rules, Dir: c.dir, Programs: rules.Files()}); err != nil {
			return bad(err)
		}
	}
	code := 0
	switch a.op {
	case "lend":
		err = c.lend(ctx)
	case "claim":
		err = c.claim(ctx)
	case "run":
		code, err = c.runCommand(ctx)
	case "release":
		err = c.release(ctx)
	case "list":
		err = c.list(ctx)
	}
	if err != nil {
		c.say("%s", err)
		c.emit(map[string]any{"ok": false, "message": err.Error(), "word": teleport.Word(err)})
		return 1
	}
	return code
}

func (c *boxCall) emit(v map[string]any) {
	v["action"] = c.op
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Fprintln(c.out, string(b))
}

func (c *boxCall) say(format string, args ...any) { fmt.Fprintf(c.err, "box: "+format+"\n", args...) }

func (c *boxCall) lend(ctx context.Context) error {
	ln, err := c.way.listen(c.listen)
	if err != nil {
		return errors.New("--box-listen must be a free loopback address such as 127.0.0.1:7960")
	}
	end, err := c.way.offer(ctx, c.ident, c.keeper, c.log, fleetway.Box, ln, c.err)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer end()
	r := c.local.Rules
	c.say("this machine lends boxes to %d device(s); programs: %s", len(r.Borrowers), strings.Join(r.Programs, ", "))
	if r.Sandbox == fleetci.SandboxWrites {
		c.say("WARNING: \"sandbox\" is \"writes\". A borrower's command can read everything this account can read, also keys, and use the network")
	}
	c.emit(map[string]any{"listening": ln.Addr().String(), "programs": r.Programs, "borrowers": len(r.Borrowers), "sandbox": r.Sandbox, "slots": r.Slots})
	return c.local.Serve(ctx, ln)
}

// client makes the client for the device that name (key or id) stands for.
//
// Security: a key or an id of a live member only, never a label: any member can give any device any label.
func (c *boxCall) client(name string) (*fleetci.BoxClient, error) {
	l, err := c.keeper.Load(time.Now())
	if err != nil {
		return nil, err
	}
	name = strings.ToLower(name)
	members := l.State().Members
	i := slices.IndexFunc(members, func(m fleet.Member) bool { return m.ID == name || m.Device == name })
	if i < 0 || members[i].Device == c.self {
		return nil, errors.New("--box-to is another device of this fleet: a key (64 characters) or an id (40 characters) from p2pnode --fleet-op devices")
	}
	m := members[i]
	addr := ""
	for _, p := range c.peers {
		who, a, named := strings.Cut(p, "=")
		switch {
		case !named && (len(c.to) < 2):
			addr = p
		case named && (strings.EqualFold(who, m.ID) || strings.EqualFold(who, m.Device)):
			addr = a
		}
	}
	if addr == "" && !c.way.on() {
		return nil, errors.New("no --box-peer leads to device " + m.ID[:12])
	}
	var dial func(context.Context) (net.Conn, error)
	if dial, err = c.way.dialer(c.ident, m.Device, fleetway.Box, addr, "--box-peer"); err != nil {
		return nil, err
	}
	return &fleetci.BoxClient{Key: c.ident.Priv, Lender: m.Device, Dial: dial}, nil
}

// claim takes a box here, and only when there is none asks the machines of --box-to in order.
func (c *boxCall) claim(ctx context.Context) error {
	var full error
	if c.local != nil {
		b, err := c.local.Claim(c.self, c.lease)
		switch {
		case err == nil:
			c.say("box %s of this machine is yours until %s", b.ID[:8], b.Expires)
			c.emit(map[string]any{"box": b.ID, "on": "here", "expires": b.Expires})
			return nil
		case teleport.Word(err) != fleetci.RefusedFull || len(c.to) == 0:
			return err
		}
		full = err
		c.say("no free box on this machine; asking the machine(s) of --box-to")
	}
	var last error = full
	for _, name := range c.to {
		cl, err := c.client(name)
		if err == nil {
			var b fleetci.Box
			if b, err = cl.Claim(ctx, c.lease); err == nil {
				data, _ := json.Marshal(borrowed{Box: b, Lender: cl.Lender})
				if err := errors.Join(os.MkdirAll(c.borrowedDir(), 0o700), os.WriteFile(filepath.Join(c.borrowedDir(), b.ID+".json"), data, 0o600)); err != nil {
					_ = cl.Release(ctx, b.ID) // a box nobody remembers is given back
					return errors.New("the borrowed box cannot be noted in --box-dir")
				}
				id := fleet.DeviceID(cl.Lender)
				c.say("box %s borrowed from device %s until %s", b.ID[:8], id[:12], b.Expires)
				c.emit(map[string]any{"box": b.ID, "on": id, "expires": b.Expires})
				return nil
			}
		}
		last = err
		c.say("no box from %s: %s", name[:min(12, len(name))], err)
	}
	return last
}

func (c *boxCall) borrowedDir() string { return filepath.Join(c.dir, "borrowed") }

// notes are the boxes this machine borrowed and that are not over.
func (c *boxCall) notes() (out []borrowed) {
	entries, _ := os.ReadDir(c.borrowedDir())
	for _, e := range entries {
		path := filepath.Join(c.borrowedDir(), e.Name())
		data, err := os.ReadFile(path)
		var n borrowed
		if err != nil || json.Unmarshal(data, &n) != nil || n.Box.ID+".json" != e.Name() || len(n.Lender) != 64 {
			continue
		}
		if t, err := time.Parse(time.RFC3339, n.Box.Expires); err != nil || time.Now().After(t) {
			_ = os.Remove(path)
			continue
		}
		out = append(out, n)
	}
	return out
}

// find says where the box of --box-id is: here (lender == "") or on the machine that lent it.
func (c *boxCall) find() (id, lender string, err error) {
	var found [][2]string
	if c.local != nil {
		mine, err := c.local.List(c.self)
		if err != nil {
			return "", "", err
		}
		for _, b := range mine {
			found = append(found, [2]string{b.ID, ""})
		}
	}
	for _, n := range c.notes() {
		found = append(found, [2]string{n.Box.ID, n.Lender})
	}
	found = slices.DeleteFunc(found, func(f [2]string) bool { return !strings.HasPrefix(f[0], c.boxFlags.id) })
	if len(found) != 1 {
		return "", "", &teleport.Refusal{Word: fleetci.RefusedNoBox, Detail: "no box, or several, with an id like that (a box of this machine needs --box-rules)"}
	}
	return found[0][0], found[0][1], nil
}

func (c *boxCall) runCommand(ctx context.Context) (int, error) {
	var input []byte
	if c.stdin != "" {
		f, err := os.Open(c.stdin)
		if err != nil {
			return 0, errors.New("--box-stdin cannot be read")
		}
		defer f.Close()
		if input, err = io.ReadAll(io.LimitReader(f, 1<<20+1)); err != nil || len(input) > 1<<20 {
			return 0, errors.New("--box-stdin cannot be read or is larger than 1 MiB")
		}
	}
	id, lender, err := c.find()
	if err != nil {
		return 0, err
	}
	var r *fleetci.BoxResult
	if lender == "" {
		r, err = c.local.Run(ctx, c.self, id, c.argv, input)
	} else {
		var cl *fleetci.BoxClient
		c.to = stringList{lender}
		if cl, err = c.client(lender); err == nil {
			r, err = cl.Run(ctx, id, c.argv, input)
		}
	}
	if err != nil {
		return 0, err
	}
	c.say("%s, exit code %d, %d bytes of output", r.State, r.Exit, r.Bytes)
	c.emit(map[string]any{"box": id, "state": r.State, "exit_code": r.Exit, "output_bytes": r.Bytes, "output": r.Output})
	if r.State != fleetci.StatePassed {
		return exitNotPassed, nil
	}
	return 0, nil
}

func (c *boxCall) release(ctx context.Context) error {
	id, lender, err := c.find()
	if err != nil {
		return err
	}
	if lender == "" {
		err = c.local.Release(c.self, id)
	} else {
		var cl *fleetci.BoxClient
		c.to = stringList{lender}
		if cl, err = c.client(lender); err == nil {
			err = cl.Release(ctx, id)
		}
		// A box the lender does not have any more is released as well.
		if err == nil || teleport.Word(err) == fleetci.RefusedNoBox {
			err = os.Remove(filepath.Join(c.borrowedDir(), id+".json"))
		}
	}
	if err != nil {
		return err
	}
	c.say("box %s is released", id[:8])
	c.emit(map[string]any{"box": id})
	return nil
}

func (c *boxCall) list(ctx context.Context) error {
	boxes := []map[string]any{}
	add := func(id, on, expires string) {
		c.say("%s on %s until %s", id[:8], on, expires)
		boxes = append(boxes, map[string]any{"box": id, "on": on, "expires": expires})
	}
	if c.local != nil {
		mine, err := c.local.List(c.self)
		if err != nil {
			return err
		}
		for _, b := range mine {
			add(b.ID, "here", b.Expires)
		}
	}
	if len(c.to) == 0 {
		for _, n := range c.notes() {
			add(n.Box.ID, fleet.DeviceID(n.Lender), n.Box.Expires)
		}
	}
	for _, name := range c.to { // ask the machines themselves
		cl, err := c.client(name)
		if err != nil {
			return err
		}
		all, err := cl.List(ctx)
		if err != nil {
			return err
		}
		for _, b := range all {
			add(b.ID, fleet.DeviceID(cl.Lender), b.Expires)
		}
	}
	c.emit(map[string]any{"boxes": boxes})
	return nil
}
