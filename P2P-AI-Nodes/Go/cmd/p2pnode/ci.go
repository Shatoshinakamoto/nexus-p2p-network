package main

// ci.go -- `p2pnode --ci-op ACTION`: my fleet as local CI runners (SHP-N14; docs/commands/p2pnode-ci.md,
// docs/features/fleet-ci-runners.md).
//
//	offer     run checks for the other devices of the fleet until stopped (off by default)
//	run       have a commit checked on another machine and wait for its signed result
//	list      the jobs on this machine and the ones it asked for, or this device's jobs on another machine
//	fetch     get the result of a job whose connection was cut
//	cancel    end a job: my own on another machine, or any on this machine
//	verify    check a result file against what this machine asked for
//
// Inputs / trust boundaries: arguments and the checks file come from the person at this machine; checkouts, results and
// everything from the network are untrusted and are judged in internal/fleetci and internal/teleport. The identity key and
// the fleet log are read with the same file rules as --fleet-op. Outputs: JSON of public values and of the redacted log on
// stdout, words for a person on stderr.
//
// Security: a machine runs nothing for others without --ci-accept on and a checks file its owner wrote (CWE-1188); the asker
// can name a check and never a command (CWE-78); a commit leaves only after the person saw where it goes and typed "yes" (or
// passed --ci-yes in a script they wrote); the gateway API key must not be in the environment of a machine that runs other
// people's code (CWE-526). Exit codes: 0 done (run, fetch, verify: the check passed), 1 refused, unreachable or not
// confirmed, 2 bad arguments, key, log or checks file, 3 there is a valid result and it is not "passed".

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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

const (
	ciPrefix = "ci-"
	ciBest   = "best" // --ci-to best: the first machine of the ranking that fits
	// exitNotPassed: the machine answered properly, and the answer is not "passed".
	exitNotPassed = 3
)

// ciFlags are the --ci-* arguments. set holds the names of the ones that were given, without the prefix.
type ciFlags struct {
	op, checks, accept, listen, dir, from, check, to, job, result string
	peers, namesOK                                                stringList
	maxMB                                                         int
	yes                                                           bool
	set                                                           []string
	way                                                           wayFlags
}

// ciArgs says for every action which arguments it takes; the ones before the "|" are needed.
var ciArgs = map[string]string{
	"offer":  "accept checks listen | dir",
	"run":    "from check to peer | dir name-ok max-mb result yes",
	"list":   "| dir to peer",
	"fetch":  "job peer | dir result",
	"cancel": "job | dir peer",
	"verify": "result | dir",
}

// register adds the flags to fs.
func (a *ciFlags) register(fs *flag.FlagSet) {
	str := func(p *string, name, usage string) { fs.StringVar(p, ciPrefix+name, "", usage) }
	str(&a.op, "op", "local CI on the machines of your fleet: offer, run, list, fetch, cancel or verify")
	str(&a.checks, "checks", "with offer: the file with the checks this machine runs for your other devices")
	str(&a.accept, "accept", "on or off (default off): offer starts only with on")
	str(&a.listen, "listen", "with offer: loopback address to answer on, for example 127.0.0.1:7950")
	str(&a.dir, "dir", "folder for jobs and results (default: ci next to --fleet-log)")
	str(&a.from, "from", "with run: the top folder of the checkout; the commit it is at is checked")
	str(&a.check, "check", "with run: the name of the check, from the other machine's checks file")
	str(&a.to, "to", "with run or list: the other machine's device key (64 hex) or device id (40 hex); with run also: best")
	str(&a.job, "job", "with fetch or cancel: the job id (at least 8 characters)")
	str(&a.result, "result", "with verify: the result file to check; with run or fetch: a new file for the signed result")
	fs.Var(&a.peers, ciPrefix+"peer", "loopback address of a `p2preach forward` that ends at the other machine's offer; with --ci-to best: DEVICE_ID=ADDRESS, repeated")
	fs.Var(&a.namesOK, ciPrefix+"name-ok", "with run: a file whose NAME looks like a secret but is not one; can be repeated")
	fs.IntVar(&a.maxMB, ciPrefix+"max-mb", teleport.DefaultMaxPack>>20, "with run: largest pack in MiB, 1 to 4096")
	fs.BoolVar(&a.yes, ciPrefix+"yes", false, "with run: do not ask (for scripts); what would be asked is still printed on stderr")
}

// given notes which --ci-* arguments were on the command line. Call it after fs.Parse.
func (a *ciFlags) given(fs *flag.FlagSet) bool {
	fs.Visit(func(f *flag.Flag) {
		if n, ok := strings.CutPrefix(f.Name, ciPrefix); ok {
			a.set = append(a.set, n)
		}
	})
	return len(a.set) > 0
}

// validate holds the arguments to ciArgs and to their own rules.
func (a *ciFlags) validate(f fleetFlags, configPath string) error {
	spec, ok := ciArgs[a.op]
	if !ok {
		return errors.New("--ci-op must be offer, run, list, fetch, cancel or verify")
	}
	needed, more, _ := strings.Cut(spec, "|")
	for _, n := range a.way.needs(needed) {
		if !slices.Contains(a.set, n) {
			return fmt.Errorf("%s needs --ci-%s", a.op, n)
		}
	}
	for _, n := range a.set {
		if n != "op" && !slices.Contains(strings.Fields(needed+more), n) {
			return fmt.Errorf("%s takes no --ci-%s", a.op, n)
		}
	}
	if err := a.way.check(a.op != "verify" && (a.op != "list" || a.to != "")); err != nil {
		return err
	}
	best := a.op == "run" && a.to == ciBest
	plain := fleetFlags{key: f.key, log: f.log, id: f.id}
	if best {
		plain.label, plain.gateway, plain.apiKeyFile, plain.model, plain.vramGB = f.label, f.gateway, f.apiKeyFile, f.model, f.vramGB
	}
	switch {
	case f != plain:
		return errors.New("--ci-op takes --fleet-key, --fleet-log and --fleet-id; with --ci-to best also --fleet-label, --fleet-model, --fleet-min-vram-gb, --fleet-gateway and --fleet-api-key-file")
	case f.log == "":
		return errors.New("--ci-op needs --fleet-log, this machine's copy of the fleet log (p2pnode --fleet-op sync)")
	case best && configPath == "":
		return errors.New("--ci-to best needs --config: the gateway makes the ranking")
	case a.maxMB < 1 || a.maxMB > teleport.MaxMaxPack>>20:
		return errors.New("--ci-max-mb must be between 1 and 4096")
	case a.job != "" && (len(a.job) < 8 || len(a.job) > 32 || strings.Trim(a.job, "0123456789abcdef") != ""):
		return errors.New("--ci-job is 8 to 32 characters of a job id")
	case a.op == "run" && !fleetci.ValidCheckName(a.check):
		return errors.New("--ci-check is the name of a check: a-z, 0-9, dot, dash and underscore")
	case a.op == "list" && (a.to == "") != (len(a.peers) == 0) && !(a.to != "" && a.way.on()):
		return errors.New("to list this device's jobs on another machine give --ci-to and --ci-peer")
	// SECURITY: CWE-1188; two decisions, not one: the action and the switch, so a copied command line does not open a runner.
	case a.op == "offer" && a.accept != "on" && a.accept != "off":
		return errors.New("--ci-accept must be on or off")
	case a.op == "offer" && a.accept == "off":
		return errors.New("this machine runs no checks for others: --ci-accept is off")
	case a.op == "offer" && os.Getenv(node.FleetAPIKeyEnv) != "":
		return errors.New("take " + node.FleetAPIKeyEnv + " out of the environment first: the code of a commit could read it from a program of this account")
	}
	return nil
}

// ciCall is one run of --ci-op.
type ciCall struct {
	ciFlags
	fleet  fleetFlags
	cfg    *node.Config // nil without --config
	id     *node.Identity
	self   string // this device's key, 64 hex
	keeper *fleet.Keeper
	in     io.Reader
	out    io.Writer
	err    io.Writer
}

// ciRun runs one action and returns the exit code. SIGINT and SIGTERM end it.
func ciRun(a ciFlags, f fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return ciRunCtx(ctx, a, f, configPath, stdin, stdout, stderr)
}

func ciRunCtx(ctx context.Context, a ciFlags, f fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	stderr = &lockedWriter{w: stderr}
	bad := func(err error) int { fmt.Fprintln(stderr, "ci:", err); return 2 }
	if err := a.validate(f, configPath); err != nil {
		return bad(err)
	}
	if (configPath != "") == (f.key != "") {
		return bad(errors.New("give either --config (its identity_key_file is used) or --fleet-key"))
	}
	c := &ciCall{ciFlags: a, fleet: f, in: stdin, out: &lockedWriter{w: stdout}, err: stderr}
	if configPath != "" {
		cfg, err := node.LoadConfig(configPath)
		if err != nil {
			return bad(err)
		}
		c.cfg, f.key = &cfg, cfg.IdentityKeyFile
	}
	// SECURITY: an existing key only, read with the node's own file checks (CWE-732, CWE-59).
	if _, err := os.Lstat(f.key); err != nil {
		return bad(errors.New("the identity key file does not exist (--fleet-key, or identity_key_file in the config)"))
	}
	var err error
	if c.id, err = node.LoadOrCreateIdentity(f.key); err != nil {
		return bad(err)
	}
	c.self = hex.EncodeToString(c.id.Pub)
	if _, err := os.Lstat(f.log); err != nil {
		return bad(errors.New("the --fleet-log file does not exist: run p2pnode --fleet-op sync first"))
	}
	if c.keeper, err = fleet.NewKeeper(f.log, f.id); err != nil {
		return bad(err)
	}
	if c.dir == "" {
		c.dir = filepath.Join(filepath.Dir(f.log), "ci")
	}
	if c.dir, err = filepath.Abs(c.dir); err != nil {
		return bad(errors.New("--ci-dir cannot be used"))
	}
	var r *fleetci.Result
	switch a.op {
	case "offer":
		conf, cerr := fleetci.LoadConfig(c.checks)
		if cerr != nil {
			return bad(cerr)
		}
		err = c.offer(ctx, conf)
	case "run":
		r, err = c.run(ctx)
	case "list":
		err = c.list(ctx)
	case "fetch":
		r, err = c.fetch(ctx)
	case "cancel":
		err = c.cancel(ctx)
	case "verify":
		r, err = c.verify()
	}
	if err != nil {
		return c.refused(err)
	}
	if r != nil && r.State != fleetci.StatePassed {
		return exitNotPassed
	}
	return 0
}

// emit prints one JSON object on stdout.
func (c *ciCall) emit(v map[string]any) {
	v["action"] = c.op
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Fprintln(c.out, string(b))
}

// say prints words for the person on stderr.
func (c *ciCall) say(format string, args ...any) { fmt.Fprintf(c.err, "ci: "+format+"\n", args...) }

// refused reports err and returns the exit code.
func (c *ciCall) refused(err error) int {
	res := map[string]any{"ok": false, "message": err.Error()}
	if !errors.Is(err, errNotConfirmed) {
		res["word"] = teleport.Word(err)
	}
	c.say("%s", err)
	var s *teleport.SecretsFound
	if errors.As(err, &s) {
		res["findings"] = s.Findings
		for _, f := range s.Findings {
			fmt.Fprintf(c.err, "  %s, line %d: %s\n", f.Path, f.Line, f.Kind)
		}
		c.say("a secret in a commit goes away only when the commit is rewritten; change the key as well. When only a file's name looks like a secret: --ci-name-ok PATH")
	}
	c.emit(res)
	return 1
}

// offer is offer.
func (c *ciCall) offer(ctx context.Context, conf *fleetci.Config) error {
	// The time in front of an audit line is this machine's (NIST AU-8); the line itself holds fixed words and short ids.
	audit := func(line string) { fmt.Fprintln(c.err, time.Now().UTC().Format(time.RFC3339), line) }
	r := &fleetci.Runner{Key: c.id.Priv, Fleet: c.keeper, Config: conf, Dir: filepath.Join(c.dir, "runner"), Now: time.Now, Audit: audit}
	if err := r.Prepare(); err != nil {
		return err
	}
	// SECURITY: CWE-94; the host server of this account (--host-op serve) gives none of this to another machine.
	if err := hostapi.NoteRunner(c.fleet.log, hostapi.Runner{Checks: c.checks, Dir: c.dir, Programs: conf.Programs()}); err != nil {
		return err
	}
	ln, err := c.way.listen(c.listen)
	if err != nil {
		return errors.New("--ci-listen must be a free loopback address such as 127.0.0.1:7950")
	}
	end, err := c.way.offer(ctx, c.id, c.keeper, c.fleet.log, fleetway.CI, ln, c.err)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer end()
	c.say("this machine runs these checks for the devices of its fleet: %s", strings.Join(conf.Names(), ", "))
	switch conf.Sandbox {
	case fleetci.SandboxNone:
		c.say("WARNING: \"sandbox\" is \"none\". The code of every commit that your devices send runs with all rights of this account: it can read your files and keys, change them and use the network")
	case fleetci.SandboxWrites:
		c.say("WARNING: \"sandbox\" is \"writes\". The code of a commit can change only its own folder, but it can read everything this account can read, also keys, and it can use the network")
	}
	c.emit(map[string]any{"listening": ln.Addr().String(), "checks": conf.Names(), "sandbox": conf.Sandbox})
	return r.Serve(ctx, ln)
}

// device finds the device a key or id names in the fleet log.
//
// Security: a key or an id only, never a label: any member can give any device any label.
func (c *ciCall) device(name string) (fleet.Member, error) {
	l, err := c.keeper.Load(time.Now())
	if err != nil {
		return fleet.Member{}, err
	}
	name = strings.ToLower(name)
	for _, m := range l.State().Members {
		if m.ID == name || m.Device == name {
			if m.Device == c.self {
				return m, errors.New("--ci-to is this machine itself")
			}
			return m, nil
		}
	}
	return fleet.Member{}, errors.New("--ci-to is no device of this fleet: use a key (64 characters) or an id (40 characters) from p2pnode --fleet-op devices, or best")
}

// client talks to the runner m through the port forward the person named for it, else over the relays of --relays-file. ok is
// false when there is neither.
func (c *ciCall) client(m fleet.Member) (cl *fleetci.Client, ok bool, err error) {
	addr := ""
	for _, p := range c.peers {
		dev, a, named := strings.Cut(p, "=")
		if !named && len(c.peers) == 1 && c.to != ciBest {
			addr = p
		} else if d := strings.ToLower(dev); named && (d == m.ID || d == m.Device) {
			addr = a
		} else if !named {
			return nil, false, errors.New("--ci-peer must be DEVICE_ID=127.0.0.1:PORT when there are several machines, or with --ci-to best")
		}
	}
	if addr == "" && !c.way.on() {
		return nil, false, nil
	}
	dial, err := c.way.dialer(c.id, m.Device, fleetway.CI, addr, "--ci-peer")
	if err != nil {
		return nil, false, err
	}
	return &fleetci.Client{Key: c.id.Priv, Runner: m.Device, Dial: dial, OnState: func(state string, ahead int) {
		if state == fleetci.StateQueued && ahead > 0 {
			c.say("queued, %d job(s) before this one", ahead)
		} else {
			c.say("%s", state)
		}
	}}, true, nil
}

// choose returns the machine for the job: the named one, or the first of the ranking that offers the check and has room.
func (c *ciCall) choose(ctx context.Context) (fleet.Member, *fleetci.Client, *fleetci.Offer, error) {
	look := func(m fleet.Member) (*fleetci.Client, *fleetci.Offer, error) {
		cl, ok, err := c.client(m)
		if err == nil && !ok {
			err = errors.New("no --ci-peer leads to it")
		}
		if err != nil {
			return nil, nil, err
		}
		o, err := cl.Look(ctx)
		if err == nil && !o.Has(c.check) {
			err = &teleport.Refusal{Word: fleetci.RefusedCheck, Detail: "the machine has no check with that name"}
		}
		return cl, o, err
	}
	if c.to != ciBest {
		m, err := c.device(c.to)
		if err != nil {
			return m, nil, nil, err
		}
		cl, o, err := look(m)
		return m, cl, o, err
	}
	key, err := node.ReadFleetAPIKey(c.fleet.apiKeyFile)
	if err != nil {
		return fleet.Member{}, nil, nil, err
	}
	carrier, err := node.NewFleetCarrier(*c.cfg, c.fleet.gateway, key)
	if err != nil {
		return fleet.Member{}, nil, nil, err
	}
	l, err := c.keeper.Load(time.Now())
	if err != nil {
		return fleet.Member{}, nil, nil, err
	}
	ans, err := carrier.Dispatch(ctx, c.id, l, node.DispatchWanted{Model: c.fleet.model, Label: c.fleet.label, MinVRAMGB: c.fleet.vramGB}, time.Now())
	if err != nil {
		return fleet.Member{}, nil, nil, err
	}
	for _, r := range ans.Ranked {
		if r.Device == c.self {
			continue
		}
		m := fleet.Member{Device: r.Device, ID: r.DeviceID, Label: r.Label}
		cl, o, err := look(m)
		if err == nil && !o.Room() {
			err = errors.New("its queue is full")
		}
		if err == nil {
			c.say("place %d of the ranking takes the job: device %s", r.Rank, m.ID[:12])
			return m, cl, o, nil
		}
		c.say("place %d of the ranking, device %s, is passed over: %s", r.Rank, m.ID[:12], err)
	}
	return fleet.Member{}, nil, nil, errors.New("no machine of the ranking can take this check now")
}

// asks opens the folder with what this machine asked for.
func (c *ciCall) asks() (*fleetci.Store, error) {
	return fleetci.OpenStore(filepath.Join(c.dir, "asks"))
}

// run is run.
func (c *ciCall) run(ctx context.Context) (*fleetci.Result, error) {
	store, err := c.asks()
	if err != nil {
		return nil, err
	}
	if err := c.newResultFile(); err != nil {
		return nil, err
	}
	m, cl, o, err := c.choose(ctx)
	if err != nil {
		return nil, err
	}
	fleetID, label, err := teleport.Members(c.keeper, time.Now(), c.self, m.Device)
	if err != nil {
		return nil, err
	}
	p, err := teleport.Prepare(ctx, teleport.Options{Dir: c.from, Key: c.id.Priv, To: m.Device, FleetID: fleetID, Have: o.Have, NamesOK: c.namesOK,
		Outside: []string{c.dir}, MaxBytes: min(int64(c.maxMB)<<20, o.Max), Now: time.Now(), CommitOnly: true})
	if err != nil {
		return nil, err
	}
	defer p.Close()
	a := fleetci.Asked{Ask: fleetci.AskFor(p, c.check), Label: label, Repo: p.Manifest.Repo, Made: time.Now().UTC().Format(time.RFC3339)}
	i := slices.IndexFunc(o.Checks, func(k fleetci.CheckInfo) bool { return k.Name == c.check })
	or := map[bool]string{true: "no label", false: label}[label == ""]
	fmt.Fprintf(c.err, "Check %q for commit %s of %q (branch %q)\n  runs on:       device %s (%s), %s, sandbox %q, at most %s\n"+
		"  has to travel: %d commit(s), %.1f MiB\n  stays here:    changes that are not committed; the commit alone is checked\n",
		c.check, a.Commit[:12], a.Repo, p.Manifest.Branch, m.ID[:12], or, o.System, o.Sandbox, time.Duration(o.Checks[i].TimeoutS)*time.Second,
		p.Manifest.Commits, float64(p.Size())/(1<<20))
	if !c.yes {
		fmt.Fprint(c.err, `Send it? Type "yes": `)
		line, _ := bufio.NewReader(io.LimitReader(c.in, 64)).ReadString('\n')
		if strings.TrimSpace(line) != "yes" { // SECURITY: anything else, or no input, sends nothing (CWE-636)
			fmt.Fprintln(c.err)
			return nil, errNotConfirmed
		}
	}
	r, sent, err := cl.Send(ctx, store, p, a)
	if err != nil {
		if sent {
			c.say("the job %s may go on there. Get its result later: p2pnode --ci-op fetch --ci-job %s --ci-peer ADDRESS, or end it with --ci-op cancel", a.Job[:8], a.Job[:8])
		}
		return nil, err
	}
	return r, c.show(r)
}

// newResultFile says before the job, not after it, that the result file cannot be made.
func (c *ciCall) newResultFile() error {
	if c.result == "" {
		return nil
	}
	if _, err := os.Lstat(c.result); err == nil {
		return errors.New("the --ci-result file exists already: choose a new name")
	}
	if st, err := os.Stat(filepath.Dir(c.result)); err != nil || !st.IsDir() {
		return errors.New("the folder of the --ci-result file does not exist")
	}
	return nil
}

// show prints a result that was checked.
func (c *ciCall) show(r *fleetci.Result) error {
	res := map[string]any{"state": r.State, "result": r}
	if c.result != "" && c.op != "verify" {
		b, _ := json.MarshalIndent(r, "", " ")
		f, err := os.OpenFile(c.result, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // SECURITY: never over a file or through a link (CWE-59)
		if err == nil {
			_, err = f.Write(append(b, '\n'))
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			c.say("the result file could not be written; the result is kept in %s", c.dir)
		} else {
			res["result_file"] = c.result
		}
	}
	if r.State != fleetci.StatePassed && r.LogTail != "" {
		fmt.Fprintf(c.err, "--- end of the log ---\n%s\n---\n", strings.TrimRight(r.LogTail, "\n"))
	}
	c.say("%s: check %s of commit %s on device %s, step %d, exit code %d. The signature and the job fit what this machine asked for",
		strings.ToUpper(strings.ReplaceAll(r.State, "_", " ")), r.Check, r.Commit[:12], fleet.DeviceID(r.Runner)[:12], r.Step, r.ExitCode)
	c.emit(res)
	return nil
}

// find returns the one ask whose id begins with --ci-job.
func (c *ciCall) find(s *fleetci.Store) (fleetci.Asked, error) {
	all := slices.DeleteFunc(s.Asks(), func(a fleetci.Asked) bool { return !strings.HasPrefix(a.Job, c.job) })
	if len(all) != 1 {
		return fleetci.Asked{}, &teleport.Refusal{Word: fleetci.RefusedNoJob, Detail: "this machine asked for no job, or for several, with an id like that"}
	}
	return all[0], nil
}

// fetch is fetch.
func (c *ciCall) fetch(ctx context.Context) (*fleetci.Result, error) {
	store, err := c.asks()
	if err != nil {
		return nil, err
	}
	if err := c.newResultFile(); err != nil {
		return nil, err
	}
	a, err := c.find(store)
	if err != nil {
		return nil, err
	}
	r := a.Result
	if r == nil {
		cl, err := c.toRunner(a.Runner)
		if err != nil {
			return nil, err
		}
		if r, err = cl.Follow(ctx, store, a.Job); err != nil {
			return nil, err
		}
	}
	return r, c.show(r)
}

// toRunner is the client for a machine by its key.
func (c *ciCall) toRunner(key string) (*fleetci.Client, error) {
	m, err := c.device(key)
	if err != nil {
		return nil, err
	}
	cl, ok, err := c.client(m)
	if err == nil && !ok {
		err = errors.New("no --ci-peer leads to that machine")
	}
	return cl, err
}

// cancel is cancel: with --ci-peer or --relays-file a job of this device on another machine, without it a job of anybody on this one.
func (c *ciCall) cancel(ctx context.Context) error {
	if len(c.peers) == 0 && !c.way.on() {
		store, err := fleetci.OpenStore(filepath.Join(c.dir, "runner", "jobs"))
		if err != nil {
			return err
		}
		jobs := slices.DeleteFunc(store.Jobs(), func(j fleetci.Job) bool { return !strings.HasPrefix(j.Job, c.job) })
		if len(jobs) != 1 {
			return &teleport.Refusal{Word: fleetci.RefusedNoJob, Detail: "this machine runs no job, or several, with an id like that; for a job on another machine give --ci-peer"}
		}
		if err := store.AskCancel(jobs[0].Job); err != nil {
			return err
		}
		c.say("the running \"--ci-op offer\" ends the job in a moment")
		c.emit(map[string]any{"job": jobs[0].Job})
		return nil
	}
	store, err := c.asks()
	if err != nil {
		return err
	}
	a, err := c.find(store)
	if err != nil {
		return err
	}
	cl, err := c.toRunner(a.Runner)
	if err != nil {
		return err
	}
	if err := cl.Cancel(ctx, a.Job); err != nil {
		return err
	}
	c.say("the job is ended; --ci-op fetch brings its result")
	c.emit(map[string]any{"job": a.Job})
	return nil
}

// list is list.
func (c *ciCall) list(ctx context.Context) error {
	line := func(j fleetci.Job, label string) {
		ahead := ""
		if j.State == fleetci.StateQueued {
			ahead = fmt.Sprintf(", %d before it", j.Ahead)
		}
		c.say("%s %-13s %s of %s, commit %s, %s%s", j.Job[:8], j.State, j.Check, j.Repo, j.Commit[:12], label, ahead)
	}
	if c.to != "" {
		m, err := c.device(c.to)
		if err != nil {
			return err
		}
		cl, ok, err := c.client(m)
		if err != nil || !ok {
			return errors.Join(err, errors.New("no --ci-peer leads to that machine"))
		}
		jobs, err := cl.List(ctx)
		if err != nil {
			return err
		}
		for _, j := range jobs {
			line(j, "asked "+j.Queued)
		}
		if jobs == nil {
			jobs = []fleetci.Job{}
		}
		c.emit(map[string]any{"on": m.ID, "jobs": jobs})
		return nil
	}
	here, err := fleetci.OpenStore(filepath.Join(c.dir, "runner", "jobs"))
	if err != nil {
		return err
	}
	store, err := c.asks()
	if err != nil {
		return err
	}
	jobs := here.Jobs()
	for _, j := range jobs {
		line(j, "here, for device "+fleet.DeviceID(j.From)[:12])
	}
	asked := []map[string]any{}
	for _, a := range store.Asks() {
		state := "no_result_yet"
		if a.Result != nil {
			state = a.Result.State
		}
		c.say("%s %-13s %s of %s, commit %s, asked device %s", a.Job[:8], state, a.Check, a.Repo, a.Commit[:12], fleet.DeviceID(a.Runner)[:12])
		asked = append(asked, map[string]any{"job": a.Job, "state": state, "check": a.Check, "commit": a.Commit, "repo": a.Repo, "runner": a.Runner, "made": a.Made})
	}
	c.emit(map[string]any{"jobs": jobs, "asked": asked})
	return nil
}

// verify is verify.
//
// Security: a result is good when its signature is right, it answers an ask of this machine field by field, and the device
// that signed it is still a member: a machine that was removed because it was stolen has the key and the job id (CWE-613).
func (c *ciCall) verify() (*fleetci.Result, error) {
	f, err := os.Open(c.result)
	if err != nil {
		return nil, errors.New("--ci-result cannot be read")
	}
	b, err := io.ReadAll(io.LimitReader(f, fleetci.MaxResult+1))
	_ = f.Close()
	if err != nil {
		return nil, errors.New("--ci-result cannot be read")
	}
	r, err := fleetci.ParseResult(bytes.TrimSpace(b))
	if err != nil {
		return nil, err
	}
	store, err := c.asks()
	if err != nil {
		return nil, err
	}
	if _, _, err := teleport.Members(c.keeper, time.Now(), c.self, r.Runner); err != nil {
		return nil, err
	}
	if _, err := store.Settle(r); err != nil {
		return nil, err
	}
	return r, c.show(r)
}
