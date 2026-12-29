package main

// teleport.go -- `p2pnode --teleport-op ACTION`: move a git checkout with its unpushed commits and uncommitted changes to
// another machine of the same fleet (SHP-N7; docs/commands/p2pnode-teleport.md, docs/features/teleport-workspace.md).
//
//	pack      make a pack for one device and write it to a file
//	send      make a pack and hand it to the other machine's `accept` through a reach port forward
//	accept    take workspaces from other devices of the fleet on a loopback port until stopped
//	unpack    make a workspace from a pack file
//	confirm   give the machine a workspace came from the receipt of the other side
//	status    what this machine sent and received
//
// Inputs / trust boundaries: arguments come from the person at this machine; checkouts, packs, receipts and everything
// from the network are untrusted and are judged in internal/teleport. The identity key and the fleet log are read with
// the same file rules as --fleet-op. Outputs: JSON of public values on stdout, words for a person on stderr.
//
// Security: a workspace leaves only after the person saw what is in it and typed "yes" (or passed --teleport-yes in a
// script they wrote); nothing arrives without --teleport-accept on and a target folder (CWE-1188); the identity key file
// must exist already (a typing mistake never makes a new device); an argument that does not belong to an action is an
// error, not ignored (CWE-20). Exit codes: 0 done, 1 refused, unreachable or not confirmed, 2 bad arguments, key or log.

import (
	"bufio"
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
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetway"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// stringList is an argument that can be given several times.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ", ") }

func (l *stringList) Set(s string) error {
	if s == "" || len(*l) >= 1000 {
		return errors.New("empty, or given too often")
	}
	*l = append(*l, s)
	return nil
}

// teleportFlags are the --teleport-* arguments. set holds the names of the ones that were given, without the prefix.
type teleportFlags struct {
	op, from, to, file, peer, listen, accept, into, name, log, pack, receipt string
	clones, bases, leaveOut, namesOK                                         stringList
	maxMB                                                                    int
	once, yes                                                                bool
	set                                                                      []string
	way                                                                      wayFlags
}

const teleportPrefix = "teleport-"

// teleportArgs says for every action which arguments it takes; the ones before the "|" are needed.
var teleportArgs = map[string]string{
	"pack":    "from to file | base leave-out name-ok max-mb log yes",
	"send":    "from to peer | leave-out name-ok max-mb log yes",
	"accept":  "accept into listen | clone max-mb log once",
	"unpack":  "file into | name clone max-mb log receipt yes",
	"confirm": "receipt | log",
	"status":  "| log pack receipt",
}

// register adds the flags to fs.
func (a *teleportFlags) register(fs *flag.FlagSet) {
	str := func(p *string, name, usage string) { fs.StringVar(p, teleportPrefix+name, "", usage) }
	str(&a.op, "op", "move a git checkout to another machine of your fleet: pack, send, accept, unpack, confirm or status")
	str(&a.from, "from", "with pack or send: the checkout's top folder")
	str(&a.to, "to", "with pack or send: the other machine's device key (64 hex) or device id (40 hex), as --fleet-op devices shows them")
	str(&a.file, "file", "with pack: the new file to write; with unpack: the pack to read")
	str(&a.peer, "peer", "with send: loopback address of a `p2preach forward` that ends at the other machine's accept")
	str(&a.listen, "listen", "with accept: loopback address to answer on, for example 127.0.0.1:7947")
	str(&a.accept, "accept", "on or off (default off): accept starts only with on")
	str(&a.into, "into", "with accept or unpack: existing folder; every workspace becomes a new folder in it")
	str(&a.name, "name", "with unpack: name of the new folder (default: the name it had)")
	str(&a.log, "log", "file with what this machine sent and received (default: teleport-log.json next to --fleet-log)")
	str(&a.pack, "pack", "with status: only the workspace with this pack id (at least 8 characters)")
	str(&a.receipt, "receipt", "with unpack or status: new file for the receipt; with confirm: the receipt to read")
	fs.Var(&a.clones, teleportPrefix+"clone", "with accept or unpack: a clone of the same repository on this machine, so that less has to travel; can be repeated")
	fs.Var(&a.bases, teleportPrefix+"base", "with pack: a commit or branch the other machine has already (for example origin/main); can be repeated")
	fs.Var(&a.leaveOut, teleportPrefix+"leave-out", "with pack or send: a changed or new file, or a folder ending in /, that stays here; can be repeated")
	fs.Var(&a.namesOK, teleportPrefix+"name-ok", "with pack or send: a file whose NAME looks like a secret but is not one; can be repeated")
	fs.IntVar(&a.maxMB, teleportPrefix+"max-mb", teleport.DefaultMaxPack>>20, "largest pack in MiB, 1 to 4096")
	fs.BoolVar(&a.once, teleportPrefix+"once", false, "with accept: stop after one workspace arrived")
	fs.BoolVar(&a.yes, teleportPrefix+"yes", false, "do not ask (for scripts); what would be asked is still printed on stderr")
}

// given notes which --teleport-* arguments were on the command line. Call it after fs.Parse.
func (a *teleportFlags) given(fs *flag.FlagSet) bool {
	fs.Visit(func(f *flag.Flag) {
		if n, ok := strings.CutPrefix(f.Name, teleportPrefix); ok {
			a.set = append(a.set, n)
		}
	})
	return len(a.set) > 0
}

// check holds the arguments to teleportArgs and to their own rules.
func (a *teleportFlags) check(f fleetFlags) error {
	spec, ok := teleportArgs[a.op]
	if !ok {
		return errors.New("--teleport-op must be pack, send, accept, unpack, confirm or status")
	}
	needed, more, _ := strings.Cut(spec, "|")
	for _, n := range a.way.needs(needed) {
		if !slices.Contains(a.set, n) {
			return fmt.Errorf("%s needs --teleport-%s", a.op, n)
		}
	}
	for _, n := range a.set {
		if n != "op" && !slices.Contains(strings.Fields(needed+more), n) {
			return fmt.Errorf("%s takes no --teleport-%s", a.op, n)
		}
	}
	if f != (fleetFlags{key: f.key, log: f.log, id: f.id}) {
		return errors.New("--teleport-op takes --fleet-key, --fleet-log and --fleet-id, and no other --fleet-* argument")
	}
	if err := a.way.check(a.op == "send" || a.op == "accept"); err != nil {
		return err
	}
	switch {
	case a.op != "status" && a.op != "confirm" && f.log == "":
		return errors.New(a.op + " needs --fleet-log, this machine's copy of the fleet log (p2pnode --fleet-op sync)")
	case f.log == "" && a.log == "":
		return errors.New("give --teleport-log, or --fleet-log to use the file next to it")
	case a.maxMB < 1 || a.maxMB > teleport.MaxMaxPack>>20:
		return errors.New("--teleport-max-mb must be between 1 and 4096")
	case a.pack != "" && (len(a.pack) < 8 || len(a.pack) > 32 || strings.Trim(a.pack, "0123456789abcdef") != ""):
		return errors.New("--teleport-pack is 8 to 32 characters of a pack id")
	// SECURITY: CWE-1188; two decisions, not one: the action and the switch, so a copied command line does not open an inbox.
	case a.op == "accept" && a.accept != "on" && a.accept != "off":
		return errors.New("--teleport-accept must be on or off")
	case a.op == "accept" && a.accept == "off":
		return errors.New("this machine takes no workspaces: --teleport-accept is off")
	}
	return nil
}

// teleportCall is one run of --teleport-op.
type teleportCall struct {
	teleportFlags
	id       *node.Identity // nil for status
	self     string         // this device's key, 64 hex
	keeper   *fleet.Keeper  // nil without --fleet-log
	fleetLog string         // file of the fleet log
	log      *teleport.Log
	in       io.Reader
	out      io.Writer
	err      io.Writer
	now      func() time.Time
}

// teleportRun runs one action and returns the exit code. SIGINT and SIGTERM end it; what it was building is removed.
func teleportRun(a teleportFlags, f fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return teleportRunCtx(ctx, a, f, configPath, stdin, stdout, stderr)
}

func teleportRunCtx(ctx context.Context, a teleportFlags, f fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	stderr = &lockedWriter{w: stderr}
	bad := func(err error) int { fmt.Fprintln(stderr, "teleport:", err); return 2 }
	if err := a.check(f); err != nil {
		return bad(err)
	}
	c := &teleportCall{teleportFlags: a, fleetLog: f.log, in: stdin, out: &lockedWriter{w: stdout}, err: stderr, now: time.Now}
	if a.op != "status" {
		if (configPath != "") == (f.key != "") {
			return bad(errors.New("give either --config (its identity_key_file is used) or --fleet-key"))
		}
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
		if c.id, err = node.LoadOrCreateIdentity(f.key); err != nil {
			return bad(err)
		}
		c.self = hex.EncodeToString(c.id.Pub)
	} else if configPath != "" || f.key != "" || f.id != "" {
		return bad(errors.New("status reads the teleport log only: it takes no --config, --fleet-key or --fleet-id"))
	}
	if f.log != "" {
		if a.log == "" {
			a.log = filepath.Join(filepath.Dir(f.log), "teleport-log.json")
		}
		if _, err := os.Lstat(f.log); err != nil && a.op != "status" {
			return bad(errors.New("the --fleet-log file does not exist: run p2pnode --fleet-op sync first"))
		}
		var err error
		if c.keeper, err = fleet.NewKeeper(f.log, f.id); err != nil {
			return bad(err)
		}
	}
	var err error
	if c.log, err = teleport.NewLog(a.log); err != nil {
		return bad(err)
	}
	switch a.op {
	case "pack", "send":
		err = c.leave(ctx)
	case "accept":
		err = c.acceptAll(ctx)
	case "unpack":
		err = c.unpack(ctx)
	case "confirm":
		err = c.confirm(ctx)
	case "status":
		err = c.status()
	}
	if err != nil {
		return c.refused(err)
	}
	return 0
}

// emit prints one JSON object on stdout.
func (c *teleportCall) emit(v map[string]any) {
	v["action"] = c.op
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Fprintln(c.out, string(b))
}

// say prints words for the person on stderr.
func (c *teleportCall) say(format string, args ...any) {
	fmt.Fprintf(c.err, "teleport: "+format+"\n", args...)
}

// errNotConfirmed is the person's own no.
var errNotConfirmed = errors.New("not confirmed: nothing was done")

// refused reports err and returns the exit code.
func (c *teleportCall) refused(err error) int {
	res := map[string]any{"ok": false, "message": err.Error()}
	if !errors.Is(err, errNotConfirmed) {
		res["word"] = teleport.Word(err)
	}
	var s *teleport.SecretsFound
	if errors.As(err, &s) {
		res["findings"] = s.Findings
		c.say("these files look like they hold secrets, so no pack was made:")
		names, commits, files := false, false, false
		for _, f := range s.Findings {
			where := f.Path
			if f.Line > 0 {
				where = fmt.Sprintf("%s, line %d", f.Path, f.Line)
			}
			if f.Commit {
				where += " (in a commit that no remote has)"
			}
			fmt.Fprintf(c.err, "  %s: %s\n", where, f.Kind)
			names, commits, files = names || f.Name, commits || f.Commit, files || !f.Commit
		}
		if files {
			c.say("leave a file out with --teleport-leave-out PATH, or take the secret out of it")
		}
		if names {
			c.say("when only the name looks like a secret and the content is harmless: --teleport-name-ok PATH")
		}
		if commits {
			c.say("a secret in a commit goes away only when the commit is rewritten (git commit --amend, git rebase); change the key as well")
		}
	} else {
		c.say("%s", err)
	}
	c.emit(res)
	return 1
}

// ask shows text and waits for "yes".
//
// Security: anything else, or no input, is a no (CWE-636).
func (c *teleportCall) ask(text, question string) error {
	fmt.Fprint(c.err, text)
	if c.yes {
		return nil
	}
	fmt.Fprintf(c.err, `%s Type "yes": `, question)
	line, _ := bufio.NewReader(io.LimitReader(c.in, 64)).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		fmt.Fprintln(c.err)
		return errNotConfirmed
	}
	return nil
}

// receiver finds the device --teleport-to names.
//
// Security: a key or an id only, never a label: any member can give any device any label.
func (c *teleportCall) receiver() (key, fleetID, label string, err error) {
	l, err := c.keeper.Load(c.now())
	if err != nil {
		return "", "", "", err
	}
	key = strings.ToLower(c.to)
	for _, m := range l.State().Members {
		if m.ID == key {
			key = m.Device
		}
	}
	if len(key) != 64 {
		return "", "", "", errors.New("--teleport-to is no device of this fleet: use a key (64 characters) or an id (40 characters) from p2pnode --fleet-op devices")
	}
	if key == c.self {
		return "", "", "", errors.New("--teleport-to is this machine itself")
	}
	fleetID, label, err = teleport.Members(c.keeper, c.now(), c.self, key)
	return key, fleetID, label, err
}

// dial connects to the inbox of the device to: through the port forward the person named, else over the relays.
func (c *teleportCall) dial(ctx context.Context, to string) (net.Conn, error) {
	dial, err := c.way.dialer(c.id, to, fleetway.Teleport, c.peer, "--teleport-peer")
	if err != nil {
		return nil, err
	}
	return dial(ctx)
}

// leave is pack and send.
func (c *teleportCall) leave(ctx context.Context) error {
	to, fleetID, label, err := c.receiver()
	if err != nil {
		return err
	}
	o := teleport.Options{Dir: c.from, Key: c.id.Priv, To: to, FleetID: fleetID, Base: c.bases, LeaveOut: c.leaveOut, NamesOK: c.namesOK,
		Outside: []string{c.file, c.log.Path()}, MaxBytes: int64(c.maxMB) << 20, Now: c.now()}
	if c.op == "send" { // ask the other machine first: what it has decides what has to travel
		conn, err := c.dial(ctx, to)
		if err != nil {
			return err
		}
		ready, err := teleport.Ask(ctx, conn, c.id.Priv, to)
		if err != nil {
			return err
		}
		o.Have, o.MaxBytes = ready.Have, min(o.MaxBytes, ready.Max)
	}
	p, err := teleport.Prepare(ctx, o)
	if err != nil {
		return err
	}
	defer p.Close()
	m := &p.Manifest
	text := m.Describe(label, false) + p.Notes.Describe()
	if !p.RemoteKept {
		text += "  note:          the address of \"origin\" is not carried (a password in it, or not https or ssh)\n"
	}
	question := "Send it?"
	if c.op == "pack" {
		question = "Write the pack?"
		text += "  note:          the pack file is signed, but not encrypted: whoever gets the file can read it\n"
	}
	if err := c.ask(text, question); err != nil {
		return err
	}
	res := map[string]any{"pack_id": m.PackID, "to": m.To, "to_label": label, "repo": m.Repo, "branch": m.Branch, "head": m.Head, "base": m.Base,
		"commits": m.Commits, "files": len(m.Files), "left_out": m.LeftOut, "stays": p.Notes, "remote_kept": p.RemoteKept, "bytes": p.Size(), "expires": m.Expires}
	if c.op == "pack" {
		if err := p.Save(c.file); err != nil {
			return err
		}
		if err := p.Remember(c.log, c.from, c.now()); err != nil {
			_ = os.Remove(c.file)
			return err
		}
		c.say("wrote %s. Bring it to the other machine and run --teleport-op unpack there; then bring its receipt back for --teleport-op confirm", c.file)
		res["file"] = c.file
		c.emit(res)
		return nil
	}
	// The entry in the log comes before the pack leaves: if this program is stopped in the middle, the receipt that the
	// other machine keeps can still be given to confirm.
	if err := p.Remember(c.log, c.from, c.now()); err != nil {
		return err
	}
	conn, err := c.dial(ctx, to)
	if err != nil {
		_ = p.Forget(c.log)
		return err
	}
	last := time.Now()
	r, maybe, err := teleport.Send(ctx, conn, c.id.Priv, p, func(sent, of int64) {
		if time.Since(last) >= 5*time.Second {
			last = time.Now()
			c.say("%d of %d MiB sent", sent>>20, of>>20)
		}
	})
	switch {
	case err != nil && maybe:
		c.say("the whole pack was sent, but no answer came back, so the workspace may have arrived. Look on the other machine: "+
			"p2pnode --teleport-op status --teleport-pack %s. If it is there, write its receipt to a file with --teleport-receipt and give that to --teleport-op confirm here", m.PackID[:8])
		return err
	case err != nil:
		_ = p.Forget(c.log)
		return err
	}
	res["receipt"] = r
	return c.settle(ctx, r, label, res)
}

// settle looks at the checkout again after the receipt arrived and says what became of it.
func (c *teleportCall) settle(ctx context.Context, r *teleport.Receipt, label string, res map[string]any) error {
	s, err := teleport.Settle(ctx, c.log, r, c.self, label, c.now())
	if err != nil {
		c.say("the workspace arrived on the other machine as %q, but this checkout could not be looked at again", r.Folder)
		return err
	}
	res["state"], res["folder"], res["note"], res["why"] = s.State, s.Folder, s.Note, s.Why
	switch {
	case s.State == teleport.StateDiverged:
		c.say("the workspace arrived on the other machine as %q. This checkout is NOT marked as moved: %s. The other machine has the version from when it was packed", r.Folder, s.Why)
	case s.Note == "":
		c.say("the workspace moved to the other machine, folder %q. The note next to %s could not be written", r.Folder, s.Folder)
	default:
		c.say("the workspace moved to the other machine, folder %q. The old copy is still here; %s says where it went. Delete the old copy yourself when you no longer need it", r.Folder, s.Note)
	}
	c.emit(res)
	return nil
}

// receiving returns what this person decided about arriving workspaces.
func (c *teleportCall) receiving() (teleport.Receiver, error) {
	// SECURITY: CWE-863; a machine that is not in its own fleet log takes nothing in, and says so at the start.
	if _, _, err := teleport.Members(c.keeper, c.now(), c.self, ""); err != nil {
		return teleport.Receiver{}, err
	}
	if st, err := os.Stat(c.into); err != nil || !st.IsDir() {
		return teleport.Receiver{}, errors.New("--teleport-into must be a folder that exists")
	}
	return teleport.Receiver{Key: c.id.Priv, Fleet: c.keeper, Log: c.log, Into: c.into, Name: c.name, Clones: c.clones,
		MaxBytes: int64(c.maxMB) << 20, Now: c.now}, nil
}

// arrived is the JSON for a workspace that came in.
func arrived(a *teleport.Arrived, in *teleport.Incoming) map[string]any {
	m := &in.Manifest
	return map[string]any{"folder": a.Folder, "pack_id": m.PackID, "from": m.From, "from_label": in.Label, "repo": m.Repo, "branch": m.Branch,
		"head": m.Head, "files": len(m.Files), "left_out": m.LeftOut, "receipt": a.Receipt}
}

// acceptAll is accept.
func (c *teleportCall) acceptAll(ctx context.Context) error {
	r, err := c.receiving()
	if err != nil {
		return err
	}
	ln, err := c.way.listen(c.listen)
	if err != nil {
		return errors.New("--teleport-listen must be a free loopback address such as 127.0.0.1:7947")
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	// The time in front of an audit line is this machine's (NIST AU-8); the line itself holds fixed words and short ids.
	audit := func(line string) { fmt.Fprintln(c.err, c.now().UTC().Format(time.RFC3339), line) }
	box := &teleport.Inbox{Receiver: r, Audit: audit, OnArrival: func(a *teleport.Arrived, in *teleport.Incoming) {
		c.say("a workspace arrived: %s", a.Folder)
		c.emit(arrived(a, in))
		if c.once {
			stop()
		}
	}}
	end, err := c.way.offer(ctx, c.id, c.keeper, c.fleetLog, fleetway.Teleport, ln, c.err)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer end()
	c.say("waiting for workspaces on %s; they become new folders in %s", ln.Addr(), c.into)
	c.emit(map[string]any{"listening": ln.Addr().String()})
	return box.Serve(ctx, ln)
}

// unpack is unpack.
func (c *teleportCall) unpack(ctx context.Context) error {
	r, err := c.receiving()
	if err != nil {
		return err
	}
	f, err := os.Open(c.file)
	if err != nil {
		return errors.New("--teleport-file cannot be read")
	}
	defer f.Close()
	src := bufio.NewReaderSize(f, 64<<10)
	in, err := r.Accept(ctx, src, "")
	if err != nil {
		return err
	}
	if err := c.ask(in.Manifest.Describe(in.Label, true), "Make this workspace in "+c.into+"?"); err != nil {
		return err
	}
	a, err := in.Unpack(ctx, src)
	if err != nil {
		return err
	}
	c.say("the workspace is in %s", a.Folder)
	if runtime.GOOS == "windows" {
		c.say("files have the line ends of the last commit, not those that Git for Windows adds at checkout; " +
			"a .bat or .cmd file may need Windows line ends (see teleport-workspace.md)")
	}
	res := arrived(a, in)
	if c.receipt != "" {
		if err := writeReceipt(c.receipt, &a.Receipt); err != nil {
			c.say("%s. The receipt is in the teleport log as well: --teleport-op status --teleport-pack %s --teleport-receipt FILE", err, a.Receipt.PackID[:8])
			res["receipt_file"] = ""
		} else {
			res["receipt_file"] = c.receipt
		}
	}
	c.emit(res)
	return nil
}

// writeReceipt writes a receipt to a new file.
func writeReceipt(name string, r *teleport.Receipt) error {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // SECURITY: never over a file or through a link (CWE-59)
	if err != nil {
		return errors.New("the receipt file could not be created (it must not exist yet)")
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err != nil || cerr != nil {
		_ = os.Remove(name)
		return errors.New("the receipt file could not be written")
	}
	return nil
}

// confirm is confirm.
func (c *teleportCall) confirm(ctx context.Context) error {
	f, err := os.Open(c.receipt)
	if err != nil {
		return errors.New("--teleport-receipt cannot be read")
	}
	b, err := io.ReadAll(io.LimitReader(f, teleport.MaxReceipt+1))
	_ = f.Close()
	if err != nil {
		return errors.New("--teleport-receipt cannot be read")
	}
	r, err := teleport.ParseReceipt(b)
	if err != nil {
		return err
	}
	label := ""
	if c.keeper != nil {
		_, label, _ = teleport.Members(c.keeper, c.now(), c.self, r.To) // a name for the note, nothing more
	}
	return c.settle(ctx, r, label, map[string]any{"pack_id": r.PackID})
}

// status is status.
func (c *teleportCall) status() error {
	rs, err := c.log.Records()
	if err != nil {
		return err
	}
	rs = slices.DeleteFunc(rs, func(r teleport.Record) bool { return !strings.HasPrefix(r.PackID, c.pack) })
	if c.receipt != "" {
		rs = slices.DeleteFunc(rs, func(r teleport.Record) bool { return r.Way != teleport.WayIn || r.Receipt == nil })
		if len(rs) != 1 || c.pack == "" {
			return errors.New("to write a receipt, name one workspace that arrived here with --teleport-pack")
		}
		if err := writeReceipt(c.receipt, rs[0].Receipt); err != nil {
			return err
		}
	}
	for _, r := range rs {
		c.say("%s %-9s %s %s, branch %s, device %s", r.Made, r.State, map[string]string{teleport.WayOut: "sent from", teleport.WayIn: "came to"}[r.Way], r.Folder, r.Branch, r.Peer[:12])
	}
	if rs == nil {
		rs = []teleport.Record{}
	}
	c.emit(map[string]any{"workspaces": rs})
	return nil
}
