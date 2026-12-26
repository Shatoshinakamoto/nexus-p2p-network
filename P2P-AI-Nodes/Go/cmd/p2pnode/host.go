package main

// host.go -- `p2pnode --host-op ACTION`: chats, files and a terminal of another machine of the fleet whose SSH is off
// (SHP-N10; docs/commands/p2pnode-host.md, docs/features/fleet-host-access.md).
//
//	serve      let devices in, as the access file says, until stopped
//	sessions   who is in right now, on this machine
//	end        end one session, all of a device, or all, at once
//	can        what this device may do on another machine
//	ls get put files of another machine
//	chats chat conversations with agents on another machine
//	terminal   a shell on another machine
//
// Inputs / trust boundaries: arguments and files come from the person at this machine; everything from the network is untrusted
// and is judged in internal/hostapi. Outputs: JSON on stdout (terminal: the shell; chat: text; get to "-": the file), words for a
// person on stderr.
//
// Security: serve is a login to this account for the devices in the access file. It takes two decisions, the file and
// --host-accept on, and a third one for a shell, --host-terminal on (CWE-1188, NIST AC-6, AC-17). Another machine is named by key
// or id, never by a label (CWE-290). Exit codes: 0 done, 1 refused or unreachable, 2 bad arguments, key, config or log;
// terminal: the code of the shell.
//
// Dependencies: Go standard library; internal/hostapi, internal/fleetway, internal/fleet, internal/node.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetway"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/hostapi"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

const hostPrefix = "host-"

// maxGet bounds one download: the most that an access file can allow.
const maxGet = 1024 << 20

// hostFlags are the --host-* arguments. set holds the names of the ones that were given, without the prefix.
type hostFlags struct {
	op, access, accept, terminal, listen, sessions, to, peer, path, out, in, expect, id, ssh string
	json                                                                                     bool
	set                                                                                      []string
	way                                                                                      wayFlags
}

// hostArgs says for every action which arguments it takes; the ones before the "|" are needed.
var hostArgs = map[string]string{
	"serve":    "access accept listen | terminal sessions",
	"sessions": "| sessions",
	"end":      "id | sessions",
	"can":      "to peer |",
	"ls":       "to peer path |",
	"get":      "to peer path out |",
	"put":      "to peer path in | expect",
	"chats":    "to peer |",
	"chat":     "to peer path | json",
	"terminal": "to peer | ssh",
}

func (a *hostFlags) register(fs *flag.FlagSet) {
	str := func(p *string, name, usage string) { fs.StringVar(p, hostPrefix+name, "", usage) }
	str(&a.op, "op", "chats, files and a terminal of a machine of your fleet without SSH: serve, sessions, end, can, ls, get, put, chats, chat or terminal")
	str(&a.access, "access", "with serve: owner-only JSON file that says which device may do what")
	str(&a.accept, "accept", "on or off (default off): serve starts only with on")
	str(&a.terminal, "terminal", "with serve: on or off (default off): devices whose line says so may open a shell of this account")
	str(&a.listen, "listen", "with serve: loopback address to answer on, for example 127.0.0.1:7952")
	str(&a.sessions, "sessions", "file with the open sessions (default: host-sessions.json next to --fleet-log)")
	str(&a.to, "to", "the other machine's device key (64 hex) or device id (40 hex), as --fleet-op devices shows them")
	str(&a.peer, "peer", "with --host-to: loopback address of a `p2preach forward` that ends at the other machine's serve")
	str(&a.path, "path", "FOLDER/SUB/FILE: the folder's name from --host-op can, then slashes")
	str(&a.out, "out", "with get: new file to write, or - for standard output")
	str(&a.in, "in", "with put: file to send")
	str(&a.expect, "expect", "with put: replace the file there if its content still has this SHA-256 (64 hex, as get prints it)")
	str(&a.id, "id", "with end: the start of a session's or device's id, or all")
	str(&a.ssh, "ssh", "with terminal: HOST or USER@HOST; ssh is tried first, and this way is used only when it cannot connect")
	fs.BoolVar(&a.json, hostPrefix+"json", false, "with chat: print JSON")
}

// given notes which --host-* arguments were on the command line. Call it after fs.Parse.
func (a *hostFlags) given(fs *flag.FlagSet) bool {
	fs.Visit(func(f *flag.Flag) {
		if n, ok := strings.CutPrefix(f.Name, hostPrefix); ok {
			a.set = append(a.set, n)
		}
	})
	return len(a.set) > 0
}

var (
	sshHost = regexp.MustCompile(`^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	hexForm = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idForm  = regexp.MustCompile(`^[0-9a-z]{4,64}$`)
)

// check holds the arguments to hostArgs and to their own rules.
func (a *hostFlags) check(f fleetFlags) error {
	spec, ok := hostArgs[a.op]
	if !ok {
		return errors.New("--host-op must be serve, sessions, end, can, ls, get, put, chats, chat or terminal")
	}
	needed, more, _ := strings.Cut(spec, "|")
	for _, n := range a.way.needs(needed) {
		if !slices.Contains(a.set, n) {
			return fmt.Errorf("%s needs --host-%s", a.op, n)
		}
	}
	for _, n := range a.set {
		if n != "op" && !slices.Contains(strings.Fields(needed+more), n) {
			return fmt.Errorf("%s takes no --host-%s", a.op, n)
		}
	}
	if f != (fleetFlags{key: f.key, log: f.log, id: f.id}) {
		return errors.New("--host-op takes --fleet-key, --fleet-log and --fleet-id, and no other --fleet-* argument")
	}
	if err := a.way.check(a.op != "sessions" && a.op != "end"); err != nil {
		return err
	}
	switch {
	case f.log == "" && a.sessions == "", f.log == "" && !a.local():
		return errors.New(a.op + " needs --fleet-log, this machine's copy of the fleet log (p2pnode --fleet-op sync)")
	// SECURITY: CWE-1188; the file alone opens nothing, and neither does a copied command line without the file.
	case a.op == "serve" && a.accept != "on" && a.accept != "off":
		return errors.New("--host-accept must be on or off")
	case a.op == "serve" && a.accept == "off":
		return errors.New("this machine lets nobody in: --host-accept is off")
	case a.terminal != "" && a.terminal != "on" && a.terminal != "off":
		return errors.New("--host-terminal must be on or off")
	case a.expect != "" && !hexForm.MatchString(a.expect):
		return errors.New("--host-expect is a SHA-256: 64 characters of 0-9 and a-f")
	case a.op == "end" && a.id != "all" && !idForm.MatchString(a.id):
		return errors.New("--host-id is at least 4 characters of an id from --host-op sessions, or all")
	case a.ssh != "" && !sshHost.MatchString(a.ssh): // SECURITY: never something ssh takes for an option (CWE-88)
		return errors.New("--host-ssh is HOST or USER@HOST")
	}
	return nil
}

// local reports an action on this machine's own list of sessions.
func (a *hostFlags) local() bool { return a.op == "sessions" || a.op == "end" }

// hostCall is one run of --host-op.
type hostCall struct {
	hostFlags
	fleet  fleetFlags
	config string // the node's config file, or ""
	id     *node.Identity
	keeper *fleet.Keeper
	list   *hostapi.Sessions
	in     io.Reader
	out    io.Writer
	err    io.Writer
}

// hostRun runs one action and returns the exit code. SIGINT and SIGTERM end it.
func hostRun(a hostFlags, f fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return hostRunCtx(ctx, a, f, configPath, stdin, stdout, stderr)
}

func hostRunCtx(ctx context.Context, a hostFlags, f fleetFlags, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &hostCall{hostFlags: a, fleet: f, config: configPath, in: stdin, out: &lockedWriter{w: stdout}, err: &lockedWriter{w: stderr}}
	bad := func(err error) int { c.say("%s", err); return 2 }
	if err := a.check(f); err != nil {
		return bad(err)
	}
	if !a.local() {
		if (configPath != "") == (f.key != "") {
			return bad(errors.New("give either --config (its identity_key_file is used) or --fleet-key"))
		}
		if configPath != "" {
			cfg, err := node.LoadConfig(configPath)
			if err != nil {
				return bad(err)
			}
			f.key = cfg.IdentityKeyFile
			c.fleet.key = f.key
		}
		// SECURITY: an existing key only, read with the node's own file checks (CWE-732, CWE-59).
		if _, err := os.Lstat(f.key); err != nil {
			return bad(errors.New("the identity key file does not exist (--fleet-key, or identity_key_file in the config)"))
		}
		if _, err := os.Lstat(f.log); err != nil {
			return bad(errors.New("the --fleet-log file does not exist: run p2pnode --fleet-op sync first"))
		}
		var err error
		if c.id, err = node.LoadOrCreateIdentity(f.key); err != nil {
			return bad(err)
		}
		if c.keeper, err = fleet.NewKeeper(f.log, f.id); err != nil {
			return bad(err)
		}
	} else if configPath != "" || f.key != "" || f.id != "" {
		return bad(errors.New(a.op + " looks at this machine's own list only: it takes no --config, --fleet-key or --fleet-id"))
	}
	if c.sessions == "" {
		c.sessions = filepath.Join(filepath.Dir(f.log), "host-sessions.json")
	}
	var err error
	if c.list, err = hostapi.OpenSessions(c.sessions); err != nil {
		return bad(err)
	}
	code := 0
	switch a.op {
	case "serve":
		err = c.serve(ctx)
	case "sessions":
		err = c.show()
	case "end":
		err = c.end()
	case "terminal":
		code, err = c.shell(ctx)
	default:
		err = c.ask(ctx)
	}
	if err != nil {
		c.say("%s", err)
		if a.op != "terminal" && !(a.op == "get" && a.out == "-") && !(a.op == "chat" && !a.json) {
			c.emit(map[string]any{"ok": false, "word": hostapi.Word(err), "message": err.Error()})
		}
		return 1
	}
	return code
}

func (c *hostCall) say(format string, args ...any) { fmt.Fprintf(c.err, "host: "+format+"\n", args...) }

func (c *hostCall) emit(v map[string]any) {
	v["action"] = c.op
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Fprintln(c.out, string(b))
}

// accessFile is the access file with everything of this program that its folders must not reach: the default places of the
// other actions, and what the CI runner noted next to the fleet log.
func (c *hostCall) accessFile() hostapi.AccessFile {
	f := hostapi.AccessFile{File: c.access, Log: c.fleet.log, Protected: []string{c.fleet.key, c.fleet.log, c.sessions, c.config, c.way.file},
		Own: []string{filepath.Join(filepath.Dir(c.fleet.log), "ci")}}
	if dir, err := os.UserConfigDir(); err == nil { // the list of shares lies there
		f.Own = append(f.Own, filepath.Join(dir, "p2pnode"))
	}
	if exe, err := os.Executable(); err == nil {
		f.Programs = []string{exe}
	}
	return f
}

// serve is serve.
func (c *hostCall) serve(ctx context.Context) error {
	s := &hostapi.Server{Key: c.id.Priv, Fleet: c.keeper, Terminal: c.terminal == "on", Sessions: c.list, Now: time.Now,
		// SECURITY: no folder that is given away may hold these (CWE-552), or decide what this machine runs (CWE-94).
		Access: c.accessFile(),
		// The time in front of an audit line is this machine's (NIST AU-8); the line itself holds fixed words and short ids.
		Audit: func(line string) { fmt.Fprintln(c.err, time.Now().UTC().Format(time.RFC3339), line) }}
	a, err := s.Access.Load()
	if err != nil {
		return err
	}
	for _, d := range a.Devices {
		c.say("device %s may use: %s", d.Device[:12], strings.Join(d.Abilities(s.Terminal), ", "))
	}
	if s.Terminal {
		c.say("WARNING: --host-terminal is on. A device with \"terminal\" can do everything this account can do on this machine, as with SSH")
	}
	ln, err := c.way.listen(c.listen)
	if err != nil {
		return errors.New("--host-listen must be a free loopback address such as 127.0.0.1:7952")
	}
	end, err := c.way.offer(ctx, c.id, c.keeper, c.fleet.log, fleetway.Host, ln, c.err)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer end()
	c.say("who is in: p2pnode --host-op sessions; end it at once: p2pnode --host-op end --host-id all")
	c.emit(map[string]any{"listening": ln.Addr().String(), "devices": len(a.Devices), "terminal": s.Terminal})
	return s.Serve(ctx, ln)
}

// show is sessions.
func (c *hostCall) show() error {
	list, running, err := c.list.Open()
	if err != nil {
		return err
	}
	if !running {
		c.say("no host server is running here")
	}
	out := []map[string]any{}
	for _, s := range list {
		id := fleet.DeviceID(s.Device)
		since := time.Unix(s.Since, 0).UTC().Format(time.RFC3339)
		c.say("%s device %s uses %s %s since %s", s.ID, id, s.Ability, s.Folder, since)
		out = append(out, map[string]any{"id": s.ID, "device": id, "ability": s.Ability, "folder": s.Folder, "since": since})
	}
	c.emit(map[string]any{"serving": running, "sessions": out})
	return nil
}

// end is end.
func (c *hostCall) end() error {
	n, err := c.list.End(c.hostFlags.id)
	if err != nil {
		return err
	}
	if !c.list.Gone(10 * time.Second) {
		return errors.New("the server does not end the session: stop it (Ctrl-C in its window), that ends everything")
	}
	c.say("ended: %d. The device can come back until you take its line out of the access file or remove it from the fleet", n)
	c.emit(map[string]any{"ended": n})
	return nil
}

// client returns the way to the machine --host-to names.
//
// Security: a key or an id only, never a label: any member can give any device any label (CWE-290).
func (c *hostCall) client() (*hostapi.Client, error) {
	l, err := c.keeper.Load(time.Now())
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(c.to)
	for _, m := range l.State().Members {
		if m.ID == key {
			key = m.Device
		}
	}
	for _, d := range l.State().Removed {
		if fleet.DeviceID(d) == key {
			key = d // refused with the right word a moment later
		}
	}
	if !hexForm.MatchString(key) {
		return nil, errors.New("--host-to is no device of this fleet: use a key (64 characters) or an id (40 characters) from p2pnode --fleet-op devices")
	}
	dial, err := c.way.dialer(c.id, key, fleetway.Host, c.peer, "--host-peer")
	if err != nil {
		return nil, err
	}
	return &hostapi.Client{Key: c.id.Priv, Fleet: c.keeper, To: key, Dial: dial, Now: time.Now}, nil
}

// ask is every action with one question and one answer.
func (c *hostCall) ask(ctx context.Context) error {
	cl, err := c.client()
	if err != nil {
		return err
	}
	switch c.op {
	case "can":
		a, err := cl.Abilities(ctx)
		if err != nil {
			return err
		}
		c.emit(map[string]any{"can": a.Can, "folders": a.Folders, "chats": a.Chats})
	case "ls", "chats":
		var list []hostapi.Entry
		var more bool
		if c.op == "ls" {
			list, more, err = cl.List(ctx, c.path)
		} else {
			list, more, err = cl.Conversations(ctx)
		}
		if err != nil {
			return err
		}
		if more {
			c.say("the list is cut off: there are more")
		}
		c.emit(map[string]any{"entries": list, "more": more})
	case "chat":
		title, msgs, more, err := cl.Conversation(ctx, c.path)
		if err != nil {
			return err
		}
		if more {
			c.say("older messages are left out: the conversation is too long")
		}
		if c.json {
			c.emit(map[string]any{"title": title, "messages": msgs, "more": more})
			return nil
		}
		fmt.Fprintf(c.out, "%s\n\n", title)
		printMessages(c.out, msgs)
	case "get":
		return c.get(ctx, cl)
	case "put":
		return c.put(ctx, cl)
	}
	return nil
}

// get writes a file from there into a new file here. The new file appears under its name only when it is whole.
func (c *hostCall) get(ctx context.Context, cl *hostapi.Client) error {
	if c.hostFlags.out == "-" {
		_, _, err := cl.Get(ctx, c.path, maxGet, c.out)
		if err != nil {
			return fmt.Errorf("what was printed is not the whole file: %w", err)
		}
		return nil
	}
	if _, err := os.Lstat(c.hostFlags.out); err == nil {
		return errors.New("the --host-out file exists already: choose a new name")
	}
	f, err := os.CreateTemp(filepath.Dir(c.hostFlags.out), ".nexus-get-*") // 0600
	if err != nil {
		return errors.New("--host-out cannot be written")
	}
	defer os.Remove(f.Name())
	size, sum, err := cl.Get(ctx, c.path, maxGet, f)
	if serr := errors.Join(f.Sync(), f.Close()); err == nil && serr != nil {
		err = errors.New("--host-out cannot be written")
	}
	if err != nil {
		return err
	}
	// SECURITY: a link, unlike a rename, never replaces a file that appeared meanwhile (CWE-367).
	if err := os.Link(f.Name(), c.hostFlags.out); err != nil {
		return errors.New("--host-out cannot be written, or a file with this name appeared meanwhile")
	}
	c.emit(map[string]any{"file": c.hostFlags.out, "bytes": size, "sha256": sum})
	return nil
}

// put sends a file. Replacing one needs the hash of what is there.
func (c *hostCall) put(ctx context.Context, cl *hostapi.Client) error {
	f, err := os.Open(c.hostFlags.in)
	if err != nil {
		return errors.New("--host-in cannot be read")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("--host-in is no plain file")
	}
	h := sha256.New()
	sum, err := cl.Put(ctx, c.path, c.expect, st.Size(), io.TeeReader(f, h))
	if err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return errors.New("the file changed while it was sent: compare both")
	}
	c.emit(map[string]any{"path": c.path, "bytes": st.Size(), "sha256": sum})
	return nil
}

// shell is terminal.
func (c *hostCall) shell(ctx context.Context) (int, error) {
	if c.ssh != "" {
		if code, ok := c.sshFirst(ctx); ok {
			return code, nil
		}
	}
	cl, err := c.client()
	if err != nil {
		return 0, err
	}
	size, sizes, restore, err := rawTerminal(ctx)
	if err != nil {
		return 0, err
	}
	defer restore()
	term := os.Getenv("TERM")
	c.say("connected as soon as the shell answers; Ctrl-] ends the session\r")
	code, err := cl.Terminal(ctx, term, size, sizes, c.in, c.out)
	return code, err
}

// sshFirst uses the person's own ssh when that gets through. ok is false when it cannot connect.
//
// Security: ssh's own rules hold: the host key must be known (StrictHostKeyChecking=yes for the try), nothing is asked and no
// check is turned off (CWE-295, CWE-322).
func (c *hostCall) sshFirst(ctx context.Context) (int, bool) {
	// #nosec G204 -- c.ssh was held to sshHost and stands behind "--", so it is no option and no shell sees it (CWE-88, CWE-78)
	try := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=yes", "--", c.ssh, "exit 0")
	if err := try.Run(); err != nil {
		c.say("ssh does not get through; using the fleet way")
		return 0, false
	}
	// #nosec G204 -- as above
	cmd := exec.CommandContext(ctx, "ssh", "--", c.ssh)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return max(ee.ExitCode(), 1), true
	}
	return 0, true
}
