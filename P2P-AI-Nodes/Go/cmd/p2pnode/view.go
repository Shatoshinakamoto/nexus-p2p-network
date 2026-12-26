package main

// view.go -- `p2pnode --view-op ACTION`: what the machines of one person show each other (SHP-N11, SHP-N12;
// docs/commands/p2pnode-view.md, docs/features/fleet-views.md).
//
//	layout-show    print the layout (workspaces and agent tabs) of this machine, or of another one with --view-to
//	layout-set     add or change one workspace or tab
//	layout-remove  take one workspace or tab out
//	layout-put     replace the whole layout with a file, if nobody changed it meanwhile
//	layout-watch   print the layout again whenever it changes, until stopped
//	usage-show     sessions and token use of this person's machines, with filters and totals; no network
//	usage-sync     exchange use records with one other machine, once or again and again
//	serve          answer the other machines of the fleet on a loopback port until stopped
//
// Inputs / trust boundaries: arguments and files come from the person at this machine; everything from the network is
// untrusted and is judged in internal/fleetview. Outputs: JSON of public values on stdout, words for a person on stderr.
//
// Security: nothing is shared without naming it (--view-share), and nobody else changes the layout without --view-changes
// (CWE-1188, NIST AC-6); another machine is named by its key or id, never by a label, which any member can give (CWE-290);
// the identity key file must exist already; an argument that does not belong to an action is an error (CWE-20).
// Exit codes: 0 done, 1 refused, unreachable or changed meanwhile, 2 bad arguments, key, config or log.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetview"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// viewFlags are the --view-* arguments. set holds the names of the ones that were given, without the prefix.
type viewFlags struct {
	op, layout, usage, to, peer, listen, share        string
	workspace, tab, title, state, expect, file, label string
	day, model                                        string
	interval                                          time.Duration
	changes                                           bool
	set                                               []string
}

const viewPrefix = "view-"

// viewArgs says for every action which arguments it takes; the ones before the "|" are needed.
var viewArgs = map[string]string{
	"layout-show":   "| layout to peer",
	"layout-set":    "workspace | layout to peer tab title state expect",
	"layout-remove": "workspace | layout to peer tab expect",
	"layout-put":    "in expect | layout to peer",
	"layout-watch":  "| layout to peer interval",
	"usage-show":    "| usage label day model",
	"usage-sync":    "to peer | usage interval",
	"serve":         "share listen | layout usage changes",
}

func (a *viewFlags) register(fs *flag.FlagSet) {
	str := func(p *string, name, usage string) { fs.StringVar(p, viewPrefix+name, "", usage) }
	str(&a.op, "op", "what my machines show each other: layout-show, layout-set, layout-remove, layout-put, layout-watch, usage-show, usage-sync or serve")
	str(&a.layout, "layout", "file with this machine's layout (default: fleet-layout.json next to --fleet-log)")
	str(&a.usage, "usage", "file with the index of sessions and use (default: fleet_usage_file of --config, else fleet-usage.json next to --fleet-log)")
	str(&a.to, "to", "the other machine's device key (64 hex) or device id (40 hex), as --fleet-op devices shows them")
	str(&a.peer, "peer", "with --view-to: loopback address of a `p2preach forward` that ends at the other machine's serve")
	str(&a.listen, "listen", "with serve: loopback address to answer on, for example 127.0.0.1:7949")
	str(&a.share, "share", "with serve: what the other machines may read: layout, usage or layout,usage")
	str(&a.workspace, "workspace", "with layout-set or layout-remove: the workspace's id (a-z, 0-9, - and _)")
	str(&a.tab, "tab", "with layout-set or layout-remove: the id of an agent tab in that workspace")
	str(&a.title, "title", "with layout-set: the title, up to 80 characters, no path")
	str(&a.state, "state", "with layout-set: open, closed or moved for a workspace; idle, working, waiting, done or failed for a tab")
	str(&a.expect, "expect", "the tag of the layout the change is made for; a layout that changed since then is left alone")
	str(&a.file, "in", "with layout-put: JSON file with the new layout")
	str(&a.label, "label", "with usage-show: only machines with this fleet label")
	str(&a.day, "day", "with usage-show: a day (2026-12-26) or from..to; UTC")
	str(&a.model, "model", "with usage-show: only this model")
	fs.DurationVar(&a.interval, viewPrefix+"interval", 0, "with layout-watch: time between two looks, 1s to 1h (default 5s); with usage-sync: again after this time, 30s to 24h (default: once)")
	fs.BoolVar(&a.changes, viewPrefix+"changes", false, "with serve: the other machines may change the layout, not only read it")
}

// given notes which --view-* arguments were on the command line. Call it after fs.Parse.
func (a *viewFlags) given(fs *flag.FlagSet) bool {
	fs.Visit(func(f *flag.Flag) {
		if n, ok := strings.CutPrefix(f.Name, viewPrefix); ok {
			a.set = append(a.set, n)
		}
	})
	return len(a.set) > 0
}

func (a *viewFlags) has(name string) bool { return slices.Contains(a.set, name) }

// check holds the arguments to viewArgs and to their own rules.
func (a *viewFlags) check(f fleetFlags) error {
	spec, ok := viewArgs[a.op]
	if !ok {
		return errors.New("--view-op must be layout-show, layout-set, layout-remove, layout-put, layout-watch, usage-show, usage-sync or serve")
	}
	needed, more, _ := strings.Cut(spec, "|")
	for _, n := range strings.Fields(needed) {
		if !a.has(n) {
			return fmt.Errorf("%s needs --view-%s", a.op, n)
		}
	}
	for _, n := range a.set {
		if n != "op" && !slices.Contains(strings.Fields(needed+more), n) {
			return fmt.Errorf("%s takes no --view-%s", a.op, n)
		}
	}
	if f != (fleetFlags{key: f.key, log: f.log, id: f.id}) {
		return errors.New("--view-op takes --fleet-key, --fleet-log and --fleet-id, and no other --fleet-* argument")
	}
	from, to := a.days()
	switch {
	case a.has("to") != a.has("peer"):
		return errors.New("--view-to and --view-peer go together")
	case a.has("to") && a.has("layout"):
		return errors.New("with --view-to the other machine's own layout file is used: drop --view-layout")
	case a.has("expect") && !fleetview.ValidTag(a.expect):
		return errors.New("--view-expect is the tag that layout-show prints (32 characters, or none)")
	case a.has("label") && !fleet.ValidLabel(a.label):
		return errors.New("--view-label must be one of " + strings.Join(fleet.Labels, ", ") + ", or empty for machines without one")
	case a.has("day") && (!fleetview.ValidDay(from) || !fleetview.ValidDay(to) || from > to):
		return errors.New("--view-day must be a day such as 2026-12-26, or 2026-12-01..2026-12-26")
	case a.has("model") && fleetview.CleanModel(a.model) != a.model:
		return errors.New("--view-model is no model name")
	case a.has("share") && a.share != "layout" && a.share != "usage" && a.share != "layout,usage":
		return errors.New("--view-share must be layout, usage or layout,usage")
	case a.changes && a.share == "usage", a.has("layout") && a.op == "serve" && a.share == "usage", a.has("usage") && a.op == "serve" && a.share == "layout":
		return errors.New("an argument belongs to a view that --view-share does not name")
	case a.has("interval") && a.op == "layout-watch" && (a.interval < time.Second || a.interval > time.Hour):
		return errors.New("--view-interval must be between 1s and 1h")
	case a.has("interval") && a.op == "usage-sync" && (a.interval < 30*time.Second || a.interval > 24*time.Hour):
		return errors.New("--view-interval must be between 30s and 24h")
	}
	return nil
}

// days splits --view-day.
func (a *viewFlags) days() (from, to string) {
	from, to, ok := strings.Cut(a.day, "..")
	if !ok {
		to = from
	}
	return from, to
}

// viewCall is one run of --view-op.
type viewCall struct {
	viewFlags
	id     *node.Identity // nil for an action on this machine's own layout file
	keeper *fleet.Keeper
	ls     *fleetview.LayoutStore
	us     *fleetview.UsageStore
	out    io.Writer
	err    io.Writer
}

// viewRun runs one action and returns the exit code. SIGINT and SIGTERM end it.
func viewRun(a viewFlags, f fleetFlags, configPath string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return viewRunCtx(ctx, a, f, configPath, stdout, stderr)
}

func viewRunCtx(ctx context.Context, a viewFlags, f fleetFlags, configPath string, stdout, stderr io.Writer) int {
	stderr = &lockedWriter{w: stderr}
	bad := func(err error) int { fmt.Fprintln(stderr, "view:", err); return 2 }
	if err := a.check(f); err != nil {
		return bad(err)
	}
	c := &viewCall{viewFlags: a, out: &lockedWriter{w: stdout}, err: stderr}
	remote := a.has("to")
	needsKey := remote || a.op == "serve" || a.op == "usage-show"
	switch {
	case !needsKey && (configPath != "" || f.key != "" || f.id != ""):
		return bad(errors.New(a.op + " on this machine's own layout takes no --config, --fleet-key or --fleet-id"))
	case !needsKey && a.layout == "" && f.log == "":
		return bad(errors.New("give --view-layout, or --fleet-log to use the file next to it"))
	case needsKey && f.log == "":
		return bad(errors.New(a.op + " needs --fleet-log, this machine's copy of the fleet log (p2pnode --fleet-op sync)"))
	case needsKey && (configPath != "") == (f.key != ""):
		return bad(errors.New("give either --config (its identity_key_file is used) or --fleet-key"))
	}
	beside := func(name string) string { return filepath.Join(filepath.Dir(f.log), name) }
	if needsKey {
		if configPath != "" {
			cfg, err := node.LoadConfig(configPath)
			if err != nil {
				return bad(err)
			}
			f.key = cfg.IdentityKeyFile
			if a.usage == "" {
				a.usage = cfg.FleetUsageFile
			}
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
	}
	if a.layout == "" {
		a.layout = beside("fleet-layout.json")
	}
	if a.usage == "" {
		a.usage = beside("fleet-usage.json")
	}
	var err error
	if c.ls, err = fleetview.NewLayoutStore(a.layout); err == nil {
		c.us, err = fleetview.NewUsageStore(a.usage)
	}
	if err != nil {
		return bad(err)
	}
	switch a.op {
	case "layout-show":
		var l *fleetview.Layout
		if l, err = c.load(ctx); err == nil {
			c.emitLayout(l)
		}
	case "layout-set", "layout-remove":
		err = c.edit(ctx)
	case "layout-put":
		err = c.put(ctx)
	case "layout-watch":
		err = c.watch(ctx)
	case "usage-show":
		err = c.show()
	case "usage-sync":
		err = c.sync(ctx)
	case "serve":
		err = c.serve(ctx)
	}
	if err != nil {
		if errors.Is(err, errViewArgs) {
			return bad(err)
		}
		c.refused(err)
		return 1
	}
	return 0
}

// errViewArgs marks an argument that turned out to be wrong only after a file was read.
var errViewArgs = errors.New("bad argument")

func (c *viewCall) emit(v map[string]any) {
	v["action"] = c.op
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	if c.interval != 0 || c.op == "layout-watch" { // an action that goes on prints one line each time
		b, _ := json.Marshal(v)
		fmt.Fprintln(c.out, string(b))
		return
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Fprintln(c.out, string(b))
}

func (c *viewCall) refused(err error) {
	fmt.Fprintln(c.err, "view:", err)
	c.emit(map[string]any{"ok": false, "word": fleetview.Word(err), "message": err.Error()})
}

func (c *viewCall) emitLayout(l *fleetview.Layout) {
	c.emit(map[string]any{"layout": l, "tag": l.Tag()})
}

// client returns the way to the machine --view-to names.
//
// Security: a key or an id only, never a label: any member can give any device any label (CWE-290). The address must be a
// literal loopback address, the near end of a port forward (CWE-668, CWE-918).
func (c *viewCall) client() (*fleetview.Client, error) {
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
	if b, err := hex.DecodeString(key); err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%w: --view-to is no device of this fleet: use a key (64 characters) or an id (40 characters) from p2pnode --fleet-op devices", errViewArgs)
	}
	ap, err := netip.ParseAddrPort(c.peer)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, fmt.Errorf("%w: --view-peer must be a loopback address such as 127.0.0.1:7950, the --listen address of p2preach forward", errViewArgs)
	}
	return &fleetview.Client{Key: c.id.Priv, Fleet: c.keeper, To: key, Now: time.Now, Dial: func(ctx context.Context) (net.Conn, error) {
		conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", ap.String())
		if err != nil {
			return nil, errors.New("nothing answers at " + ap.String() + ": is p2preach forward running there?")
		}
		return conn, nil
	}}, nil
}

// load returns the layout of this machine, or of the one --view-to names.
func (c *viewCall) load(ctx context.Context) (*fleetview.Layout, error) {
	if !c.has("to") {
		return c.ls.Load()
	}
	cl, err := c.client()
	if err != nil {
		return nil, err
	}
	return cl.GetLayout(ctx)
}

func (c *viewCall) store(ctx context.Context, expect string, l *fleetview.Layout) (*fleetview.Layout, error) {
	if !c.has("to") {
		return c.ls.Put(expect, l, time.Now(), nil)
	}
	cl, err := c.client()
	if err != nil {
		return nil, err
	}
	return cl.PutLayout(ctx, expect, l)
}

// edit is layout-set and layout-remove.
//
// The change is made to the newest layout. When another client was faster, it is made again to what that client left, so
// both changes stay. With --view-expect the person asked for exactly one version, and then a faster client ends it.
func (c *viewCall) edit(ctx context.Context) error {
	e := fleetview.Edit{Workspace: c.workspace, Tab: c.tab, Title: c.title, State: c.state, Remove: c.op == "layout-remove"}
	for _, n := range []string{"tab", "title", "state"} {
		if c.has(n) && map[string]string{"tab": c.tab, "title": c.title, "state": c.state}[n] == "" {
			return fmt.Errorf("%w: --view-%s is empty", errViewArgs, n) // else "remove this tab" would remove the workspace
		}
	}
	for try := 0; ; try++ {
		l, err := c.load(ctx)
		if err != nil {
			return err
		}
		expect := l.Tag()
		if c.has("expect") {
			expect = c.expect
		}
		next, err := e.Apply(l)
		if err != nil {
			return err
		}
		if l, err = c.store(ctx, expect, next); err == nil {
			c.emitLayout(l)
			return nil
		}
		if fleetview.Word(err) != fleetview.RefusedConflict || c.has("expect") || try == 20 {
			return err
		}
	}
}

// put is layout-put.
func (c *viewCall) put(ctx context.Context) error {
	f, err := os.Open(c.file)
	if err != nil {
		return fmt.Errorf("%w: --view-in cannot be read", errViewArgs)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4*fleetview.MaxLayout+1))
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("%w: --view-in cannot be read", errViewArgs)
	}
	var small bytes.Buffer // the limit counts the document, not the spaces a person's editor puts in
	if json.Compact(&small, b) != nil {
		return fmt.Errorf("%w: --view-in is not JSON", errViewArgs)
	}
	next, err := fleetview.ParseLayout(small.Bytes())
	if err != nil {
		return err
	}
	l, err := c.store(ctx, c.expect, next)
	if err != nil {
		return err
	}
	c.emitLayout(l)
	return nil
}

// watch prints the layout now and after every change. A look that fails is reported once; the next one still happens,
// but not after this or the other machine left the fleet.
func (c *viewCall) watch(ctx context.Context) error {
	every := c.interval
	if every == 0 {
		every = 5 * time.Second
	}
	shown, trouble := "", ""
	for {
		l, err := c.load(ctx)
		switch word := fleetview.Word(err); {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, errViewArgs), final(word):
			return err
		case err != nil && word != trouble:
			trouble = word
			c.refused(err)
		case err == nil:
			if tag := l.Tag(); tag != shown || trouble != "" {
				shown, trouble = tag, ""
				c.emitLayout(l)
			}
		}
		if !wait(ctx, every) {
			return nil
		}
	}
}

// final reports whether a refusal will not go away by trying again.
func final(word string) bool {
	return word == fleetview.RefusedRemoved || word == fleetview.RefusedSelf || word == fleetview.RefusedNotMember || word == fleetview.RefusedNotShared
}

// wait returns false when ctx ended first.
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// show is usage-show.
func (c *viewCall) show() error {
	l, err := c.keeper.Load(time.Now())
	if err != nil {
		return err
	}
	own, from, err := c.us.Load()
	if err != nil {
		return err
	}
	lo, hi := c.days()
	rep := fleetview.NewReport(own, from, l, hex.EncodeToString(c.id.Pub), fleetview.Filter{Label: c.label, HaveLabel: c.has("label"), From: lo, To: hi, Model: c.model}, time.Now())
	for _, m := range rep.Machines {
		if m.Standing == fleetview.StandingRemoved {
			fmt.Fprintf(c.err, "view: device %s was removed from the fleet; its numbers are listed, but not in the totals\n", m.ID[:12])
		}
	}
	c.emit(map[string]any{"usage": rep})
	return nil
}

// sync is usage-sync: once, or every --view-interval until stopped.
func (c *viewCall) sync(ctx context.Context) error {
	for {
		cl, err := c.client()
		if err == nil {
			var did *fleetview.Synced
			if did, err = cl.SyncUsage(ctx, c.us); err == nil {
				c.emit(map[string]any{"device": cl.To, "sent": did.Sent, "received": did.Received})
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && (c.interval == 0 || errors.Is(err, errViewArgs) || final(fleetview.Word(err))) {
			return err
		}
		if err != nil {
			c.refused(err)
		}
		if c.interval == 0 || !wait(ctx, c.interval) {
			return nil
		}
	}
}

// serve is serve.
func (c *viewCall) serve(ctx context.Context) error {
	ln, err := reach.ListenLoopback(c.listen)
	if err != nil {
		return fmt.Errorf("%w: --view-listen must be a free loopback address such as 127.0.0.1:7949", errViewArgs)
	}
	// The time in front of an audit line is this machine's (NIST AU-8); the line itself holds fixed words and short ids.
	s := &fleetview.Server{Key: c.id.Priv, Fleet: c.keeper, Changes: c.changes, Now: time.Now,
		Audit: func(line string) { fmt.Fprintln(c.err, time.Now().UTC().Format(time.RFC3339), line) }}
	if strings.Contains(c.share, fleetview.ViewLayout) {
		s.Layout = c.ls
	}
	if strings.Contains(c.share, fleetview.ViewUsage) {
		s.Usage = c.us
	}
	c.emit(map[string]any{"listening": ln.Addr().String(), "share": strings.Split(c.share, ","), "changes": c.changes})
	return s.Serve(ctx, ln)
}
