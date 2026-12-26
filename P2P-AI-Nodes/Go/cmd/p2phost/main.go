// Command p2phost publishes static sites and keeps private files on other people's computers, and lends a computer for
// that (docs/commands/p2phost.md; feature page docs/features/peer-hosting.md).
//
// For owners (every command takes --home DIR, the folder with the owner's secret):
//
//	p2phost init                                   make the folder and its secret; print the key a provider needs
//	p2phost provider list|add PEER|remove PEER|copies N|relay URL|no-relays
//	p2phost publish  --site NAME --dir DIR [--fallback FILE | --not-found FILE] [--days N] [--note TEXT] [--reviewed FILE]...
//	p2phost preview  --site NAME [--listen ADDR]   show a release in your own browser, on this computer only
//	p2phost sites                                  list the sites and their newest release
//	p2phost releases --site NAME
//	p2phost rollback --site NAME --to N [--days N]
//	p2phost put      --file FILE [--name NAME]     encrypt a private file
//	p2phost files | get --name NAME --out FILE | forget --name NAME
//	p2phost push                                   bring all providers up to date
//	p2phost check    [--samples N]                 ask every provider for random blocks and check them
//	p2phost recover                                get the list of private files back from the providers
//	p2phost page new|list|show|edit|sync|invite|join|remove|export|publish|leave
//	                                               pages that several people write together (page.go)
//
// For providers:
//
//	p2phost key   --config FILE                    print the provider's key (made at the first use)
//	p2phost serve --config FILE [--with-parent]    lend this computer within the limits of the settings file
//	p2phost status --config FILE                   what is stored and sent now, and whether the settings are valid
//	p2phost limits [--file FILE]                   check the limits file of this computer and show what it allows now
//	p2phost reports --config FILE                  what visitors reported, and what you refused
//	p2phost refuse --config FILE --site ID [--note TEXT] | allow --site ID | dismiss --site ID
//
// --with-parent (serve, preview) ends the program when its standard input closes. The desktop app uses it, so that nothing keeps
// running after the app ended in any way (CWE-404).
//
// Exit codes: 0 done; 1 it failed, or a provider failed in push or check; 2 wrong use. Output is JSON on stdout.
//
// Security: an ordinary user is enough (CWE-250). Secrets live in files that only their owner can read and are never printed or
// taken as arguments (CWE-214, CWE-532). No listener is open to other computers unless the settings say so (NIST CM-7).
//
// Dependencies: Go standard library, internal/peerhost.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/peerhost"
)

var errUsage = errors.New("usage")

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := run(ctx, os.Args[1:])
	switch {
	case err == nil:
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func wrong(text string) error { return fmt.Errorf("%w: %s (docs/commands/p2phost.md)", errUsage, text) }

func show(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// run is main without the exit codes, so tests can call it.
func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return wrong("p2phost init|provider|publish|preview|sites|releases|rollback|put|files|get|forget|push|check|bill|recover|page|key|serve|status|limits|reports|refuse|allow|dismiss")
	}
	cmd := args[0]
	if cmd == "page" {
		return page(ctx, args[1:], os.Stdin)
	}
	fs := flag.NewFlagSet("p2phost "+cmd, flag.ContinueOnError)
	withParent := fs.Bool("with-parent", false, "end when standard input closes (serve and preview)")
	if cmd == "limits" {
		file := fs.String("file", "", "limits file (default: the one all programs use)")
		if err := parse(fs, args[1:], 0); err != nil {
			return err
		}
		return limits(*file)
	}
	if slices.Contains([]string{"serve", "key", "status", "reports", "refuse", "allow", "dismiss"}, cmd) {
		config := fs.String("config", "", "settings file of the provider")
		site := fs.String("site", "", "site id (refuse, allow, dismiss)")
		note := fs.String("note", "", "why, for your own list (refuse)")
		if err := parse(fs, args[1:], 0); err != nil {
			return err
		}
		if *withParent {
			ctx = untilClosed(ctx, os.Stdin)
		}
		return provide(ctx, cmd, *config, *site, *note)
	}
	home := fs.String("home", defaultHome(), "folder with the owner's secret")
	site := fs.String("site", "", "name of the site")
	dir := fs.String("dir", "", "folder to publish")
	fallback := fs.String("fallback", "", "file that answers every unknown address (one-page apps)")
	notFound := fs.String("not-found", "", "file for unknown addresses (default 404.html when there is one)")
	days := fs.Int("days", 180, "days until the release ends (1-400)")
	note := fs.String("note", "", "a note for your own history")
	var reviewed multi
	fs.Var(&reviewed, "reviewed", "a file you looked at and want to publish although the scan stopped it (repeat)")
	listen := fs.String("listen", "127.0.0.1:7745", "address of the preview, on this computer")
	to := fs.Int64("to", 0, "release number to go back to")
	file := fs.String("file", "", "file to encrypt and keep")
	name := fs.String("name", "", "name in the list of private files")
	out := fs.String("out", "", "new file to write")
	samples := fs.Int("samples", 16, "blocks to ask each provider for (1-1000)")
	relayCA := fs.String("relay-ca", "", "certificate file of a relay with a private CA")
	from := fs.String("from", "", "first day of the statement, such as 2026-12-01 (bill)")
	until := fs.String("until", "", "last day of the statement (bill; default yesterday)")
	details := fs.Bool("details", false, "show every day with the provider's signed price (bill)")
	extra := 0
	if cmd == "provider" {
		extra = 2
	}
	if err := parse(fs, args[1:], extra); err != nil {
		return err
	}
	if *home == "" {
		return wrong("--home is required")
	}
	h, err := peerhost.OpenHome(*home, cmd == "init")
	if err != nil {
		return err
	}
	// SECURITY: a command that changes files waits for, and then keeps out, every other program that does (CWE-362). Changing
	// the list of providers is one whole-file write that a running gateway reads again, so it needs no lock.
	if slices.Contains([]string{"publish", "rollback", "put", "forget", "recover", "push"}, cmd) {
		unlock, err := h.Lock()
		if err != nil {
			return err
		}
		defer unlock()
	}
	// connect is called only by the commands that talk to providers.
	connect := func() (peerhost.Connector, []*peerhost.Client, error) {
		p, err := h.Providers()
		if err != nil {
			return peerhost.Connector{}, nil, err
		}
		d, err := peerhost.RelayDialer(p.Relays, *relayCA, true)
		if err != nil {
			return peerhost.Connector{}, nil, err
		}
		c := h.Connector(d)
		var cs []*peerhost.Client
		for _, s := range p.Peers {
			peer, err := peerhost.ParsePeer(s)
			if err != nil {
				return c, nil, err
			}
			cs = append(cs, c.NewClient(peer))
		}
		return c, cs, nil
	}
	switch cmd {
	case "init":
		return show(map[string]string{"home": *home, "owner_key": h.DeviceKey(),
			"keep_safe": "owner.secret in this folder opens everything; copy it to a safe place"})
	case "provider":
		return providers(h, fs.Args())
	case "publish":
		if *site == "" || *dir == "" {
			return wrong("publish needs --site and --dir")
		}
		s, err := h.Publish(*site, *dir, peerhost.PublishOptions{NotFound: *notFound, Fallback: *fallback, Reviewed: reviewed, Days: *days, Note: *note})
		var found *peerhost.FoundSecrets
		if errors.As(err, &found) {
			rows := []map[string]any{}
			for _, f := range found.Findings { // SECURITY: the place and the kind only, never the text found (CWE-532)
				rows = append(rows, map[string]any{"file": f.Path, "line": f.Line, "kind": f.Kind})
			}
			if err := show(map[string]any{"stopped": rows}); err != nil {
				return err
			}
		}
		if err != nil {
			return err
		}
		return showSite(s)
	case "sites":
		ss, err := h.Sites()
		if err != nil {
			return err
		}
		rows := []map[string]any{}
		for _, s := range ss {
			r := s.Releases[len(s.Releases)-1]
			rows = append(rows, map[string]any{"site": s.Name, "id": s.ID, "release": r.Seq, "at": r.At, "files": r.Files, "size": r.Size, "note": r.Note})
		}
		return show(rows)
	case "releases":
		s, err := h.Site(*site)
		if err != nil {
			return err
		}
		return show(map[string]any{"site": s.Name, "id": s.ID, "releases": s.Releases})
	case "rollback":
		s, err := h.Rollback(*site, *to, *days)
		if err != nil {
			return err
		}
		return showSite(s)
	case "preview":
		if *withParent {
			ctx = untilClosed(ctx, os.Stdin)
		}
		return preview(ctx, h, *site, *listen)
	case "put":
		f, err := os.Open(*file)
		if err != nil {
			return errors.New("the file cannot be opened")
		}
		defer f.Close()
		if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
			return errors.New("only an ordinary file can be kept")
		}
		if *name == "" {
			*name = filepath.Base(*file)
		}
		v, err := h.Put(*name, f)
		if err != nil {
			return err
		}
		return show(map[string]any{"name": v.Name, "size": v.Size, "blocks": len(v.Blocks), "next": "p2phost push"})
	case "files":
		fs, err := h.Files()
		if err != nil {
			return err
		}
		rows := []map[string]any{}
		for _, f := range fs { // SECURITY: the file's key stays in vault.json (CWE-532)
			rows = append(rows, map[string]any{"name": f.Name, "size": f.Size, "added": f.Added, "blocks": len(f.Blocks)})
		}
		return show(rows)
	case "get":
		if *name == "" || *out == "" {
			return wrong("get needs --name and --out")
		}
		_, cs, err := connect()
		if err != nil {
			return err
		}
		if err := h.Fetch(ctx, *name, *out, cs); err != nil {
			return err
		}
		return show(map[string]string{"written": *out})
	case "bill":
		bills, err := h.Bills(*from, *until, *details)
		if err != nil {
			return err
		}
		return show(bills)
	case "forget":
		if err := h.Forget(*name); err != nil {
			return err
		}
		n, err := h.Tidy()
		if err != nil {
			return err
		}
		return show(map[string]any{"forgotten": *name, "blocks_removed_here": n, "next": "p2phost push"})
	case "recover":
		_, cs, err := connect()
		if err != nil {
			return err
		}
		n, err := h.Recover(ctx, cs)
		if err != nil {
			return err
		}
		return show(map[string]int{"private_files": n})
	case "push", "check":
		c, _, err := connect()
		if err != nil {
			return err
		}
		var rs []peerhost.Report
		if cmd == "push" {
			rs, err = h.Push(ctx, c)
		} else {
			rs, err = h.Check(ctx, c, *samples)
		}
		if err != nil {
			return err
		}
		if err := show(rs); err != nil {
			return err
		}
		if slices.ContainsFunc(rs, func(r peerhost.Report) bool { return !r.OK }) {
			return errors.New("not every provider is in order, see above")
		}
		return nil
	}
	return wrong("there is no command " + strconv.Quote(cmd))
}

func parse(fs *flag.FlagSet, args []string, extra int) error {
	fs.SetOutput(os.Stderr)
	// "provider add X --home D" and "provider --home D add X" both work: words before the first flag are set aside.
	var words []string
	for extra > 0 && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		words, args = append(words, args[0]), args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return wrong("a setting is not known or has a wrong value")
	}
	if len(words) > 0 {
		if fs.NArg() > 0 {
			return wrong("a word was not understood")
		}
		return fs.Parse(append([]string{"--"}, words...))
	}
	// SECURITY: a leftover word means the flags after it were not read; stop before doing anything (CWE-20).
	if fs.NArg() > extra {
		return wrong("a word was not understood")
	}
	return nil
}

func defaultHome() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "nexus-p2phost")
}

func showSite(s peerhost.Site) error {
	r := s.Releases[len(s.Releases)-1]
	return show(map[string]any{"site": s.Name, "id": s.ID, "release": r.Seq, "files": r.Files, "size": r.Size, "next": "p2phost push"})
}

func providers(h *peerhost.Home, words []string) error {
	p, err := h.Providers()
	if err != nil {
		return err
	}
	verb, arg := "list", ""
	if len(words) > 0 {
		verb = words[0]
	}
	if len(words) > 1 {
		arg = words[1]
	}
	switch {
	case verb == "list" && arg == "":
		return show(p)
	case verb == "add" && arg != "":
		p.Peers = append(p.Peers, arg)
	case verb == "remove" && arg != "":
		n := len(p.Peers)
		p.Peers = slices.DeleteFunc(p.Peers, func(s string) bool { return s == arg || strings.HasPrefix(s, arg+"@") })
		if len(p.Peers) == n {
			return errors.New("this provider is not in the list")
		}
	case verb == "copies":
		if p.Copies, err = strconv.Atoi(arg); err != nil {
			return wrong("copies needs a number")
		}
	case verb == "limit":
		// The most a provider may ask, in millionths of a dollar: for a GiB kept a day, and for a GiB sent.
		day, sent, ok := strings.Cut(arg, ",")
		a, err1 := strconv.ParseInt(day, 10, 64)
		b, err2 := strconv.ParseInt(sent, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			return wrong("limit needs two whole numbers such as 500,2000: millionths of a dollar for a GiB kept a day, and for a GiB sent")
		}
		p.Limit = peerhost.Prices{GiBDay: a, GiBSent: b}
	case verb == "relay" && arg != "":
		p.Relays = append(p.Relays, arg)
	case verb == "no-relays" && arg == "":
		p.Relays = nil
	default:
		return wrong("provider list|add PEER|remove PEER|copies N|limit DAY,SENT|relay URL|no-relays")
	}
	if err := h.SetProviders(p); err != nil {
		return err
	}
	return show(p)
}

func preview(ctx context.Context, h *peerhost.Home, site, listen string) error {
	host, _, err := net.SplitHostPort(listen)
	// SECURITY: a preview is for the person at this computer only (CWE-668).
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return wrong("a preview listens on this computer only, such as 127.0.0.1:7745")
	}
	s, handler, err := h.Preview(site, "localhost")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return errors.New("the preview address is in use")
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if err := show(map[string]string{"open": "http://" + s.ID + ".localhost:" + port + "/"}); err != nil {
		return err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// untilClosed returns a context that ends when r does. What arrives on r is thrown away.
func untilClosed(ctx context.Context, r io.Reader) context.Context {
	ctx, cancel := context.WithCancel(ctx)
	go func() { _, _ = io.Copy(io.Discard, r); cancel() }()
	return ctx
}

// limits checks the limits file of the whole computer (DSV-72) the way every lending program does, and shows what it allows
// now. file names another file to check, before it takes the place of the one in use. An invalid file is an error.
func limits(file string) error {
	var g *lendlimits.Guard
	var err error
	if file == "" {
		g, err = lendlimits.Open(nil)
	} else {
		if file, err = filepath.Abs(file); err != nil {
			return err
		}
		g, err = lendlimits.OpenFile(file, true, nil, nil)
	}
	if err != nil {
		return err
	}
	defer g.Close()
	refused := map[string]string{} // why each kind is not lent now; "" means that it is
	for _, s := range lendlimits.Services() {
		refused[s] = g.Refuse(s)
	}
	return show(map[string]any{"found": g.Found(), "refused": refused, "sent_today_bytes": g.SentToday(), "limits": g.Now()})
}

func provide(ctx context.Context, cmd, config, site, note string) error {
	if config == "" {
		return wrong(cmd + " needs --config")
	}
	s, err := peerhost.ReadSettings(config)
	if err != nil {
		return err
	}
	if cmd == "key" {
		k, err := peerhost.ProviderKey(s.State)
		if err != nil {
			return err
		}
		return show(map[string]string{"provider_key": fmt.Sprintf("%x", []byte(k)[32:])})
	}
	switch cmd {
	case "reports":
		rs, err := peerhost.Reports(s.State)
		if err != nil {
			return err
		}
		no, err := peerhost.Refusals(s.State)
		if err != nil {
			return err
		}
		return show(map[string]any{"reports": append([]peerhost.SiteReport{}, rs...), "refused": append([]peerhost.Refusal{}, no...)})
	case "refuse":
		err = peerhost.Refuse(s.State, site, note, time.Now())
	case "allow":
		err = peerhost.Allow(s.State, site)
	case "dismiss":
		err = peerhost.Dismiss(s.State, site)
	default:
		site = ""
	}
	if err != nil {
		return err
	}
	if site != "" {
		return show(map[string]string{"site": site, "done": cmd})
	}
	logf := log.New(os.Stderr, "", log.LstdFlags|log.LUTC).Printf
	if s.Lend, err = lendlimits.Open(logf); err != nil {
		return err
	}
	if cmd == "status" {
		u, err := peerhost.ReadUsage(s)
		if err != nil {
			return err
		}
		return show(u)
	}
	return peerhost.Serve(ctx, s, logf, func(r peerhost.Running) { _ = show(r) })
}
