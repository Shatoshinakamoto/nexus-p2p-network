package main

// share.go -- `p2pnode --share-op ACTION`: show a conversation with an agent to a guest, read-only (SHP-N13;
// docs/commands/p2pnode-share.md, docs/features/session-sharing.md).
//
//	prepare    read a conversation file, take secrets out and write a draft for the person to read and change
//	start      seal the draft for one or more guests, send it to a gateway and print one link for each
//	list       the shares of this machine
//	revoke     end one share, or all
//	view       the guest's side: read a link from standard input and print the conversation
//	guest-key  make a key of the guest's own, so that a link alone is not enough
//
// Inputs / trust boundaries: arguments and files come from the person at this machine; what is in a conversation, a link and
// everything from the network is untrusted and is judged in internal/convo and internal/convshare. Outputs: JSON on stdout
// (view: the conversation), words for the person on stderr.
//
// Security: nothing leaves that the person did not have in a file before their eyes and confirmed with "yes" (CWE-200,
// CWE-636); links and keys are read from standard input or a file, never from an argument, which other accounts can see
// (CWE-214); the guest's side has no way to write to the person or the agent. Exit codes: 0 done, 1 refused, unreachable
// or not confirmed, 2 bad arguments.

import (
	"bufio"
	"context"
	"crypto/x509"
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

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convshare"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

const sharePrefix = "share-"

// shareFlags are the --share-* arguments. set holds the names of the ones that were given, without the prefix.
type shareFlags struct {
	op, from, outFile, title, draft, gateway, ca, apiKeyFile, state, id, key, guestKey string
	guests, redact                                                                     stringList
	expires                                                                            time.Duration
	views                                                                              int
	tools, live, auto, apart, yes, json                                                bool
	set                                                                                []string
}

// shareArgs says for every action which arguments it takes; the ones before the "|" are needed.
var shareArgs = map[string]string{
	"prepare":   "from out | title redact tools",
	"start":     "draft gateway guest | guest-key expires views live auto redact tools key-apart ca api-key-file state yes",
	"list":      "| state",
	"revoke":    "id | state ca api-key-file",
	"view":      "| key ca api-key-file json",
	"guest-key": "out |",
}

func (a *shareFlags) register(fs *flag.FlagSet) {
	str := func(p *string, name, usage string) { fs.StringVar(p, sharePrefix+name, "", usage) }
	yes := func(p *bool, name, usage string) { fs.BoolVar(p, sharePrefix+name, false, usage) }
	str(&a.op, "op", "show a conversation with an agent to a guest, read-only: prepare, start, list, revoke, view or guest-key")
	str(&a.from, "from", "with prepare: the conversation file (JSON with \"messages\", or the JSON Lines file of a coding agent)")
	str(&a.outFile, "out", "with prepare: new file for the draft; with guest-key: new file for the private key")
	str(&a.title, "title", "with prepare: the title the guest sees, up to 120 characters")
	str(&a.draft, "draft", "with start: the draft that you have read")
	str(&a.gateway, "gateway", "with start: https address of a P2P-AI gateway that carries shares (GATEWAY_SETTINGS_SHARES)")
	str(&a.guestKey, "guest-key", "with start and one guest: file with the guest's card (nxg1...); the link then opens only with that guest's key")
	str(&a.ca, "ca", "PEM file with the certificate authority of the gateway (default: the system's)")
	str(&a.apiKeyFile, "api-key-file", "owner-only file with an API key, for a gateway that wants one (or set "+node.FleetAPIKeyEnv+")")
	str(&a.state, "state", "file with this machine's list of shares (default: p2pnode/shares.json in your configuration folder)")
	str(&a.id, "id", "with revoke: the start of the share's id, or all")
	str(&a.key, "key", "with view: the file of your own guest key")
	fs.Var(&a.guests, sharePrefix+"guest", "with start: a name for the guest, for your own list; repeat it for several guests, each gets a link of their own")
	fs.Var(&a.redact, sharePrefix+"redact", "with prepare and start: a word to take out, for example a name or a customer; can be repeated")
	fs.DurationVar(&a.expires, sharePrefix+"expires", 24*time.Hour, "with start: the share ends after this time, 5m to 720h")
	fs.IntVar(&a.views, sharePrefix+"views", 3, "with start: how often each link can be opened, 1 to 1000")
	yes(&a.tools, "tools", "also show the names of the tools that the agent used (never what they answered)")
	yes(&a.live, "live", "with start: go on and share new messages, each batch after your yes, until you stop")
	yes(&a.auto, "auto", "with --share-live: do not ask; new messages in which something had to be taken out are held back")
	yes(&a.apart, "key-apart", "with start: print the key next to the link and not in it, to send it another way")
	yes(&a.yes, "yes", "with start: do not ask (for scripts)")
	yes(&a.json, "json", "with view: print one JSON object per part")
}

// given notes which --share-* arguments were on the command line. Call it after fs.Parse.
func (a *shareFlags) given(fs *flag.FlagSet) bool {
	fs.Visit(func(f *flag.Flag) {
		if n, ok := strings.CutPrefix(f.Name, sharePrefix); ok {
			a.set = append(a.set, n)
		}
	})
	return len(a.set) > 0
}

// check holds the arguments to shareArgs and to their own rules.
func (a *shareFlags) check() error {
	spec, ok := shareArgs[a.op]
	if !ok {
		return errors.New("--share-op must be prepare, start, list, revoke, view or guest-key")
	}
	needed, more, _ := strings.Cut(spec, "|")
	for _, n := range strings.Fields(needed) {
		if !slices.Contains(a.set, n) {
			return fmt.Errorf("%s needs --share-%s", a.op, n)
		}
	}
	for _, n := range a.set {
		if n != "op" && !slices.Contains(strings.Fields(needed+more), n) {
			return fmt.Errorf("%s takes no --share-%s", a.op, n)
		}
	}
	for _, g := range a.guests {
		if g == "" || convo.PlainLine(g, 80) != g {
			return errors.New("--share-guest is a name of 1 to 80 characters")
		}
	}
	switch {
	case a.op != "start":
	case a.expires < 5*time.Minute || a.expires > 720*time.Hour:
		return errors.New("--share-expires must be between 5m and 720h (30 days)")
	case a.views < 1 || a.views > 1000:
		return errors.New("--share-views must be between 1 and 1000")
	case len(a.guests) > 10:
		return errors.New("at most 10 guests at once")
	case a.guestKey != "" && len(a.guests) != 1:
		return errors.New("--share-guest-key goes with exactly one --share-guest")
	case a.auto && !a.live:
		return errors.New("--share-auto needs --share-live")
	case a.live && !a.auto && a.yes:
		return errors.New("--share-yes answers one question, and --share-live asks for every batch: add --share-auto, or leave --share-yes out")
	}
	if a.op == "revoke" && a.id != "all" && (len(a.id) < 4 || strings.Trim(a.id, "0123456789abcdef") != "") {
		return errors.New("--share-id is at least 4 characters of an id from --share-op list, or all")
	}
	return nil
}

// shareCall is one run of --share-op.
type shareCall struct {
	shareFlags
	in  *bufio.Reader
	out io.Writer
	err io.Writer
}

func shareRun(a shareFlags, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return shareRunCtx(ctx, a, stdin, stdout, stderr)
}

func shareRunCtx(ctx context.Context, a shareFlags, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &shareCall{shareFlags: a, in: bufio.NewReader(stdin), out: &lockedWriter{w: stdout}, err: &lockedWriter{w: stderr}}
	if err := a.check(); err != nil {
		c.say("%s", err)
		return 2
	}
	err := map[string]func(context.Context) error{"prepare": c.prepare, "start": c.start, "list": c.list, "revoke": c.revoke, "view": c.view, "guest-key": c.newKey}[a.op](ctx)
	if err != nil {
		c.say("%s", err)
		if a.op != "view" || a.json {
			c.emit(map[string]any{"ok": false, "message": err.Error()})
		}
		return 1
	}
	return 0
}

func (c *shareCall) say(format string, args ...any) {
	fmt.Fprintf(c.err, "share: "+format+"\n", args...)
}

func (c *shareCall) emit(v map[string]any) {
	v["action"] = c.op
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Fprintln(c.out, string(b))
}

// line reads one line of standard input. Windows PowerShell puts a byte-order mark before text that it pipes, under
// some code pages: it is not part of what the person typed or pasted.
func (c *shareCall) line() string {
	line, _ := c.in.ReadString('\n')
	return strings.TrimPrefix(line, "\ufeff")
}

// answer reads one line from the person.
func (c *shareCall) answer() string {
	line := c.line()
	return strings.ToLower(strings.TrimSpace(line))
}

func (c *shareCall) openList() (*convshare.List, error) {
	if c.state == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, errors.New("give --share-state: this account has no configuration folder")
		}
		dir = filepath.Join(dir, "p2pnode")
		if c.op == "start" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, errors.New("the configuration folder cannot be made: give --share-state")
			}
		}
		c.state = filepath.Join(dir, "shares.json")
	}
	return convshare.OpenList(c.state)
}

func (c *shareCall) carrier(base string) (*convshare.Carrier, error) {
	var roots *x509.CertPool
	key := ""
	var err error
	if c.ca != "" {
		if roots, err = reach.LoadCAFile(c.ca); err != nil {
			return nil, errors.New("--share-ca holds no certificate")
		}
	}
	if c.apiKeyFile != "" || os.Getenv(node.FleetAPIKeyEnv) != "" {
		if key, err = node.ReadFleetAPIKey(c.apiKeyFile); err != nil {
			return nil, err
		}
	}
	return convshare.NewCarrier(base, key, roots)
}

func taken(kinds map[string]int) string {
	var out []string
	for k, n := range kinds {
		out = append(out, fmt.Sprintf("%s (%d)", k, n))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func who(role string) string {
	return map[string]string{convo.Person: "Person", convo.Agent: "Agent", convo.Tool: "Tool"}[role]
}

func printMessages(w io.Writer, msgs []convo.Message) {
	for _, m := range msgs {
		fmt.Fprintf(w, "%s: %s\n\n", who(m.Role), m.Text)
	}
}

// prepare is prepare.
func (c *shareCall) prepare(context.Context) error {
	cl, err := convo.NewCleaner(c.redact, c.tools)
	if err != nil {
		return err
	}
	d, left, kinds, err := convshare.Prepare(c.from, c.title, cl)
	if err != nil {
		return err
	}
	if err := d.Save(c.outFile); err != nil {
		return err
	}
	c.say("wrote %d messages to %s. READ IT NOW: only you know which names, addresses and numbers in it are private. Change or delete what the guest should not see, then run --share-op start", len(d.Messages), c.outFile)
	if len(kinds) > 0 {
		c.say("taken out already: %s", taken(kinds))
	}
	c.emit(map[string]any{"draft": c.outFile, "title": d.Title, "messages": len(d.Messages), "taken_out": kinds, "left_out": left})
	return nil
}

// start is start.
func (c *shareCall) start(ctx context.Context) error {
	cl, err := convo.NewCleaner(c.redact, c.tools)
	if err != nil {
		return err
	}
	d, err := convshare.LoadDraft(c.draft, cl)
	if err != nil {
		return err
	}
	car, err := c.carrier(c.gateway)
	if err != nil {
		return err
	}
	card, mark := "", ""
	if c.guestKey != "" {
		b, err := readSmall(c.guestKey)
		if err != nil {
			return errors.New("--share-guest-key cannot be read")
		}
		card = strings.TrimSpace(b)
		if mark, err = convshare.CardMark(card); err != nil {
			return err
		}
	}
	list, err := c.openList()
	if err != nil {
		return err
	}
	now := time.Now()
	s := &convshare.Sender{List: list, Carrier: car, Now: time.Now, Expires: now.Add(c.expires), Views: c.views, Live: c.live}
	// SECURITY: what is shown here is the draft itself, message by message; nothing else is sent.
	fmt.Fprintf(c.err, "--- %s ---\n\n", d.Title)
	printMessages(c.err, d.Messages)
	fmt.Fprintf(c.err, "--- end: %d messages ---\n  for:      %s, each with a link of their own\n  over:     %s (it carries the text encrypted and cannot read it)\n"+
		"  until:    %s, at most %d views for each link\n", len(d.Messages), strings.Join(c.guests, ", "), car.Base, s.Expires.UTC().Format("2006-01-02 15:04 UTC"), c.views)
	if mark != "" {
		fmt.Fprintf(c.err, "  key mark: %s (compare it with the guest: --share-op guest-key showed it there)\n", mark)
	}
	if c.live {
		fmt.Fprintf(c.err, "  live:     new messages of %s follow, %s\n", d.Source.File, map[bool]string{true: "WITHOUT asking you, except those in which something had to be taken out", false: "each batch after your yes"}[c.auto])
	}
	if !c.yes {
		fmt.Fprint(c.err, `Share all of this? Type "yes": `)
		if c.answer() != "yes" { // SECURITY: anything else, or no input, sends nothing (CWE-636)
			fmt.Fprintln(c.err)
			return errNotConfirmed
		}
	}
	var made []*convshare.Made
	var links []map[string]any
	for _, g := range c.guests {
		m, err := s.Start(ctx, d, convshare.Guest{Name: g, Card: card})
		if err != nil {
			if len(made) > 0 {
				c.say("the links printed above work; the share for %s could not be made", g)
				c.emit(map[string]any{"shares": links, "ok": false})
			}
			return err
		}
		made = append(made, m)
		l := map[string]any{"id": m.Share.ID, "guest": g, "link": m.Link.String(), "expires": m.Share.Expires, "views": c.views}
		if c.apart {
			l["link"], l["key"] = m.Link.Address(), m.Link.Key()
		}
		links = append(links, l)
	}
	c.emit(map[string]any{"shares": links, "live": c.live})
	c.say("whoever has a link can read the conversation: send each one only to its guest. End a share: p2pnode --share-op revoke --share-id %s", made[0].Share.ID[:8])
	if !c.live {
		return nil
	}
	c.say("sharing new messages until you press Ctrl-C")
	f := &convshare.Follower{Sender: s, Source: d.Source, Clean: cl, Say: func(t string) { c.say("%s", t) }, Allow: c.allow}
	return f.Follow(ctx, made)
}

// allow asks the person about new messages.
//
// Security: with --share-auto a batch in which the cleaner found something is held back, because where one secret was,
// another one may be that no rule knows (CWE-200).
func (c *shareCall) allow(ctx context.Context, msgs []convo.Message, kinds map[string]int) (bool, error) {
	fmt.Fprintf(c.err, "--- new: %d messages ---\n\n", len(msgs))
	printMessages(c.err, msgs)
	if len(kinds) > 0 {
		c.say("taken out: %s", taken(kinds))
	}
	if c.auto {
		if len(kinds) > 0 {
			c.say("held back: these messages are NOT shared")
		}
		return len(kinds) == 0, nil
	}
	fmt.Fprint(c.err, `Share these? "yes", "no" (leave them out) or "stop" (share nothing more): `)
	got := make(chan string, 1)
	go func() { got <- c.answer() }()
	select {
	case <-ctx.Done():
		return false, nil
	case a := <-got:
		switch a {
		case "yes", "y":
			return true, nil
		case "stop", "": // SECURITY: also the end of the input
			return false, errors.New("stopped: nothing more is shared")
		}
		return false, nil
	}
}

// list is list.
func (c *shareCall) list(context.Context) error {
	l, err := c.openList()
	if err != nil {
		return err
	}
	all, err := l.Shares()
	if err != nil {
		return err
	}
	out := []map[string]any{}
	for _, s := range all {
		st := s.Now(time.Now())
		c.say("%s %-9s for %s: %q, until %s", s.ID[:8], st, s.Guest, s.Title, time.Unix(s.Expires, 0).UTC().Format("2006-01-02 15:04 UTC"))
		// SECURITY: the places and the removal secret stay in the file (CWE-532).
		out = append(out, map[string]any{"id": s.ID, "guest": s.Guest, "title": s.Title, "gateway": s.Carrier, "state": st, "made": s.Made,
			"expires": s.Expires, "views": s.Views, "live": s.Live, "guest_key": s.Bound, "messages": s.Messages})
	}
	c.emit(map[string]any{"shares": out})
	return nil
}

// revoke is revoke.
func (c *shareCall) revoke(ctx context.Context) error {
	l, err := c.openList()
	if err != nil {
		return err
	}
	found, err := l.Find(c.id, time.Now())
	if err != nil {
		return err
	}
	var ended []string
	var bad error
	for _, s := range found {
		car, err := c.carrier(s.Carrier)
		if err == nil {
			err = l.End(ctx, car, s.ID, time.Now)
		}
		if err != nil {
			bad = errors.Join(bad, fmt.Errorf("%s for %s: %w", s.ID[:8], s.Guest, err))
			continue
		}
		ended = append(ended, s.ID)
		c.say("%s for %s is ended. What the guest has read already, they have", s.ID[:8], s.Guest)
	}
	if bad != nil {
		return bad
	}
	c.emit(map[string]any{"ended": ended})
	return nil
}

// readSmall reads a small text file.
func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 {
		return "", errors.New("the file is too large")
	}
	return string(b), nil
}

// view is view.
func (c *shareCall) view(ctx context.Context) error {
	private := ""
	if c.key != "" {
		f, err := fleet.OpenOwnerOnly(c.key) // SECURITY: a private key that others can read is refused (CWE-732)
		if err != nil {
			return errors.New("--share-key must be a plain file of yours that nobody else can read (chmod 600)")
		}
		b, err := io.ReadAll(io.LimitReader(f, 1024))
		_ = f.Close()
		if err != nil {
			return errors.New("--share-key cannot be read")
		}
		private = string(b)
	}
	fmt.Fprint(c.err, "Paste the link and press Enter: ")
	text := c.line()
	l, needKey, err := convshare.ParseLink(text, "")
	if err != nil {
		return err
	}
	if needKey {
		fmt.Fprint(c.err, "This link has no key in it. Paste the key (nxc1...) and press Enter: ")
		key := c.line()
		if l, needKey, err = convshare.ParseLink(text, key); err != nil || needKey {
			return errors.New("that is not the key of the link")
		}
	}
	fmt.Fprintln(c.err)
	car, err := c.carrier(l.Carrier)
	if err != nil {
		return err
	}
	v := &convshare.Viewer{Carrier: car, Link: l, Private: private, Now: time.Now, Show: func(p convshare.Part) error {
		if c.json {
			b, _ := json.Marshal(p)
			_, err := fmt.Fprintln(c.out, string(b))
			return err
		}
		if p.N == 0 {
			fmt.Fprintf(c.out, "%s\n(read-only, made %s, ends %s)\n\n", p.Title, time.Unix(p.Made, 0).UTC().Format("2006-01-02 15:04 UTC"),
				time.Unix(p.Expires, 0).UTC().Format("2006-01-02 15:04 UTC"))
			if p.Live {
				c.say("live: new messages appear here by themselves; Ctrl-C ends the view")
			}
		}
		printMessages(c.out, p.Messages)
		return nil
	}}
	end, err := v.View(ctx)
	if err != nil {
		return err
	}
	switch end {
	case convshare.EndStopped:
		c.say("nothing more is shared")
	case convshare.EndRevoked:
		c.say("the share was ended by the person who made it")
	case convshare.StateExpired:
		c.say("the share has expired")
	}
	return nil
}

// newKey is guest-key.
func (c *shareCall) newKey(context.Context) error {
	private, card, err := convshare.NewGuestKey()
	if err != nil {
		return err
	}
	mark, err := convshare.CardMark(card)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(c.outFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // SECURITY: never over a file or through a link (CWE-59)
	if err != nil {
		return errors.New("the key file could not be created (it must not exist yet)")
	}
	_, err = f.WriteString(private + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(c.outFile)
		return errors.New("the key file could not be written")
	}
	c.say("give the card to the person who shares with you, and compare the mark %s with them. Keep %s to yourself", mark, c.outFile)
	c.emit(map[string]any{"card": card, "mark": mark, "key_file": c.outFile})
	return nil
}
