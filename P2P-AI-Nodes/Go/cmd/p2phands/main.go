// Command p2phands runs remote hands of the embodied P2P-AI network from a terminal (rows EMB-43, ENW-6 and ENW-26 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; docs/commands/p2phands.md). Subcommands:
//
//	p2phands keygen  --out FILE                     new Ed25519 seed (64 hex, mode 0600); prints the public key
//	p2phands node-id --node-key FILE                the id a benchmark bundle must name for this node
//	p2phands serve   [flags]                        provider: advertise a body, run admitted tasks through an executor
//	p2phands request [flags]                        requester: sign a scope, submit it, send heartbeats, print the result
//	p2phands signal  [flags]                        send an event word to your other machines (signals.go)
//	p2phands listen  [flags]                        print the events your other machines send (signals.go)
//
// serve executors:
//
//	--executor dry   runs the steps listed in --steps FILE (JSON list of {intent, app, reversibility, handles}) through
//	                 the gate and does nothing else: proves admission, leases and stops without touching the screen.
//	                 It waits --dry-step-s seconds after each step (1 by default); a long wait gives a slow task.
//	--executor exec  starts --exec PROGRAM (argument list from --exec-arg, no shell) per task. The program reads one
//	                 JSON line {task_id, pack, skill, scope} on stdin, then for each step it is ABOUT to take writes
//	                 {"step": {intent, app, reversibility, handles}} and must wait for the answer line {"ok": true} or
//	                 {"ok": false, "error": "<word>"} before acting (with --yield-wait-s the answer may be
//	                 {"ok": false, "error": "resync", "resync": true}: the task was paused for the person; re-read
//	                 the screen and send the next step line, or exit); it ends with {"done": true, "receipt_digest": "<hex>"}.
//	                 This is the hook for NEXUS's UI Automation executor.
//
// serve offers the body for --offer-s seconds (2 hours by default, 8 at most) and ends when that time is over. A
// provider the gateway dropped meanwhile (the machine slept, the network was down) registers again for the rest of
// that time, under a new provider id that it prints. Ctrl-C or a stop signal ends serve and removes the
// registration at once.
//
// serve takes tasks only from the owner's own machines with --fleet-log and --fleet-id (ownmachines.go).
//
// serve checks a signed revocation list with --revocations and --revocations-key (revocations.go).
//
// Environment (secrets come from files, never flags):
//
//	P2P_HANDS_GATEWAY    gateway base URL (https; http only with --allow-http, INSECURE, DEV ONLY)
//	P2P_HANDS_KEY_FILE   file holding the gateway API key (mode 0600)
//
// Exit codes: 0 done; 1 runtime failure or a task that did not finish "done"; 2 bad usage or configuration.
//
// Security: deny by default (the owner names each capability, app and sandbox); every scope is re-verified and
// admitted by the local policy (embodiedscope); every step is gated; the executor program gets no shell and runs
// with the user's rights only, so run it as an unprivileged user (CWE-250, CWE-78); key and seed files must not be
// readable by others (CWE-732); key text is never printed (CWE-532); answers from the executor are bounded lines
// (CWE-400).
//
// Dependencies: Go standard library, embodiedscope, embodiedhands and internal/fleet (this module).
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "node-id":
		err = nodeID(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "request":
		err = request(os.Args[2:])
	case "signal":
		err = signalCmd(os.Args[2:])
	case "listen":
		err = listenCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "p2phands:", err)
		var u usageErr
		if errors.As(err, &u) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

type usageErr struct{ msg string }

func (u usageErr) Error() string { return u.msg }

func usage() {
	fmt.Fprintln(os.Stderr, "usage: p2phands keygen --out FILE | node-id --node-key FILE | serve [flags] | request [flags] | signal [flags] | listen [flags]  (see docs/commands/p2phands.md)")
	os.Exit(2)
}

// readSecret reads a small secret file and refuses one that others can read (CWE-732; not checked on Windows,
// where the folder ACL decides).
func readSecret(path string) (string, error) {
	if path == "" {
		return "", usageErr{"a key file is required"}
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", usageErr{path + " must not be readable by group or others (chmod 600)"}
	}
	if st.Size() > 4096 {
		return "", usageErr{path + " is too large for a key file"}
	}
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func readSeed(path string) (ed25519.PrivateKey, error) {
	s, err := readSecret(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, usageErr{path + " must hold 64 hex characters (p2phands keygen)"}
	}
	return ed25519.NewKeyFromSeed(b), nil
}

func pubHex(k ed25519.PrivateKey) string { return hex.EncodeToString(k.Public().(ed25519.PublicKey)) }

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "file to write the seed to (must not exist)")
	if err := fs.Parse(args); err != nil || *out == "" {
		return usageErr{"keygen needs --out FILE"}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil { // SECURITY: CSPRNG (CWE-338)
		return err
	}
	// SECURITY: O_EXCL so an existing key is never overwritten; owner-only mode (CWE-732).
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(hex.EncodeToString(seed) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Println(pubHex(ed25519.NewKeyFromSeed(seed)))
	return nil
}

// minScoreFrom turns `--min-score BENCHMARK:LIMIT` into the min_score object of a task (ENW-22). The limit is a
// minimum, or a maximum for benchmarks where lower is better; the gateway knows which and refuses the wrong one.
// SECURITY: the benchmark id is an allow-listed word and the limit a bounded number (CWE-20); the gateway
// validates both again.
func minScoreFrom(v string) (map[string]any, error) {
	name, lim, ok := strings.Cut(v, ":")
	n, err := strconv.ParseFloat(lim, 64)
	if !ok || !benchIDRe.MatchString(name) || err != nil || math.IsNaN(n) || math.Abs(n) > 1e6 {
		return nil, usageErr{"--min-score must be BENCHMARK:LIMIT, e.g. gsm8k:0.7"}
	}
	key := "min"
	if lower, known := sharepkg.BenchKnown(name); known && lower {
		key = "max"
	}
	return map[string]any{"benchmark": name, key: n}, nil
}

var benchIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// nodeID prints the 40-hex id a benchmark host bundle must name for this hands node (ENW-22): pass it to
// `p2pbench host-card --node-id`. Only public values are printed; the seed never is (CWE-532).
func nodeID(args []string) error {
	fs := flag.NewFlagSet("node-id", flag.ContinueOnError)
	nodeKey := fs.String("node-key", "", "node seed file (p2phands keygen)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usageErr{"node-id needs --node-key FILE"}
	}
	seed, err := readSeed(*nodeKey)
	if err != nil {
		return err
	}
	fmt.Println(embodiedhands.HandsNodeID(pubHex(seed)))
	return nil
}

// executorScoreFrom reads the benchmark host bundle file of `serve --executor-score` (ENW-22) and signs it for
// this node. path "" = no score. The file is the owner's but is verified before use; it holds signed public
// records only, no secret. Errors are fixed words from embodiedhands.NewExecutorScore.
func executorScoreFrom(path string, seed ed25519.PrivateKey) (*embodiedhands.ExecutorScore, error) {
	if path == "" {
		return nil, nil
	}
	st, err := os.Lstat(path)
	// SECURITY: a regular file of bounded size only (CWE-59, CWE-400).
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2*embodiedhands.MaxExecutorBundleBytes {
		return nil, usageErr{"--executor-score must be a bundle file from p2pbench host-card (at most 256 KiB)"}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, usageErr{"--executor-score: cannot read the file"}
	}
	x, err := embodiedhands.NewExecutorScore(b, seed.Seed())
	if err != nil {
		return nil, usageErr{"--executor-score refused: " + err.Error() + " (make it with p2pbench host-card --node-id $(p2phands node-id ...))"}
	}
	return x, nil
}

func gatewayFromEnv(allowHTTP bool) (string, string, error) {
	gw := strings.TrimSpace(os.Getenv("P2P_HANDS_GATEWAY"))
	if gw == "" {
		return "", "", usageErr{"set P2P_HANDS_GATEWAY"}
	}
	if !strings.HasPrefix(gw, "https://") && !(allowHTTP && strings.HasPrefix(gw, "http://")) {
		return "", "", usageErr{"P2P_HANDS_GATEWAY must be https (http only with --allow-http, INSECURE, DEV ONLY)"}
	}
	key, err := readSecret(os.Getenv("P2P_HANDS_KEY_FILE"))
	return gw, key, err
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ---- serve

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	nodeKey := fs.String("node-key", "", "node seed file (p2phands keygen)")
	capability := fs.String("capability", "desktop.app", "capability to offer (embodiedscope menu)")
	apps := fs.String("apps", "", "comma-separated app ids the owner allows")
	sandboxes := fs.String("sandboxes", "vm", "comma-separated sandbox kinds this machine provides")
	osName := fs.String("os", "windows", "os label, e.g. windows:11")
	requesters := fs.String("requesters", "", "optional comma-separated requester public keys (only these are accepted)")
	fleetLog := fs.String("fleet-log", "", "take tasks only from the machines on this device list (p2pnode --fleet-op keep --fleet-log); needs --fleet-id")
	fleetID := fs.String("fleet-id", "", "the fleet id (64 hex) the device list must have")
	fleetLabel := fs.String("fleet-label", "", "with --fleet-log: only from machines with this label")
	executor := fs.String("executor", "dry", "dry | exec")
	steps := fs.String("steps", "", "dry: JSON file with the steps to gate")
	dryStepS := fs.Int("dry-step-s", 1, "dry: seconds to wait after each allowed step (0-600); a long wait makes a slow task for tests")
	prog := fs.String("exec", "", "exec: program to start per task (absolute path)")
	var progArgs multi
	fs.Var(&progArgs, "exec-arg", "exec: one argument for the program (repeat)")
	once := fs.Bool("once", false, "handle the tasks of one poll and exit")
	allowHTTP := fs.Bool("allow-http", false, "allow a plain-http gateway (INSECURE, DEV ONLY)")
	yieldIdle := fs.Int("yield-idle-s", 0, "people first: yield while the keyboard or mouse was used in the last N seconds (5-3600, Windows; 0 = off)")
	presenceFile := fs.String("presence-file", "", "people first: yield while this file exists (absolute path; any OS)")
	yieldWait := fs.Int("yield-wait-s", 0, "yield and resume: pause a running task up to N seconds in total while the person is there, then resume (5-600; 0 = stop at once; needs --yield-idle-s or --presence-file)")
	execScore := fs.String("executor-score", "", "benchmark host bundle of the executor's fallback model (p2pbench host-card; needs GATEWAY_BENCH_HOSTS=on)")
	offerS := fs.Int("offer-s", 7200, "how long the body is offered, in seconds (60-28800); serve ends when the time is over")
	revFrom := fs.String("revocations", "", "signed revocation list of the master: https address or absolute file path; tasks then need a fresh list")
	revKeys := fs.String("revocations-key", "", "comma-separated Ed25519 public keys (hex) of the master that signs the revocation list")
	revAge := fs.Int("revocations-max-age-s", 3600, "how old the newest revocation list may be, in seconds (60-86400)")
	if err := fs.Parse(args); err != nil {
		return usageErr{err.Error()}
	}
	revs, err := newRevocationSource(*revFrom, *revKeys, *revAge, *allowHTTP)
	if err != nil {
		return err
	}
	// SECURITY: an offer always has an end the owner chose (CWE-613); the range is the gateway's own (CWE-20).
	if *offerS < 60 || *offerS > 28800 {
		return usageErr{"--offer-s must be from 60 to 28800 (8 hours)"}
	}
	if *dryStepS < 0 || *dryStepS > 600 {
		return usageErr{"--dry-step-s must be from 0 to 600"}
	}
	presence, err := presenceFrom(*yieldIdle, *presenceFile)
	if err != nil {
		return err
	}
	// SECURITY: allow-list of the pause length (CWE-20); a pause without a presence check could never happen.
	if *yieldWait != 0 && (*yieldWait < 5 || *yieldWait > 600 || presence == nil) {
		return usageErr{"--yield-wait-s must be 0 or from 5 to 600, and needs --yield-idle-s or --presence-file"}
	}
	gw, key, err := gatewayFromEnv(*allowHTTP)
	if err != nil {
		return err
	}
	seed, err := readSeed(*nodeKey)
	if err != nil {
		return err
	}
	node := pubHex(seed)
	score, err := executorScoreFrom(*execScore, seed)
	if err != nil {
		return err
	}
	appList, sbList := split(*apps), split(*sandboxes)
	if len(appList) == 0 {
		return usageErr{"--apps is required: the owner names every app remote hands may use"}
	}
	var ex embodiedhands.Executor
	switch *executor {
	case "dry":
		var st []embodiedscope.Step
		if *steps != "" {
			b, err := os.ReadFile(*steps)
			if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &st) != nil {
				return usageErr{"--steps must be a JSON list of steps (at most 1 MiB)"}
			}
		}
		ex = dryExec{steps: st, wait: time.Duration(*dryStepS) * time.Second}
	case "exec":
		if *prog == "" || !strings.ContainsAny(*prog, `/\`) {
			return usageErr{"--exec needs an absolute program path"}
		}
		ex = progExec{path: *prog, args: progArgs}
	default:
		return usageErr{"--executor must be dry or exec"}
	}
	lend, err := lendlimits.Open(func(f string, a ...any) { fmt.Fprintf(os.Stderr, "p2phands: "+f+"\n", a...) })
	if err != nil {
		return err
	}
	defer lend.Close()
	presence = orNotLending(presence, lend)
	p := &embodiedhands.Provider{Gateway: gw, Key: key, AllowHTTP: *allowHTTP,
		Advert: embodiedhands.Advert{NodeKey: node, OS: *osName, Capabilities: []string{*capability}, Apps: appList, Sandboxes: sbList,
			ExecutorScore: score, TTLSeconds: *offerS},
		Policy: embodiedscope.Policy{Node: node, Requesters: split(*requesters),
			Offers: map[string]embodiedscope.Offer{*capability: {Apps: appList, Sandboxes: sbList}}},
		Executor: ex, Presence: presence, YieldWait: time.Duration(*yieldWait) * time.Second}
	// SECURITY: with a device list only the owner's own machines may send tasks, looked up again for every step (ENW-37).
	if p.Requesters, err = ownMachines(*fleetLog, *fleetID, *fleetLabel, node, func(m string) { fmt.Fprintln(os.Stderr, "p2phands: "+m) }); err != nil {
		return err
	}
	// Ctrl-C and the stop signal of a service manager (on Windows also a closed console window, a logoff or a
	// shutdown) end serve the same way: the registration is removed at once. Without the second signal a stopped
	// provider stayed in the body directory, and counted against the two providers a key may have, until the
	// gateway's 90 s idle limit dropped it.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if revs != nil {
		// SECURITY: the first list must be there and valid before the body is offered; afterwards every task and every
		// step uses the newest one, and a task without a fresh list is refused (CWE-636).
		if err := revs.load(ctx); err != nil {
			return fmt.Errorf("revocation list: %w", err)
		}
		p.Policy.RequireRevocations, p.Policy.RevocationsMaxAge, p.Revocations = true, revs.maxAge, revs.held.Load
		go revs.keep(ctx, func(m string) { fmt.Fprintln(os.Stderr, m) })
	} else {
		fmt.Fprintln(os.Stderr, "note: no revocation list is checked; a withdrawn requester key or scope stays valid until it expires (--revocations)")
	}
	if err := p.Register(ctx); err != nil {
		return err
	}
	fmt.Printf("provider %s node %s offering %s %v in %v for %d s\n", p.ID(), node, *capability, appList, sbList, *offerS)
	if *once {
		defer p.Stop(context.Background())
		n, err := p.PollOnce(ctx, 25)
		fmt.Printf("handled %d task(s)\n", n)
		return err
	}
	// The gateway drops a provider that was silent for 90 s (the machine slept, the network was down). Serve then
	// registers again for the rest of the offer; requesters find the new id in the body directory.
	p.OnRegister = func(id string) {
		fmt.Printf("%s the gateway had dropped this provider; registered again as %s for the rest of the offer\n",
			time.Now().UTC().Format(time.RFC3339), id)
	}
	err = p.Serve(ctx)
	switch {
	case errors.Is(err, context.Canceled):
		return nil
	case errors.Is(err, embodiedhands.ErrOfferEnded):
		// Not an error: the owner offered the body for a set time and that time is over.
		fmt.Printf("the offer has ended after %d s; run serve again to offer the body again\n", *offerS)
		return nil
	}
	return err
}

// orNotLending adds the computer's own limits file (DSV-72) to the people-first check: while lending is paused, outside the
// person's hours, or with "sandbox" switched off, remote hands act exactly as when the person sits at the computer. New
// tasks are refused and a running one stops before its next step. Without a file the check stays as it was.
//
// Security: "sandbox" is the kind for work that others steer on this computer. An unreadable file also counts as
// "present" (CWE-636). own_gateways does not apply: what matters here is who steers, and that is the list of requesters.
func orNotLending(presence func() bool, lend *lendlimits.Guard) func() bool {
	if lend == nil {
		return presence
	}
	return func() bool {
		return lend.Refuse(lendlimits.Sandbox) != "" || (presence != nil && presence())
	}
}

// presenceFrom builds the people-first check of `serve` (ENW-20) from its two flags, or nil when both are off.
//
// idleS: 0 = off, else 5-3600: the person counts as present while their last keyboard or mouse input is
// newer than idleS seconds (Windows only). file: "" = off, else an absolute path: present while it exists
// (a switch the owner or another program sets, e.g. `type nul > here.flag`). Either one being true is enough.
// Errors: a value out of range, a relative path, or --yield-idle-s on a system that cannot read idle time.
//
// Security: fails safe. If the idle reading stops working mid-run, the person counts as present and remote
// hands stop (CWE-636). The file is only tested for existence, never read or followed for content.
func presenceFrom(idleS int, file string) (func() bool, error) {
	if idleS == 0 && file == "" {
		return nil, nil
	}
	if idleS != 0 && (idleS < 5 || idleS > 3600) {
		return nil, usageErr{"--yield-idle-s must be 0 or from 5 to 3600"}
	}
	if file != "" && !filepath.IsAbs(file) {
		return nil, usageErr{"--presence-file must be an absolute path"}
	}
	if idleS != 0 {
		// Probe once at start so an unsupported system is refused instead of silently never yielding.
		if _, err := idleSeconds(); err != nil {
			return nil, usageErr{"--yield-idle-s: " + err.Error()}
		}
	}
	return func() bool {
		if file != "" {
			if _, err := os.Lstat(file); err == nil {
				return true
			}
		}
		if idleS != 0 {
			n, err := idleSeconds()
			return err != nil || n < idleS // SECURITY: an unreadable idle time counts as "person here"
		}
		return false
	}, nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, " ") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// dryExec gates a fixed list of steps and does nothing else. After each allowed step it waits `wait`
// (--dry-step-s), which stands in for the time a real step takes: with a long wait the dry run is a slow task that
// can be interrupted by hand and that outlasts a lease or the gateway's idle limit (PC check ENW-PC-5).
type dryExec struct {
	steps []embodiedscope.Step
	wait  time.Duration
}

func (d dryExec) Run(ctx context.Context, t embodiedhands.Task, gate embodiedhands.Gate) (string, error) {
	for i, st := range d.steps {
		err := gate(st)
		// ENW-31: after a pause a real executor re-reads the screen; the dry run only says so and asks again.
		// Bounded: the gate answers resync only while the task's pause budget lasts.
		for errors.Is(err, embodiedhands.ErrResync) {
			fmt.Printf("task %s: paused for the person, resuming at step %d (a real executor re-reads the screen here)\n", t.ID, i+1)
			err = gate(st)
		}
		if err != nil {
			fmt.Printf("task %s: step %d refused: %v\n", t.ID, i+1, err)
			return "", err
		}
		fmt.Printf("task %s: step %d %s in %s allowed (dry run, nothing done)\n", t.ID, i+1, st.Intent, st.App)
		// The wait ends early when serve is stopped (Ctrl-C), so a long --dry-step-s never keeps the command alive.
		timer := time.NewTimer(d.wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
	return "", nil
}

// progExec runs the owner's executor program with the line protocol from the package comment.
type progExec struct {
	path string
	args []string
}

func (p progExec) Run(ctx context.Context, t embodiedhands.Task, gate embodiedhands.Gate) (string, error) {
	// SECURITY: argument list, no shell (CWE-78); the program runs with this user's rights only.
	cmd := exec.CommandContext(ctx, p.path, p.args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return "", err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	first, _ := json.Marshal(map[string]any{"task_id": t.ID, "pack": t.Pack, "skill": t.Skill, "scope": t.Scope})
	if _, err := in.Write(append(first, '\n')); err != nil {
		return "", err
	}
	sc := bufio.NewScanner(io.LimitReader(out, 16<<20))
	sc.Buffer(make([]byte, 64<<10), 64<<10) // SECURITY: bounded lines (CWE-400)
	resynced := false                       // the last answer was a resync and the program has not asked again yet
	for sc.Scan() {
		var msg struct {
			Step    *embodiedscope.Step `json:"step"`
			Done    bool                `json:"done"`
			Receipt string              `json:"receipt_digest"`
		}
		if json.Unmarshal(sc.Bytes(), &msg) != nil {
			return "", errors.New("executor_protocol")
		}
		if msg.Done {
			return msg.Receipt, nil
		}
		if msg.Step == nil {
			return "", errors.New("executor_protocol")
		}
		ans := map[string]any{"ok": true}
		gerr := gate(*msg.Step)
		// ENW-31: "resync" is the one refusal the program may continue after: it re-reads the screen and sends
		// its next step line. A program that does not know the word stops on ok:false, which is safe.
		resynced = errors.Is(gerr, embodiedhands.ErrResync)
		if gerr != nil {
			ans = map[string]any{"ok": false, "error": gerr.Error()}
		}
		if resynced {
			ans["resync"] = true
		}
		b, _ := json.Marshal(ans)
		if _, err := in.Write(append(b, '\n')); err != nil {
			return "", err
		}
		if gerr != nil && !resynced {
			return "", gerr
		}
	}
	if resynced {
		// The program ended instead of resuming: reported as the person's stop, not as a protocol error.
		return "", embodiedhands.ErrResync
	}
	return "", errors.New("executor_protocol")
}

// ---- request

func request(args []string) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	reqKey := fs.String("requester-key", "", "requester seed file (p2phands keygen)")
	provider := fs.String("provider", "", "provider id hp_... (see GET /v1/embodied/bodies)")
	node := fs.String("node", "", "provider node public key (64 hex)")
	capability := fs.String("capability", "desktop.app", "capability")
	apps := fs.String("apps", "", "comma-separated app ids")
	intents := fs.String("intents", "navigate,click,read", "comma-separated intents")
	maxRev := fs.String("max-reversibility", "undoable", "undoable | compensable")
	sandbox := fs.String("sandbox", "vm", "sandbox kind")
	maxSteps := fs.Int("max-steps", 20, "step budget 1-200")
	leaseS := fs.Int("lease", 60, "lease seconds 10-600")
	validMin := fs.Int("valid", 10, "scope validity in minutes (1-30)")
	pack := fs.String("pack", "", "optional commons pack id pk_...")
	skill := fs.String("skill", "", "optional skill name in that pack")
	beat := fs.Int("beat", 15, "seconds between heartbeats")
	stopBeatAfter := fs.Int("stop-beats-after", 0, "dead-man test: stop sending heartbeats after this many seconds (0 = never)")
	allowHTTP := fs.Bool("allow-http", false, "allow a plain-http gateway (INSECURE, DEV ONLY)")
	minScore := fs.String("min-score", "", "ask for an executor model score: BENCHMARK:MIN, e.g. gsm8k:0.7 (the gateway needs GATEWAY_BENCH_HOSTS=on)")
	if err := fs.Parse(args); err != nil {
		return usageErr{err.Error()}
	}
	gw, key, err := gatewayFromEnv(*allowHTTP)
	if err != nil {
		return err
	}
	priv, err := readSeed(*reqKey)
	if err != nil {
		return err
	}
	if *validMin < 1 || *validMin > 30 {
		return usageErr{"--valid must be 1-30 minutes"}
	}
	id := make([]byte, 16)
	nonce := make([]byte, 16)
	_, _ = rand.Read(id)
	_, _ = rand.Read(nonce)
	now := time.Now()
	s := embodiedscope.Scope{V: 1, ID: "sc_" + hex.EncodeToString(id), Node: *node, Capability: *capability,
		Apps: split(*apps), Intents: split(*intents), MaxReversible: *maxRev, Sandbox: *sandbox, MaxSteps: *maxSteps,
		LeaseS: *leaseS, IssuedAt: now.UnixMilli(), NotAfter: now.Add(time.Duration(*validMin) * time.Minute).UnixMilli(),
		VaultHandles: []string{}, RequesterNonce: hex.EncodeToString(nonce)}
	signed, err := embodiedscope.Sign(s, priv)
	if err != nil {
		return usageErr{"the scope is not valid: " + err.Error()}
	}
	body := map[string]any{"scope": signed}
	if *minScore != "" {
		ms, err := minScoreFrom(*minScore)
		if err != nil {
			return err
		}
		body["min_score"] = ms
	}
	if *pack != "" || *skill != "" {
		body["task"] = embodiedhands.TaskRef{Pack: *pack, Skill: *skill}
	}
	c := &http.Client{Timeout: 30 * time.Second}
	var task map[string]any
	if err := call(c, gw, key, http.MethodPost, "/v1/embodied/hands/"+*provider+"/tasks", body, &task); err != nil {
		return err
	}
	tid, _ := task["id"].(string)
	fmt.Printf("task %s queued (scope %s)\n", tid, s.ID)
	start := time.Now()
	for {
		time.Sleep(time.Duration(*beat) * time.Second)
		path := "/v1/embodied/hands/tasks/" + tid
		if *stopBeatAfter == 0 || time.Since(start) < time.Duration(*stopBeatAfter)*time.Second {
			_ = call(c, gw, key, http.MethodPost, path+"/heartbeat", nil, nil)
		}
		var cur map[string]any
		if err := call(c, gw, key, http.MethodGet, path, nil, &cur); err != nil {
			return err
		}
		st, _ := cur["status"].(string)
		fmt.Printf("%s status=%s steps=%v error=%v\n", time.Now().UTC().Format(time.RFC3339), st, cur["steps"], cur["error"])
		switch st {
		case "done":
			return nil
		case "queued", "running":
		default:
			return fmt.Errorf("task ended with %s", st)
		}
	}
}

func call(c *http.Client, gw, key, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, strings.TrimRight(gw, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("gateway answered %d %s", resp.StatusCode, e.Error.Code)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
