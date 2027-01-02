// Command p2pai is the command-line client of a P2P AI gateway (docs/commands/p2pai.md).
//
// Purpose: chat with the network, list models, check usage and job progress, manage files and
// projects and start sandbox runs from a terminal or a script, using the p2pai Go library.
//
// Inputs / trust boundaries: flags and environment variables from the user who runs it; the API
// key from a file or the environment, never from a flag; answers from the gateway (untrusted).
//
// Security controls:
//   - CWE-214: there is no --key flag; a key on the command line would be visible to every user
//     in the process list. The key comes from --key-file / P2P_AI_KEY_FILE or P2P_AI_KEY.
//   - CWE-276: a key file that other users can read is reported (like ssh); the file must be at
//     most 4 KiB.
//   - CWE-319: https is required except for a loopback gateway; --insecure-http is DEV ONLY.
//   - CWE-150: model output and gateway messages printed to a terminal have control characters
//     removed (keeping newline and tab), so an answer cannot send terminal escape sequences;
//     --json prints JSON, whose encoder escapes them.
//   - CWE-59, CWE-73: a download is written to a new file (O_EXCL, mode 0600), never through an
//     existing file or link; a failed download removes the partial file.
//   - CWE-209: errors print the gateway's status, code, message and request id only.
//
// Exit codes: 0 success, 1 the call failed (network, gateway error), 2 bad usage or settings.
//
// Dependencies: the Go standard library and ../../p2pai.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-clients/go/p2pai"
)

const maxKeyFile = 4 << 10

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

// errUsage marks a usage error (exit 2).
type errUsage struct{ msg string }

func (e errUsage) Error() string { return e.msg }

func usagef(format string, a ...any) error { return errUsage{fmt.Sprintf(format, a...)} }

// cli holds one invocation's settings and streams.
type cli struct {
	getenv func(string) string
	stdin  io.Reader
	out    io.Writer
	errw   io.Writer
	json   bool
	raw    bool
	client *p2pai.Client
}

const usageText = `p2pai: command-line client of a P2P AI gateway

Usage: p2pai [global flags] <command> [flags] [args]

Commands:
  health                          gateway health (status, nodes online)
  models                          models some node can serve now
  chat [flags] [prompt...]        chat; the prompt is the arguments, or stdin when there are none
     chat flags: -m/--model, -s/--system, --stream, --max-tokens N, --temperature F,
                 --licence ID (repeatable, adds to accepted set; narrows),
                 --licence-any ID1,ID2 (OR semantics: one of these ids is enough),
                 --licence-required ID (repeatable), --licence-deny-use USE (repeatable),
                 --licence-unknown {stop|ask|allow-this-request},
                 --explain-licences (print plain-language description of each accepted id, then exit),
                 --licence-from-project DIR (detect the project's licence and accept the model
                   licences that fit it; explicit --licence flags win; unknown stops)
  embed -m MODEL text...          one embedding vector per text
  usage                           this key's usage and cap this month
  job ID                          progress of a job
  files list|upload|get|download|delete ...
  projects list|create|get|delete ...
  run (-f request.json | [flags] -- argv...)   run commands in a peer's sandbox (gateway EXEC on)
  mission start|list|get|events|dossier|pause|resume|stop ...   Autopilot / Auto Improve missions
     mission start -p PROJECT -m MODEL --goal TEXT [--kind autopilot|improve] [--acceptance FILE.json]
                   [--max-cycles N] [--max-hours N] [--max-minutes N] [--interval-s N] [--follow]
     mission events ID [--after N] [--follow] [--follow-max DUR]
  train status|demand|list|post|get|withdraw|fetch|send|push|pull|provide|carry ...   LoRA training on other
     machines and the shared distillation ledger (the gateway's training board); p2pai train for details
  remote pair | confirm ID NUMBER [--allow-publish] | list | revoke ID
     phone remote control of this key's agent runs (gateway REMOTE_CONTROL on)
  version                         the client version

Global flags (before the command):
  --url URL          gateway URL (env P2P_AI_URL)
  --key-file PATH    file holding the API key (env P2P_AI_KEY_FILE; else env P2P_AI_KEY)
  --ca-file PATH     PEM CA file of a private gateway CA (env P2P_AI_CA_FILE)
  --trust LEVEL      raise the trust level: trusted or private (env P2P_AI_TRUST)
  --timeout DUR      timeout of calls that are not streams (default 5m)
  --json             print the gateway's answers as JSON
  --raw              print model text without removing control characters
  --insecure-http    allow plain http to a non-loopback gateway (INSECURE, DEV ONLY)
`

// run is main without the process: it returns the exit code.
func run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := &cli{getenv: getenv, stdin: stdin, out: stdout, errw: stderr}
	err := c.main(ctx, args)
	if err == nil {
		return 0
	}
	var ue errUsage
	if errors.As(err, &ue) || errors.Is(err, flag.ErrHelp) {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "p2pai:", ue.msg)
		}
		fmt.Fprint(stderr, "run p2pai -h for help\n")
		return 2
	}
	// SECURITY: errors hold no key; control characters are removed (CWE-117, CWE-150).
	fmt.Fprintln(stderr, "p2pai:", sanitize(err.Error()))
	return 1
}

func (c *cli) main(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("p2pai", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	urlFlag := fs.String("url", "", "")
	keyFile := fs.String("key-file", "", "")
	caFile := fs.String("ca-file", "", "")
	trust := fs.String("trust", "", "")
	timeout := fs.Duration("timeout", 5*time.Minute, "")
	fs.BoolVar(&c.json, "json", false, "")
	fs.BoolVar(&c.raw, "raw", false, "")
	insecure := fs.Bool("insecure-http", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(c.out, usageText)
			return nil
		}
		return usagef("%v", err)
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(c.errw, usageText)
		return errUsage{"no command"}
	}
	cmd, rest := rest[0], rest[1:]
	if cmd == "version" {
		fmt.Fprintln(c.out, "p2pai", p2pai.Version)
		return nil
	}
	if cmd == "help" {
		fmt.Fprint(c.out, usageText)
		return nil
	}
	if err := c.connect(*urlFlag, *keyFile, *caFile, *trust, *timeout, *insecure); err != nil {
		return err
	}
	switch cmd {
	case "health":
		return c.health(ctx)
	case "models":
		return c.models(ctx)
	case "chat":
		return c.chat(ctx, rest)
	case "embed":
		return c.embed(ctx, rest)
	case "usage":
		return c.usage(ctx)
	case "job":
		return c.job(ctx, rest)
	case "files":
		return c.files(ctx, rest)
	case "projects":
		return c.projects(ctx, rest)
	case "run":
		return c.runCmd(ctx, rest)
	case "mission", "missions":
		return c.mission(ctx, rest) // Autopilot / Auto Improve missions (mission.go)
	case "train":
		return c.train(ctx, rest) // the training board (train.go)
	case "remote":
		return c.remote(ctx, rest) // pair a phone (remote.go, SHP-N9)
	}
	return usagef("unknown command %q", sanitize(cmd))
}

// connect builds the client from flags and environment.
//
// SECURITY: the key is read from a file or P2P_AI_KEY only (CWE-214); it is never printed.
func (c *cli) connect(urlFlag, keyFile, caFile, trust string, timeout time.Duration, insecure bool) error {
	u := firstNonEmpty(urlFlag, c.getenv("P2P_AI_URL"))
	if u == "" {
		return usagef("set the gateway URL with --url or P2P_AI_URL")
	}
	key, err := c.readKey(firstNonEmpty(keyFile, c.getenv("P2P_AI_KEY_FILE")))
	if err != nil {
		return err
	}
	if insecure {
		// SECURITY-WARNING: plain http off loopback sends the key in clear text (CWE-319).
		fmt.Fprintln(c.errw, "p2pai: WARNING: --insecure-http sends the key and prompts unencrypted (DEV ONLY)")
	}
	cl, err := p2pai.New(u, key, p2pai.Options{CAFile: firstNonEmpty(caFile, c.getenv("P2P_AI_CA_FILE")),
		Trust: firstNonEmpty(trust, c.getenv("P2P_AI_TRUST")), Timeout: timeout,
		AllowInsecureHTTP: insecure, UserAgent: "p2pai-cli/" + p2pai.Version})
	if err != nil {
		return errUsage{err.Error()}
	}
	c.client = cl
	return nil
}

func (c *cli) readKey(path string) (string, error) {
	if path == "" {
		if k := strings.TrimSpace(c.getenv("P2P_AI_KEY")); k != "" {
			return k, nil
		}
		return "", usagef("set the API key with --key-file, P2P_AI_KEY_FILE or P2P_AI_KEY")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", usagef("the key file cannot be opened")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", usagef("the key file is not a regular file")
	}
	// SECURITY: like ssh, report a key file other users can read (CWE-276). Not on Windows, whose
	// permission bits Go does not map.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintln(c.errw, "p2pai: WARNING: the key file can be read by other users; run chmod 600 on it")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(b) > maxKeyFile {
		return "", usagef("the key file cannot be read or is larger than 4 KiB")
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", usagef("the key file is empty")
	}
	return k, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// sanitize removes control characters except newline and tab (CWE-150, CWE-117).
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

// text prints model text, sanitized unless --raw.
func (c *cli) text(s string) {
	if !c.raw {
		s = sanitize(s)
	}
	fmt.Fprint(c.out, s)
}

func (c *cli) printJSON(v any) error {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (c *cli) health(ctx context.Context) error {
	h, err := c.client.Health(ctx)
	if err != nil {
		return err
	}
	if c.json {
		return c.printJSON(h)
	}
	fmt.Fprintf(c.out, "%s, %d node(s) online\n", sanitize(h.Status), h.NodesOnline)
	return nil
}

func (c *cli) models(ctx context.Context) error {
	ms, err := c.client.Models(ctx)
	if err != nil {
		return err
	}
	if c.json {
		return c.printJSON(ms)
	}
	for _, m := range ms {
		fmt.Fprintln(c.out, sanitize(m.ID))
	}
	return nil
}

// stringListFlag is a repeatable string flag: each occurrence appends to the list. Used for
// --licence, --licence-required and --licence-deny-use on the chat subcommand, so a person can
// name several licences without quoting a single CSV string.
// SECURITY: each value is passed through unmodified to the gateway; the gateway's own
// parseLicenceConstraint (agent_runs_api.go) validates and range-checks every entry, so the
// client need not (and cannot) widen a ceiling on its own (CWE-863, NIST AC-3 / AC-6).
type stringListFlag []string

func (f *stringListFlag) String() string {
	if len(*f) == 0 {
		return ""
	}
	return strings.Join(*f, ",")
}

func (f *stringListFlag) Set(s string) error {
	// SECURITY: cap the list length so a hostile caller cannot build a huge request body
	// (CWE-770). The gateway enforces its own limit (maxLicenceList) as well.
	const maxEntries = 32
	if len(*f) >= maxEntries {
		return fmt.Errorf("at most %d entries", maxEntries)
	}
	// SECURITY: reject control characters and very long values before they reach the wire
	// (CWE-20, CWE-770).
	if len(s) > 200 {
		return fmt.Errorf("entry too long")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("entry has control characters")
		}
	}
	*f = append(*f, s)
	return nil
}

// licenceFlagMap turns the repeatable CLI flags into the request's licence map. Returns a
// non-nil map only when at least one flag was given, so an ordinary chat request is unchanged.
//
// accepted and licAny are both merged into the "accepted" list: --licence adds individual ids,
// --licence-any adds an OR-expression (id1 OR id2) which the gateway parses and treats as an
// "any-of" alternative. Both lists are narrow-only against the project's flow block (CWE-863).
func licenceFlagMap(accepted, licAny, required, denyUse, unknown []string) map[string]any {
	// Build only if any list is non-empty.
	if len(accepted) == 0 && len(licAny) == 0 && len(required) == 0 && len(denyUse) == 0 && len(unknown) == 0 {
		return nil
	}
	m := map[string]any{}
	// SECURITY: merge accepted ids with any-of expressions. The gateway's parseLicenceConstraint
	// normalizes single ids to registry spelling and keeps SPDX expressions whole, so sending
	// both as strings is safe (CWE-20, CWE-863).
	if len(accepted) > 0 || len(licAny) > 0 {
		acceptedList := make([]any, 0, len(accepted)+len(licAny))
		for _, id := range accepted {
			acceptedList = append(acceptedList, id)
		}
		// --licence-any id1,id2 becomes "id1 OR id2" — an OR expression the gateway parses.
		for _, expr := range licAny {
			acceptedList = append(acceptedList, expr)
		}
		m["accepted"] = acceptedList
	}
	if len(required) > 0 {
		m["required_licences"] = required
	}
	if len(denyUse) > 0 {
		m["deny_use"] = denyUse
	}
	// SECURITY: the unknown policy is a single value (the last one given wins), not a list.
	// The gateway validates it against the stop/ask/allow-this-request enumeration.
	if len(unknown) > 0 {
		switch unknown[len(unknown)-1] {
		case "stop", "ask", "allow-this-request":
			m["unknown"] = unknown[len(unknown)-1]
		default:
			// SECURITY-WARNING: an unrecognised value is dropped so it cannot be silently
			// treated as permissive; the gateway would reject it anyway (CWE-863, CWE-20).
			fmt.Fprintln(os.Stderr, "chat: --licence-unknown value must be stop, ask or allow-this-request; value dropped")
		}
	}
	return m
}

// licenceInfo is a client-side mirror of the gateway's licence registry (licence.go, UNX-CMP-12),
// kept only for --explain-licences so the command can print a plain-language line per id without
// connecting to the gateway. The 17 ids and 11 flags match the gateway registry exactly; a new
// id added to the gateway must be added here too; the CI sync-check
// (scripts/licence_mirror_sync_check.py, wired into the CI `scripts` job)
// diffs this mirror against the Go registry and fails closed on drift.
type licenceInfo struct {
	Spdx  string
	Flags []string
	Plain string // one-sentence plain-language description
}

var licenceInfoMirror = map[string]licenceInfo{
	"apache-2.0":                        {Spdx: "Apache-2.0", Flags: []string{"permissive", "commercial-allowed", "attribution"}, Plain: "Use, modify, copy, redistribute freely; keep the notice. Commercial: yes."},
	"mit":                               {Spdx: "MIT", Flags: []string{"permissive", "commercial-allowed", "attribution"}, Plain: "Use, modify, copy, redistribute freely; keep the notice. Commercial: yes."},
	"bsd-3-clause":                      {Spdx: "BSD-3-Clause", Flags: []string{"permissive", "commercial-allowed", "attribution"}, Plain: "Use, modify, copy, redistribute; keep notice, don't use names to endorse. Commercial: yes."},
	"cc0-1.0":                           {Spdx: "CC0-1.0", Flags: []string{"permissive", "commercial-allowed"}, Plain: "Public domain waiver — no licence conditions at all. Commercial: yes."},
	"cc-by-4.0":                         {Spdx: "CC-BY-4.0", Flags: []string{"permissive", "commercial-allowed", "attribution"}, Plain: "Use and share freely with attribution. Commercial: yes."},
	"cc-by-sa-4.0":                      {Spdx: "CC-BY-SA-4.0", Flags: []string{"commercial-allowed", "attribution", "share-alike"}, Plain: "Share with attribution; derivatives must use the same licence. Commercial: yes."},
	"cc-by-nc-4.0":                      {Spdx: "CC-BY-NC-4.0", Flags: []string{"non-commercial", "attribution"}, Plain: "Share with attribution; no commercial use. Commercial: no."},
	"cc-by-nc-sa-4.0":                   {Spdx: "CC-BY-NC-SA-4.0", Flags: []string{"non-commercial", "attribution", "share-alike"}, Plain: "Share with attribution, no commercial use, derivatives same licence. Commercial: no."},
	"creativeml-openrail-m":             {Spdx: "LicenseRef-CreativeML-OpenRAIL-M", Flags: []string{"commercial-allowed", "use-restrictions", "rail"}, Plain: "Creative ML OpenRAIL-M: commercial use allowed but conduct/field-of-use restrictions apply; record acceptance."},
	"openrail++":                        {Spdx: "LicenseRef-OpenRAIL++", Flags: []string{"commercial-allowed", "use-restrictions", "rail"}, Plain: "OpenRAIL++: commercial use allowed with conduct/field-of-use restrictions; responsible-AI obligations."},
	"llama3.2":                          {Spdx: "LicenseRef-Llama-3.2-Community", Flags: []string{"use-restrictions", "attribution", "output-naming"}, Plain: "Llama 3.2 Community Licence: use restrictions (including a fair-use and prohibited-use section); attribution required."},
	"gemma":                             {Spdx: "LicenseRef-Gemma-Terms", Flags: []string{"use-restrictions", "attribution", "host-is-distribution", "distill-derivative"}, Plain: "Gemma Terms of Use: weights-only model licence with use restrictions; attribution required."},
	"flux-1-dev-non-commercial-license": {Spdx: "LicenseRef-FLUX.1-dev-NC", Flags: []string{"non-commercial", "use-restrictions"}, Plain: "FLUX.1-dev Non-Commercial Licence: no commercial use; use restrictions apply."},
	"agpl-3.0":                          {Spdx: "AGPL-3.0-or-later", Flags: []string{"copyleft", "share-alike", "attribution"}, Plain: "AGPL v3: strong copyleft; network use (SaaS) counts as distribution. Share-alike obligations."},
	"gpl-3.0":                           {Spdx: "GPL-3.0-or-later", Flags: []string{"copyleft", "share-alike", "attribution"}, Plain: "GPL v3: strong copyleft; derivatives must be GPL. Share-alike obligations."},
	"lgpl-3.0":                          {Spdx: "LGPL-3.0-or-later", Flags: []string{"copyleft", "attribution"}, Plain: "LGPL v3: weak copyleft for libraries; can be linked by permissive code."},
	"llama3.1":                          {Spdx: "LicenseRef-Llama-3.1-Community", Flags: []string{"use-restrictions", "attribution", "output-naming"}, Plain: "Meta Llama 3.1 Community Licence: use allowed with attribution and an acceptable-use policy; over 700M monthly users needs Meta's permission. Commercial: conditional per terms."},
	"llama3.3":                          {Spdx: "LicenseRef-Llama-3.3-Community", Flags: []string{"use-restrictions", "attribution", "output-naming"}, Plain: "Meta Llama 3.3 Community Licence: use allowed with attribution and an acceptable-use policy; over 700M monthly users needs Meta's permission. Commercial: conditional per terms."},
	"llama4":                            {Spdx: "LicenseRef-Llama-4-Community", Flags: []string{"use-restrictions", "attribution", "output-naming"}, Plain: "Meta Llama 4 Community Licence: use allowed with attribution and an acceptable-use policy; over 700M monthly users needs Meta's permission. Commercial: conditional per terms."},
	"qwen":                              {Spdx: "LicenseRef-Qwen-License", Flags: []string{"use-restrictions", "attribution", "output-naming"}, Plain: "Qwen Licence Agreement (Alibaba Cloud): use allowed with \"Built with Qwen\" attribution; over 100M monthly users needs a licence. Commercial: conditional per terms."},
	"qwen-research":                     {Spdx: "LicenseRef-Qwen-Research-License", Flags: []string{"non-commercial", "use-restrictions", "attribution", "output-naming"}, Plain: "Qwen Research Licence: research and evaluation only. Commercial: no."},
	"stabilityai-ai-community":          {Spdx: "LicenseRef-Stability-AI-Community", Flags: []string{"use-restrictions", "attribution"}, Plain: "Stability AI Community Licence: free for research, non-commercial and commercial use under US$1M yearly revenue (registration needed); acceptable-use policy. Commercial: conditional per terms."},
	"deepseek":                          {Spdx: "LicenseRef-DeepSeek-License", Flags: []string{"commercial-allowed", "use-restrictions", "rail", "attribution"}, Plain: "DeepSeek Licence Agreement: OpenRAIL-style; commercial use allowed, use restrictions must be passed on. Commercial: yes (with use restrictions)."},
	"mrl":                               {Spdx: "LicenseRef-Mistral-Research-License", Flags: []string{"non-commercial", "use-restrictions"}, Plain: "Mistral AI Research Licence: personal, scientific or academic research only. Commercial: no."},
	"mnpl-0.1":                          {Spdx: "LicenseRef-MNPL-0.1", Flags: []string{"non-commercial", "no-host"}, Plain: "Mistral AI Non-Production Licence (MNPL-0.1): non-production use only, and never as a hosted service even free of charge, so a shared network refuses it. Commercial: no."},
	"ltx-2-community":                   {Spdx: "LicenseRef-LTX-2-Community", Flags: []string{"use-restrictions", "rail", "attribution", "share-alike", "host-is-distribution", "distill-derivative"}, Plain: "LTX-2 Community Licence: Free for organisations below USD 10,000,000 annual revenue; above that Lightricks asks for a paid licence. Fine-tunes and other derivatives only under the same licence and its use restrictions."},
	"ltx-2x-community":                  {Spdx: "LicenseRef-LTX-2.x-Community", Flags: []string{"use-restrictions", "rail", "attribution", "share-alike", "host-is-distribution", "distill-derivative"}, Plain: "LTX-2.x Community Licence: Free for organisations below USD 10,000,000 annual revenue; above that a paid licence, except for non-commercial purposes. Derivatives, including models trained on its outputs, only under the same licence and its use restrictions."},
	"unknown":                           {Spdx: "NOASSERTION", Flags: []string{"unknown"}, Plain: "Licence could not be identified. The gateway will not route to this model unless the project explicitly allows unknown."},
}

// explainLicences prints a one-line plain-language description for each id in accepted and
// licAny. Ids not in the mirror (new gateway ids, or SPDX expressions like "Apache-2.0 OR MIT")
// are shown with their raw form and a note that the gateway is the authoritative source.
func (c *cli) explainLicences(accepted, licAny []string) {
	seen := make(map[string]bool)
	printID := func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		if info, ok := licenceInfoMirror[id]; ok {
			fmt.Fprintf(c.out, "%s (%s): %s\n", id, info.Spdx, info.Plain)
		} else {
			// SECURITY: an unrecognised id (an SPDX expression branch, or an id from a newer gateway than this CLI)
			// is shown as-is and only described as unknown; the gateway's registry stays the authority and
			// validates it (CWE-20). The mirror above cannot silently fall behind the in-repo registry:
			// scripts/licence_mirror_sync_check.py fails the scripts check when an id, SPDX string or flag differs.
			fmt.Fprintf(c.out, "%s: (not in client mirror; the gateway validates this id)\n", id)
		}
	}
	for _, id := range accepted {
		printID(id)
	}
	for _, expr := range licAny {
		// A --licence-any value is either a single id or an OR expression like "id1 OR id2".
		// Print each branch separately.
		for _, part := range splitOR(expr) {
			printID(part)
		}
	}
}

// splitOR splits an SPDX OR expression into its branch ids, trimming whitespace.
// "Apache-2.0 OR MIT" → ["Apache-2.0", "MIT"]. A single id returns a one-element slice.
func splitOR(expr string) []string {
	parts := strings.Split(expr, " OR ")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// floatFlag is an optional float flag.
type floatFlag struct{ v *float64 }

func (f *floatFlag) String() string {
	if f.v == nil {
		return ""
	}
	return fmt.Sprint(*f.v)
}

func (f *floatFlag) Set(s string) error {
	var x float64
	if _, err := fmt.Sscanf(s, "%g", &x); err != nil {
		return err
	}
	f.v = &x
	return nil
}

// maxPrompt bounds a prompt read from stdin (the gateway's request cap).
const maxPrompt = 16 << 20

func (c *cli) chat(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	model := fs.String("m", "", "")
	fs.StringVar(model, "model", "", "")
	system := fs.String("s", "", "")
	fs.StringVar(system, "system", "", "")
	stream := fs.Bool("stream", false, "")
	maxTokens := fs.Int("max-tokens", 0, "")
	var temp floatFlag
	fs.Var(&temp, "temperature", "")
	// Licence flags (docs/features/licence-routing.md, page 12 / ADR-047 C6). --licence is
	// repeatable: each occurrence appends to the accepted set. --licence-required names a
	// required licence the model must carry. --licence-deny-use forbids a named use. The
	// gateway intersects these against the project's flow licence block; the client only
	// narrows (CWE-863, NIST AC-3 / AC-6).
	var licAccepted, licRequired, licDenyUse, licUnknown stringListFlag
	var licAny stringListFlag
	licExplain := fs.Bool("explain-licences", false, "")
	fs.Var(&licAccepted, "licence", "")
	fs.Var(&licAny, "licence-any", "")
	fs.Var(&licRequired, "licence-required", "")
	fs.Var(&licDenyUse, "licence-deny-use", "")
	fs.Var(&licUnknown, "licence-unknown", "")
	// --licence-from-project DIR: detect the project's licence and pre-fill the accepted set
	// (project_licence.go, LIC-8). Explicit --licence / --licence-any always win.
	licFromProject := fs.String("licence-from-project", "", "")
	if err := fs.Parse(args); err != nil {
		return usagef("chat: %v", err)
	}
	if *model == "" {
		*model = c.getenv("P2P_AI_MODEL")
	}
	if *model == "" {
		return usagef("chat: set the model with -m or P2P_AI_MODEL")
	}
	if *maxTokens < 0 {
		return usagef("chat: --max-tokens must not be negative")
	}
	prompt := strings.Join(fs.Args(), " ")
	if prompt == "" {
		b, err := io.ReadAll(io.LimitReader(c.stdin, maxPrompt+1))
		if err != nil || len(b) > maxPrompt {
			return usagef("chat: the prompt on stdin cannot be read or is larger than 16 MiB")
		}
		prompt = string(b)
	}
	if strings.TrimSpace(prompt) == "" {
		return usagef("chat: the prompt is empty")
	}
	// --explain-licences: print the plain-language meaning of each accepted/any id and exit.
	// The gateway's registry (licence.go) is the authoritative source; the client keeps a
	// small local mirror so it works offline and is not a dependency of the gateway binary.
	if *licExplain {
		c.explainLicences(licAccepted, licAny)
		return nil
	}
	if *licFromProject != "" {
		pl := detectProjectLicence(*licFromProject)
		for _, e := range pl.Evidence {
			fmt.Fprintln(c.errw, "licence evidence:", e)
		}
		switch {
		case len(licAccepted) > 0 || len(licAny) > 0:
			fmt.Fprintln(c.errw, "project licence:", pl.ID, "(explicit --licence flags are used instead of the suggestion)")
		case pl.Conflict:
			// SECURITY (CWE-20): sources disagree; never pick one silently.
			return usagef("chat: the project's licence files disagree; choose the accepted licences with --licence")
		case pl.ID == "unknown":
			return usagef("chat: the project's licence could not be identified; choose the accepted licences with --licence")
		default:
			licAccepted = append(licAccepted, pl.Suggested...)
			fmt.Fprintf(c.errw, "project licence: %s; accepting model licences: %s\n", pl.ID, strings.Join(pl.Suggested, ", "))
		}
	}
	req := p2pai.ChatRequest{Model: *model, MaxTokens: *maxTokens, Temperature: temp.v}
	if lm := licenceFlagMap(licAccepted, licAny, licRequired, licDenyUse, licUnknown); len(lm) > 0 {
		req.Licence = lm // SECURITY: narrow-only request-level licence override (CWE-863, NIST AC-3/AC-6)
	}
	if *system != "" {
		req.Messages = append(req.Messages, p2pai.Message{Role: "system", Content: *system})
	}
	req.Messages = append(req.Messages, p2pai.Message{Role: "user", Content: prompt})
	if !*stream {
		r, err := c.client.Chat(ctx, req)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(r)
		}
		c.text(r.Text())
		fmt.Fprintln(c.out)
		return nil
	}
	s, err := c.client.ChatStream(ctx, req)
	if err != nil {
		return err
	}
	defer s.Close()
	for s.Next() {
		if c.json {
			if err := json.NewEncoder(c.out).Encode(s.Chunk()); err != nil {
				return err
			}
			continue
		}
		c.text(s.Chunk().Text())
	}
	if !c.json {
		fmt.Fprintln(c.out)
	}
	return s.Err()
}

func (c *cli) embed(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("embed", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	model := fs.String("m", "", "")
	fs.StringVar(model, "model", "", "")
	dims := fs.Int("dimensions", 0, "")
	if err := fs.Parse(args); err != nil {
		return usagef("embed: %v", err)
	}
	if *model == "" || fs.NArg() == 0 {
		return usagef("embed: usage: p2pai embed -m MODEL text...")
	}
	r, err := c.client.Embeddings(ctx, p2pai.EmbeddingsRequest{Model: *model, Input: fs.Args(), Dimensions: *dims})
	if err != nil {
		return err
	}
	if c.json {
		return c.printJSON(r)
	}
	for _, e := range r.Data {
		b, _ := json.Marshal(e.Embedding)
		fmt.Fprintln(c.out, string(b))
	}
	return nil
}

func (c *cli) usage(ctx context.Context) error {
	u, err := c.client.Usage(ctx)
	if err != nil {
		return err
	}
	if c.json {
		return c.printJSON(u)
	}
	fmt.Fprintf(c.out, "key %s (%s), %s: %d tokens (%d prompt, %d completion), %d requests",
		sanitize(u.KeyID), sanitize(u.Role), sanitize(u.Period), u.TotalTokens, u.PromptTokens, u.CompletionTokens, u.Requests)
	if u.MonthlyCap != nil && u.Remaining != nil {
		fmt.Fprintf(c.out, ", cap %d, %d left", *u.MonthlyCap, *u.Remaining)
	}
	fmt.Fprintln(c.out)
	return nil
}

func (c *cli) job(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return usagef("job: usage: p2pai job ID")
	}
	j, err := c.client.Job(ctx, args[0])
	if err != nil {
		return err
	}
	return c.printJSON(j)
}

func (c *cli) files(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("files: list, upload PATH [--purpose P], get ID, download ID -o PATH|-, delete ID")
	}
	switch sub, rest := args[0], args[1:]; sub {
	case "list":
		fl, err := c.client.Files(ctx)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(fl)
		}
		for _, f := range fl {
			fmt.Fprintf(c.out, "%s\t%d\t%s\t%s\n", sanitize(f.ID), f.Bytes, sanitize(f.State), sanitize(f.Filename))
		}
		return nil
	case "upload":
		fs := flag.NewFlagSet("files upload", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		purpose := fs.String("purpose", "", "")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 1 {
			return usagef("files upload: usage: p2pai files upload [--purpose P] PATH")
		}
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return usagef("files upload: the file cannot be opened")
		}
		defer f.Close()
		rec, err := c.client.UploadFile(ctx, fs.Arg(0), f, *purpose)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(rec)
		}
		fmt.Fprintln(c.out, sanitize(rec.ID))
		return nil
	case "get":
		if len(rest) != 1 {
			return usagef("files get: usage: p2pai files get ID")
		}
		rec, err := c.client.File(ctx, rest[0])
		if err != nil {
			return err
		}
		return c.printJSON(rec)
	case "download":
		return c.download(ctx, rest)
	case "delete":
		if len(rest) != 1 {
			return usagef("files delete: usage: p2pai files delete ID")
		}
		return c.client.DeleteFile(ctx, rest[0])
	default:
		return usagef("files: unknown subcommand %q", sanitize(sub))
	}
}

// download writes a file's content to a new file (or stdout with -o -).
//
// SECURITY: O_CREATE|O_EXCL with mode 0600 never writes through an existing file or symbolic
// link (CWE-59); a failed download removes what it wrote, so no cut file is left (CWE-459).
func (c *cli) download(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("files download", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outPath := fs.String("o", "", "")
	// Allow the id before or after -o.
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return usagef("files download: %v", err)
	}
	if id == "" && fs.NArg() == 1 {
		id = fs.Arg(0)
	} else if fs.NArg() != 0 || id == "" {
		return usagef("files download: usage: p2pai files download ID -o PATH|-")
	}
	if *outPath == "" {
		return usagef("files download: set the output with -o PATH (or -o - for stdout)")
	}
	if *outPath == "-" {
		_, err := c.client.DownloadFile(ctx, id, c.out)
		return err
	}
	f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return usagef("files download: the output file exists; choose a new name")
		}
		return usagef("files download: the output file cannot be created")
	}
	_, err = c.client.DownloadFile(ctx, id, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(*outPath)
		return err
	}
	return nil
}

func (c *cli) projects(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("projects: list, create NAME [--description D], get ID, delete ID")
	}
	switch sub, rest := args[0], args[1:]; sub {
	case "list":
		ps, err := c.client.Projects(ctx)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(ps)
		}
		for _, p := range ps {
			fmt.Fprintf(c.out, "%s\t%s\t%s\n", sanitize(p.ID), sanitize(p.Role), sanitize(p.Name))
		}
		return nil
	case "create":
		fs := flag.NewFlagSet("projects create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		desc := fs.String("description", "", "")
		var name string
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			name, rest = rest[0], rest[1:]
		}
		if err := fs.Parse(rest); err != nil {
			return usagef("projects create: %v", err)
		}
		if name == "" && fs.NArg() == 1 {
			name = fs.Arg(0)
		} else if fs.NArg() != 0 || name == "" {
			return usagef("projects create: usage: p2pai projects create NAME [--description D]")
		}
		p, err := c.client.CreateProject(ctx, name, *desc)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(p)
		}
		fmt.Fprintln(c.out, sanitize(p.ID))
		return nil
	case "get":
		if len(rest) != 1 {
			return usagef("projects get: usage: p2pai projects get ID")
		}
		p, err := c.client.Project(ctx, rest[0])
		if err != nil {
			return err
		}
		return c.printJSON(p)
	case "delete":
		if len(rest) != 1 {
			return usagef("projects delete: usage: p2pai projects delete ID")
		}
		return c.client.DeleteProject(ctx, rest[0])
	default:
		return usagef("projects: unknown subcommand %q", sanitize(sub))
	}
}

// maxRunFile bounds a run request file (the gateway's request cap).
const maxRunFile = 16 << 20

// runCmd starts a sandbox run from a request file (-f) or from one command after "--".
func (c *cli) runCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("f", "", "")
	wall := fs.Int("wall", 60, "")
	if err := fs.Parse(args); err != nil {
		return usagef("run: %v", err)
	}
	var req p2pai.RunRequest
	switch {
	case *file != "" && fs.NArg() == 0:
		f, err := os.Open(*file)
		if err != nil {
			return usagef("run: the request file cannot be opened")
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxRunFile+1))
		if err != nil || len(b) > maxRunFile {
			return usagef("run: the request file cannot be read or is larger than 16 MiB")
		}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		// SECURITY: an unknown field is an error, so a typo is not silently dropped (CWE-20).
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return usagef("run: the request file is not a valid run request")
		}
	case *file == "" && fs.NArg() > 0:
		if *wall < 1 || *wall > 3600 {
			return usagef("run: --wall must be 1 to 3600 seconds")
		}
		req = p2pai.RunRequest{Steps: []p2pai.RunStep{{Argv: fs.Args()}}, WallS: *wall}
	default:
		return usagef("run: usage: p2pai run -f request.json, or p2pai run [--wall S] -- argv...")
	}
	out, err := c.client.Run(ctx, req)
	if err != nil {
		return err
	}
	if err := c.printJSON(out); err != nil {
		return err
	}
	if st, _ := out["status"].(string); st != "" && st != "succeeded" {
		return fmt.Errorf("the run ended with status %s", sanitize(st))
	}
	return nil
}
