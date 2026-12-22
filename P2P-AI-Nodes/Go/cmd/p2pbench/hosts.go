// `p2pbench hosts push|pull|keys` (NBS-52): send and fetch providers' own scores.
//
// The rules and the security notes are in internal/benchprov/hosts.go; this file reads the flags, writes the fetched
// records into a folder and prints one JSON line. No signing key is needed or read.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hostsMaxSources = 16
	hostsMaxModels  = 100
	hostsUsage      = `usage: p2pbench hosts push --source URL... RECORD.json|FOLDER ...
       p2pbench hosts pull --source URL... --out FOLDER [--model CID]... [--benchmark ID] [--require-pq]
       p2pbench hosts keys --source URL --pin HEX`
)

// hostsCmd runs hosts push, pull or keys.
//
// Exit codes: 0 done; 1 a source refused something, could not be read to the end or sent records that do not verify
// (what did work is kept and reported); 2 bad flags.
func hostsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "push" && args[0] != "pull" && args[0] != "keys") {
		fmt.Fprintln(stderr, hostsUsage)
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet("p2pbench hosts "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var urls, models multi
	var out, benchmark, pin string
	pol := sharepkg.PolicyFromEnv()
	fs.Var(&urls, "source", "address of a server that keeps host scores: https://host[:port] (repeatable, at most 16)")
	limit := fs.Duration("timeout", 10*time.Minute, "longest time for the whole call (1s to 1h)")
	switch cmd {
	case "pull":
		fs.StringVar(&out, "out", "", "folder for the records, one file each; made when missing")
		fs.Var(&models, "model", "content id of a model (repeatable, at most 100; none = every model a source knows)")
		fs.StringVar(&benchmark, "benchmark", "", "only providers with a result on this benchmark, for example gsm8k")
		fs.BoolVar(&pol.RequirePQ, "require-pq", pol.RequirePQ, "take only records that also carry an ML-DSA-65 signature")
	case "keys":
		fs.StringVar(&pin, "pin", "", "the source's public key (64 lowercase hex), from its operator")
	}
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	if len(urls) == 0 || *limit < time.Second || *limit > time.Hour {
		fmt.Fprintln(stderr, "p2pbench: hosts needs 1 to 16 --source and --timeout 1s to 1h\n"+hostsUsage)
		return 2
	}
	sources, err := hostSources(urls)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	ctx, stop := benchprov.SignalContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *limit)
	defer cancel()
	switch cmd {
	case "push":
		return hostsPush(ctx, sources, fs.Args(), stdout, stderr)
	case "pull":
		ok := out != "" && fs.NArg() == 0 && len(models) <= hostsMaxModels && (benchmark == "" || benchprov.HostBenchmarkOK(benchmark))
		for _, m := range models {
			ok = ok && benchprov.HostModelOK(m)
		}
		if !ok {
			fmt.Fprintln(stderr, "p2pbench: hosts pull needs --out, model content ids and a plain benchmark id\n"+hostsUsage)
			return 2
		}
		return hostsPull(ctx, sources, models, benchmark, out, pol, stdout, stderr)
	}
	key, err := hex.DecodeString(pin)
	if err != nil || len(key) != ed25519.PublicKeySize || len(sources) != 1 || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "p2pbench: hosts keys needs one --source and its --pin (64 hex)\n"+hostsUsage)
		return 2
	}
	keys, err := sources[0].Keys(ctx, key, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench: refused:", err)
		return 1
	}
	// One key per line, the form --admitted-file of swarm-work takes.
	for _, k := range keys {
		fmt.Fprintln(stdout, k)
	}
	return 0
}

// hostSources checks the addresses of --source; the same address counts once.
func hostSources(urls []string) ([]*benchprov.HostSource, error) {
	if len(urls) > hostsMaxSources {
		return nil, errors.New("at most 16 sources")
	}
	var out []*benchprov.HostSource
	seen := map[string]bool{}
	for _, u := range urls {
		s, err := benchprov.NewHostSource(u)
		if err != nil {
			return nil, err
		}
		if !seen[s.Base] {
			seen[s.Base] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// hostsPush sends the records behind paths and prints what every source did with them.
func hostsPush(ctx context.Context, sources []*benchprov.HostSource, paths []string, stdout, stderr io.Writer) int {
	if len(paths) == 0 {
		fmt.Fprintln(stderr, hostsUsage)
		return 2
	}
	reps, skipped, err := benchprov.HostPush(ctx, sources, paths)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 1
	}
	code := 0
	for _, r := range reps {
		if len(r.Refused) > 0 {
			code = 1
		}
	}
	b, _ := json.Marshal(map[string]any{"sources": reps, "skipped_files": skipped})
	fmt.Fprintln(stdout, string(b))
	return code
}

// hostsPull writes every record the sources know into dir and prints counts.
//
// The files are named by content id and hold the exact signed text, which `nexus-bench host check|pick|export dir`
// reads. Nothing in dir is deleted, so a later pull adds to it.
func hostsPull(ctx context.Context, sources []*benchprov.HostSource, models []string, benchmark, dir string, pol sharepkg.Policy, stdout, stderr io.Writer) int {
	// SECURITY: the folder is ready before anything is fetched, and it is a real folder, not a link (CWE-59).
	if err := os.MkdirAll(dir, 0o750); err != nil {
		fmt.Fprintln(stderr, "p2pbench: cannot make the output folder")
		return 1
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		fmt.Fprintln(stderr, "p2pbench: --out is not a folder")
		return 1
	}
	recs, reps := benchprov.HostPull(ctx, sources, models, benchmark, pol)
	added, err := writeHostRecords(dir, recs)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 1
	}
	code := 0
	for _, r := range reps {
		if r.Error != "" || r.Bad > 0 {
			code = 1
		}
	}
	b, _ := json.Marshal(map[string]any{"sources": reps, "records": len(recs), "new": added})
	fmt.Fprintln(stdout, string(b))
	return code
}

// writeHostRecords writes the records that dir does not hold yet and returns how many those were.
//
// SECURITY: a name is the content id of the verified text, computed here, so it can't leave the folder (CWE-22).
func writeHostRecords(dir string, recs map[string]string) (int, error) {
	n := 0
	for cid, text := range recs {
		p := filepath.Join(dir, cid+".json")
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() == int64(len(text)) {
			// The name says what has to be in the file; a damaged one is written again (NIST SI-7).
			if b, err := os.ReadFile(p); err == nil && string(b) == text {
				continue
			}
		}
		if err := benchprov.ReplaceFile(p, []byte(text)); err != nil {
			return n, errors.New("cannot write a record")
		}
		n++
	}
	return n, nil
}
