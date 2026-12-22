package main

// host.go — `p2pbench host-card` (NBS-45/46): sign the owner's own benchmark results for one served model into the
// bundle file that the node sends to its gateway (node config `bench_host_cards`).
//
// Inputs: result records signed by the owner's benchmark key (from `nexus-bench record` or a p2pbench --keep-dir), the
// key file, the node id (`p2pnode -keygen FILE` prints it) and the served model tag. Output: one bundle file.
//
// Security: the key is read from an owner-only file and never printed (CWE-522, CWE-532); inputs are regular files
// with a size cap (CWE-59, CWE-400); the file is replaced in one step, so the node never reads half a bundle
// (CWE-367); errors are fixed words (CWE-209). Dependencies: Go standard library, sharepkg.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const maxHostResultFiles = 64

// hostCardCmd runs host-card; it returns the exit code (0 ok, 1 refused or failed, 2 bad arguments).
func hostCardCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2pbench host-card", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var results multi
	tag := fs.String("model", "", "model tag as the node serves it, for example qwen2.5:0.5b")
	peer := fs.String("node-id", "", "this node's id, 40 hex (p2pnode -keygen KEYFILE prints it)")
	keyFile := fs.String("key", "", "owner-only Ed25519 PKCS#8 file that signed the results (bench-ed25519.pk8)")
	fs.Var(&results, "result", "signed result record file (repeatable, at most 64)")
	days := fs.Int("valid-days", 14, "days until the card expires (1 to 30)")
	out := fs.String("out", "", "bundle file to write (replaced in one step)")
	if fs.Parse(args) != nil {
		return 2
	}
	if *tag == "" || *peer == "" || *keyFile == "" || *out == "" || fs.NArg() != 0 || len(results) == 0 ||
		len(results) > maxHostResultFiles || *days < 1 || *days > 30 {
		fmt.Fprintln(stderr, "p2pbench: host-card needs --model, --node-id, --key, --out, 1 to 64 --result and --valid-days 1 to 30")
		return 2
	}
	key, err := readAdvertKey(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench:", err)
		return 2
	}
	var recs [][]byte
	for _, p := range results {
		b, err := readRecordFile(p)
		if err != nil {
			fmt.Fprintln(stderr, "p2pbench:", err)
			return 1
		}
		recs = append(recs, b)
	}
	b, err := sharepkg.MakeHostBundle(recs, *tag, *peer, key, time.Now(), time.Duration(*days)*24*time.Hour)
	if err != nil {
		fmt.Fprintln(stderr, "p2pbench: refused:", err)
		return 1
	}
	if err := benchprov.ReplaceFile(*out, b); err != nil {
		fmt.Fprintln(stderr, "p2pbench: cannot write the bundle")
		return 1
	}
	fmt.Fprintf(stdout, "{\"ok\":true,\"bytes\":%d}\n", len(b))
	return 0
}

// readRecordFile reads one result record: a regular file of at most sharepkg.MaxBenchRecord bytes.
func readRecordFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > sharepkg.MaxBenchRecord {
		return nil, errors.New("a result must be a regular file of at most 512 KiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read a result file")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, sharepkg.MaxBenchRecord+1))
	if err != nil {
		return nil, errors.New("cannot read a result file")
	}
	return b, nil
}
