// `p2pbench swarm-publish`: hand signed result records to the benchmark peer network through a nexus-runtime on
// this machine (NBS-36 first part; internal/benchprov/swarm.go holds the rules and the security notes).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/benchprov"
)

// swarmPublishCmd parses the flags and prints one line with the counts.
//
// Exit codes: 0 done (even when some files were skipped), 1 the runtime could not be used, 2 bad flags.
// SECURITY: the token is read from an owner-only file and never printed (CWE-522, CWE-532).
func swarmPublishCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2pbench swarm-publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rt := fs.String("runtime", "http://127.0.0.1:11436", "address of the nexus-runtime on this machine (loopback only)")
	tok := fs.String("token-file", "", "owner-only file with the runtime's management token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tok == "" || fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: p2pbench swarm-publish --token-file FILE [--runtime URL] RECORD.json|FOLDER ...")
		return 2
	}
	if !benchprov.SwarmRuntimeOK(*rt) {
		fmt.Fprintln(stderr, "p2pbench: --runtime must be http(s)://127.0.0.1:<port>")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rep, err := benchprov.SwarmPublish(ctx, *rt, *tok, fs.Args())
	if err != nil {
		fmt.Fprintf(stderr, "p2pbench: %v (sent %d before that)\n", err, rep.Sent)
		return 1
	}
	fmt.Fprintf(stdout, "{\"sent\":%d,\"skipped\":%d}\n", rep.Sent, rep.Skipped)
	return 0
}
