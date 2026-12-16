// Command testhelpers builds the fake external tools that the lab's tool-runner tests exercise.
//
// The lab feeds the catalogue's {binary} slots with standalone executables, so the tests must not rely on
// POSIX shebang scripts: Windows does not run those from exec. The helper is a single program that inspects
// its own base name and behaves like the tool it is named after, keeping the test assertions identical on
// Linux and Windows.
//
// SECURITY: this directory is test-only code. It is never compiled into p2plab and is excluded from any
// shipped artefact; the fake tools echo fixed, non-secret text so they cannot leak a real value.
package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	urlpkg "net/url"
	"os"
	"strings"
	"time"
)

// main chooses the behaviour from the executable's own base name, so one build serves every fake tool.
//
// SECURITY: this is test-only code and is never built into p2plab; every mode is non-destructive and writes
// only the report path the lab hands it.
func main() {
	name := os.Args[0]
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSuffix(name, ".exe")
	switch name {
	case "silent-tool":
		// exit 0 with no output: the runner must report "no readable output", never "no findings".
	case "garbage-tool":
		fmt.Fprintln(os.Stderr, "Traceback: boom")
		os.Exit(2)
	case "ok-tool":
		// Same JSON shape as a one-result SARIF document, on stdout.
		fmt.Println(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"R1","level":"error","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":3}}}]}]}]}`)
	case "env-tool":
		// Print HOME and the broker socket it was given, proving the tool environment is private.
		fmt.Printf(`{"home":"%s","sock":"%s"}`, os.Getenv("HOME"), os.Getenv("P2P_LAB_INFER_SOCKET"))
	case "whatweb":
		whatweb()
	default:
		// An unknown binary is a broken tool, not a silent success: the runner reports it as a problem.
		os.Exit(3)
	}
}

// whatweb is the fake WhatWeb behaviour: it writes its argv, fetches the URL it is given (the last argument),
// and writes WhatWeb's JSON array to the file named after --log-json=.
//
// SECURITY: it is a test double with no network of its own beyond the loopback replica the lab starts; it
// never reads or writes outside the report path the lab passes it, and it prints no page content.
func whatweb() {
	report, url := "", ""
	args := os.Args[1:]
	// WhatWeb --log-json=FILE writes the JSON report; {url} is the target. The argv record goes beside
	// it (report + ".argv") unless the runner names another path in argv, because the lab builds a minimal
	// tool environment and cannot pass variables through it (NIST AC-6, CWE-526).
	for _, a := range args {
		if r, ok := strings.CutPrefix(a, "--log-json="); ok {
			report = r
			continue
		}
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			url = a // the target is the last non-option argument
		}
	}
	if report == "" || url == "" {
		fmt.Fprintln(os.Stderr, "whatweb: --log-json and a target url are required")
		os.Exit(2)
	}
	// Record argv beside the report for the test's own assertion (the test reads report + ".argv").
	// SECURITY: the write is confined to the private directory the lab created for this tool.
	argvPath := report + ".argv"
	// The runner can prepend an element to the tool's argv (P2P_LAB_TOOL_ARGS, external.go), so a test can
	// name the record path there when the lab's minimal environment cannot carry a variable (NIST AC-6,
	// CWE-526). Only this fake reads it; no real tool's argv is affected.
	if len(args) > 0 && strings.HasPrefix(args[0], "ARGS=") {
		argvPath = args[0][len("ARGS="):]
	}
	if err := os.WriteFile(argvPath, []byte(strings.Join(args, "\n")+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "record argv:", err)
	}
	server := ""
	if resp, err := fetch(url); err == nil {
		server = resp
	}
	// WhatWeb reports the server header it saw; a fake server that answers nothing would be a silent pass,
	// so a missing header is a failure rather than an empty version.
	if server == "" {
		fmt.Fprintln(os.Stderr, "whatweb: the replica did not answer with a Server header")
		os.Exit(1)
	}
	// The plugin key is the product and the version entry is only the version, exactly as the real tool reports
	// ("nginx" -> "1.18.0"), which the parser turns into the evidence "nginx 1.18.0".
	version := server
	if i := strings.IndexByte(version, '/'); i > 0 {
		version = version[i+1:]
	}
	doc := fmt.Sprintf("[\n{\"target\":%q,\"plugins\":{\"nginx\":{\"version\":[%q]},\"Title\":{\"string\":[\"Shop\"]}}}\n]\n",
		url, version)
	if err := os.WriteFile(report, []byte(doc), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "whatweb: write report:", err)
		os.Exit(1)
	}
}

// fetch performs a single GET and returns the value of the Server response header, or "" on any error.
// The client skips proxy variables so it reaches the loopback replica even when the machine has one set.
func fetch(url string) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	// SECURITY: do not honour http_proxy/HTTPS_PROXY for the loopback target; a proxy could redirect the
	// lab's request off the local replica (CWE-918 SSRF via proxy misconfiguration).
	if u, err := urlpkg.Parse(url); err == nil {
		if u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" {
			client.Transport = &http.Transport{
				Proxy:       nil,
				DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			}
		}
	}
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Header.Get("Server"), nil
}
