package main

// ci_test.go: `p2pnode --ci-op` as a person uses it (SHP-N14): the arguments, the question, the exit codes and the JSON in
// this process, and the whole way through a relay with the real programs. Limits, queue and hostile peers are tested in
// internal/fleetci. Every script here ends by itself within 25 seconds and writes to the test's own folders only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetci"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// TestMain lets this test program be the supervisor of a step, as main does.
func TestMain(m *testing.M) {
	if code, handled := fleetci.HelperMain(); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// ciCtx runs p2pnode with the --ci-* and --fleet-* arguments of a command line, as main does.
func ciCtx(t *testing.T, ctx context.Context, stdin string, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := fs.String("config", "", "")
	var f fleetFlags
	var a ciFlags
	f.register(fs)
	a.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	if err := noStrayWords(fs); err != nil || !a.given(fs) {
		t.Fatalf("%q: %v", args, err)
	}
	return ciRunCtx(ctx, a, f, *cfg, strings.NewReader(stdin), stdout, stderr)
}

func ci(t *testing.T, stdin string, args ...string) (code int, out map[string]any, text string) {
	t.Helper()
	var o, e bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	code = ciCtx(t, ctx, stdin, &o, &e, args...)
	out = map[string]any{}
	if err := json.Unmarshal(o.Bytes(), &out); err != nil && (code != 2 || o.Len() > 0) {
		t.Fatalf("%q: exit %d, no JSON on stdout: %s\n%s", args, code, o.String(), e.String())
	}
	noKeys(t, o.String()+e.String(), args)
	return code, out, e.String()
}

// ciAs puts the arguments that name machine d in front of the others.
func (d device) ciAs(op string, args ...string) []string {
	return append([]string{"--ci-op", op, "--fleet-key", d.key, "--fleet-log", d.log}, args...)
}

// checksFile writes a checks file without a sandbox; checks maps names to sh scripts.
func checksFile(t *testing.T, checks map[string]string) string {
	t.Helper()
	all := map[string]any{}
	for n, s := range checks {
		all[n] = map[string]any{"steps": [][]string{{"sh", "-c", s}}, "timeout_s": 60}
	}
	b, _ := json.Marshal(map[string]any{"schema": "nexus-ci-checks/1", "sandbox": "none", "path": []string{"/usr/bin", "/bin"}, "min_free_mb": 1, "checks": all})
	name := filepath.Join(t.TempDir(), "checks.json")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// offerHere switches a runner on in this process and returns its address.
func offerHere(t *testing.T, d device, checks string) (addr string, errText *syncBuffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var out syncBuffer
	errText = &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- ciCtx(t, ctx, "", &out, errText, d.ciAs("offer", "--ci-accept", "on", "--ci-checks", checks, "--ci-listen", "127.0.0.1:0")...)
	}()
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("offer ended with %d: %s", code, errText.String())
		}
	})
	return listening(t, &out), errText
}

func listening(t *testing.T, out *syncBuffer) string {
	t.Helper()
	var hello struct {
		Listening string `json:"listening"`
	}
	for i := 0; json.Unmarshal([]byte(out.String()), &hello) != nil; i++ {
		if i > 1000 {
			t.Fatalf("offer: %s", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return hello.Listening
}

func notOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the checks of these tests are sh scripts")
	}
}

func TestCICommands(t *testing.T) {
	notOnWindows(t)
	a, b, _ := teleportFleet(t)
	addr, runnerSays := offerHere(t, b, checksFile(t, map[string]string{"good": "cat main.txt", "bad": "echo broken; exit 3", "slow": "sleep 20"}))
	repo, dir := checkout(t), t.TempDir()
	head := testGit(t, repo, "rev-parse", "HEAD")
	if text := runnerSays.String(); !strings.Contains(text, "WARNING") || !strings.Contains(text, "all rights of this account") {
		t.Errorf("the owner of the runner is not told what it means: %s", text)
	}
	run := func(check string, more ...string) []string {
		return a.ciAs("run", append([]string{"--ci-from", repo, "--ci-check", check, "--ci-to", b.pub, "--ci-peer", addr}, more...)...)
	}

	// The person sees where the commit goes; only "yes" sends it.
	for _, answer := range []string{"", "y\n", "no\n", "Yes\n"} {
		code, out, text := ci(t, answer, run("good")...)
		if code != 1 || out["ok"] != false || !strings.Contains(text, "not confirmed") {
			t.Fatalf("answer %q: %d %v %s", answer, code, out, text)
		}
		for _, want := range []string{head[:12], "project", fleet.DeviceID(b.pub)[:12], "home", `sandbox "none"`, "changes that are not committed"} {
			if !strings.Contains(text, want) {
				t.Errorf("the question does not show %q:\n%s", want, text)
			}
		}
	}
	if _, out, _ := ci(t, "", b.ciAs("list")...); len(out["jobs"].([]any)) != 0 {
		t.Fatalf("sent without a yes: %v", out)
	}
	file := filepath.Join(dir, "good.json")
	code, out, text := ci(t, "yes\n", run("good", "--ci-result", file)...)
	good, _ := out["result"].(map[string]any)
	if code != 0 || out["state"] != "passed" || good["commit"] != head || good["runner"] != b.pub || good["from"] != a.pub ||
		good["log_tail"] != "== step sh\none\n" || out["result_file"] != file || !strings.Contains(text, "PASSED") {
		t.Fatalf("run: %d %v %s", code, out, text)
	}
	if code, _, text = ci(t, "", run("good", "--ci-yes", "--ci-result", file)...); code != 1 || !strings.Contains(text, "exists already") {
		t.Fatalf("over an old result: %d %s", code, text)
	}
	if code, out, text = ci(t, "", run("bad", "--ci-yes")...); code != exitNotPassed || out["state"] != "failed" || !strings.Contains(text, "broken") || !strings.Contains(text, "FAILED") {
		t.Fatalf("a failing check: %d %v %s", code, out, text)
	}
	if code, out, _ = ci(t, "", run("other", "--ci-yes")...); code != 1 || out["word"] != fleetci.RefusedCheck {
		t.Fatalf("an unknown check: %d %v", code, out)
	}

	// verify: the own result again; a changed one; one for a machine that never asked.
	if code, out, text = ci(t, "", a.ciAs("verify", "--ci-result", file)...); code != 0 || out["state"] != "passed" {
		t.Fatalf("verify: %d %v %s", code, out, text)
	}
	changed := filepath.Join(dir, "changed.json")
	if err := os.WriteFile(changed, []byte(strings.Replace(readText(t, file), head, strings.Repeat("a", 40), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ = ci(t, "", a.ciAs("verify", "--ci-result", changed)...); code != 1 || out["word"] != "forged" {
		t.Fatalf("verify a changed result: %d %v", code, out)
	}
	if code, out, _ = ci(t, "", b.ciAs("verify", "--ci-result", file)...); code != 1 || out["ok"] != false {
		t.Fatalf("verify on another machine: %d %v", code, out)
	}

	// A job that is ended: once by the device that asked, once by the owner of the runner. Then its result is fetched.
	for i, by := range [][]string{a.ciAs("cancel", "--ci-peer", addr), b.ciAs("cancel")} {
		ended := make(chan int, 1)
		var o, e syncBuffer
		go func() { ended <- ciCtx(t, context.Background(), "", &o, &e, run("slow", "--ci-yes")...) }()
		job := ""
		for n := 0; job == ""; n++ {
			if n > 200 {
				t.Fatalf("the job does not start: %s", e.String())
			}
			time.Sleep(50 * time.Millisecond)
			_, out, _ = ci(t, "", a.ciAs("list", "--ci-to", b.pub, "--ci-peer", addr)...)
			for _, j := range out["jobs"].([]any) {
				if m := j.(map[string]any); m["state"] == "running" {
					job = m["job"].(string)
				}
			}
		}
		if code, out, text = ci(t, "", append(by, "--ci-job", job[:8])...); code != 0 || out["job"] != job {
			t.Fatalf("cancel %d: %d %v %s", i, code, out, text)
		}
		if code = <-ended; code != exitNotPassed || !strings.Contains(e.String(), "CANCELED") {
			t.Fatalf("a canceled job: %d %s", code, e.String())
		}
		if code, out, _ = ci(t, "", a.ciAs("fetch", "--ci-job", job[:8], "--ci-peer", addr)...); code != exitNotPassed || out["state"] != "canceled" {
			t.Fatalf("fetch: %d %v", code, out)
		}
	}
	if code, out, _ = ci(t, "", b.ciAs("cancel", "--ci-job", "00000000")...); code != 1 || out["word"] != fleetci.RefusedNoJob {
		t.Fatalf("cancel nothing: %d %v", code, out)
	}
	if _, out, _ = ci(t, "", a.ciAs("list")...); len(out["asked"].([]any)) != 4 || len(out["jobs"].([]any)) != 0 {
		t.Fatalf("list of the asker: %v", out)
	}
	if _, out, _ = ci(t, "", b.ciAs("list")...); len(out["asked"].([]any)) != 0 || len(out["jobs"].([]any)) != 4 {
		t.Fatalf("list of the runner: %v", out)
	}

	// The runner is removed from the fleet: a good result with its signature does not count any more.
	offline(t, a, fleetFlags{op: "remove", device: b.pub})
	if code, out, _ = ci(t, "", a.ciAs("verify", "--ci-result", file)...); code != 1 || out["word"] != "removed_device" {
		t.Fatalf("verify a result of a removed runner: %d %v", code, out)
	}
	if code, _, text = ci(t, "", run("good", "--ci-yes")...); code != 1 || !strings.Contains(text, "no device of this fleet") {
		t.Fatalf("run on a removed machine: %d %s", code, text)
	}
}

// TestCIBest: the gateway ranks three machines, the first one has no forward, the second one lacks the check.
func TestCIBest(t *testing.T) {
	notOnWindows(t)
	g, a, b := rankingFleet(t)
	t.Setenv(node.FleetAPIKeyEnv, "") // a runner refuses to start with it; the asker reads a file instead
	c, d := newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org")
	for _, x := range []device{c, d} {
		offline(t, a, fleetFlags{op: "add", device: x.pub, label: "server"})
	}
	for _, x := range []device{b, c, d} {
		copyFile(t, a.log, x.log)
	}
	t.Setenv("HOME", t.TempDir())
	addrC, _ := offerHere(t, c, checksFile(t, map[string]string{"other": "true"}))
	addrD, _ := offerHere(t, d, checksFile(t, map[string]string{"good": "true"}))
	g.answer = func(k fleet.Ask) (int, any) {
		var rows []any
		for i, x := range []device{a, b, c, d} {
			rows = append(rows, map[string]any{"rank": i + 1, "device_id": fleet.DeviceID(x.pub), "label": "x", "node": "n", "free_slots": 1, "inflight": 0, "vram_gb": 8,
				"ram_gb": 32, "cpu_cores": 8, "has_model": false, "decode_tps": 0, "fit_source": "card", "path": "attached", "why": []string{"free_slot"}})
		}
		return 200, map[string]any{"object": "fleet.dispatch", "fleet_id": k.Fleet, "read_only": true, "ranked": rows, "unavailable": []any{}, "not_known": []string{}}
	}
	key := filepath.Join(t.TempDir(), "api.key")
	if err := os.WriteFile(key, []byte(fleetTestKey), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--ci-op", "run", "--config", a.cfg, "--fleet-log", a.log, "--fleet-api-key-file", key, "--ci-from", checkout(t), "--ci-check", "good", "--ci-to", "best", "--ci-yes",
		"--ci-peer", fleet.DeviceID(c.pub) + "=" + addrC}
	if code, out, text := ci(t, "", args...); code != 1 || !strings.Contains(text, "no machine of the ranking") {
		t.Fatalf("nobody fits: %d %v %s", code, out, text)
	}
	code, out, text := ci(t, "", append(args, "--ci-peer", d.pub+"="+addrD)...)
	r, _ := out["result"].(map[string]any)
	if code != 0 || r["runner"] != d.pub || !strings.Contains(text, "no --ci-peer leads to it") || !strings.Contains(text, "no check with that name") || !strings.Contains(text, "place 4 of the ranking takes the job") {
		t.Fatalf("best: %d %v %s", code, out, text)
	}
}

func TestCIArguments(t *testing.T) {
	a, b, _ := teleportFleet(t)
	checks, repo := checksFile(t, map[string]string{"good": "true"}), checkout(t)
	offer := []string{"--ci-checks", checks, "--ci-listen", "127.0.0.1:0"}
	run := []string{"--ci-from", repo, "--ci-to", b.pub, "--ci-peer", "127.0.0.1:9"}
	for name, args := range map[string][]string{
		"no action":            a.ciAs(""),
		"unknown action":       a.ciAs("exec"),
		"offer without accept": a.ciAs("offer", offer...),
		"accept off":           a.ciAs("offer", append(offer, "--ci-accept", "off")...),
		"accept yes":           a.ciAs("offer", append(offer, "--ci-accept", "yes")...),
		"offer without checks": a.ciAs("offer", "--ci-accept", "on", "--ci-listen", "127.0.0.1:0"),
		"checks are a folder":  a.ciAs("offer", "--ci-accept", "on", "--ci-listen", "127.0.0.1:0", "--ci-checks", repo),
		"run without a check":  a.ciAs("run", run...),
		"a command as a check": a.ciAs("run", append(run, "--ci-check", "good; id")...),
		"a flag as a check":    a.ciAs("run", append(run, "--ci-check", "--help")...),
		"run with checks":      a.ciAs("run", append(run, "--ci-check", "good", "--ci-checks", checks)...),
		"too large":            a.ciAs("run", append(run, "--ci-check", "good", "--ci-max-mb", "5000")...),
		"best without config":  a.ciAs("run", "--ci-from", repo, "--ci-check", "good", "--ci-to", "best", "--ci-peer", "127.0.0.1:9"),
		"list half":            a.ciAs("list", "--ci-to", b.pub),
		"a path as a job":      a.ciAs("cancel", "--ci-job", "../../../x"),
		"a short job":          a.ciAs("cancel", "--ci-job", "ab"),
		"a fleet action":       a.ciAs("list", "--fleet-op", "sync"),
		"a model":              a.ciAs("list", "--fleet-model", "x"),
		"no log":               {"--ci-op", "list", "--fleet-key", a.key},
		"no key":               {"--ci-op", "list", "--fleet-log", a.log},
		"a missing key":        {"--ci-op", "list", "--fleet-log", a.log, "--fleet-key", a.key + "x"},
		"a missing log":        {"--ci-op", "list", "--fleet-log", a.log + "x", "--fleet-key", a.key},
	} {
		if code, _, text := ci(t, "", args...); code != 2 || text == "" {
			t.Errorf("%s: exit %d %s", name, code, text)
		}
	}
	for name, args := range map[string][]string{
		"another address than loopback": a.ciAs("offer", "--ci-accept", "on", "--ci-checks", checks, "--ci-listen", "0.0.0.0:0"),
		"a peer that is not loopback":   a.ciAs("run", "--ci-from", repo, "--ci-check", "good", "--ci-to", b.pub, "--ci-peer", "192.0.2.1:80"),
		"a peer by name":                a.ciAs("run", "--ci-from", repo, "--ci-check", "good", "--ci-to", b.pub, "--ci-peer", "localhost:80"),
		"nobody there":                  a.ciAs("run", append(run, "--ci-check", "good")...),
		"this machine":                  a.ciAs("run", "--ci-from", repo, "--ci-check", "good", "--ci-to", a.pub, "--ci-peer", "127.0.0.1:9"),
		"a label":                       a.ciAs("run", "--ci-from", repo, "--ci-check", "good", "--ci-to", "home", "--ci-peer", "127.0.0.1:9"),
	} {
		if runtime.GOOS == "windows" && name == "another address than loopback" {
			continue // the checks file names Unix folders
		}
		if code, out, text := ci(t, "", args...); code != 1 || out["ok"] != false {
			t.Errorf("%s: exit %d %v %s", name, code, out, text)
		}
	}
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	if code, _, text := ci(t, "", a.ciAs("offer", append(offer, "--ci-accept", "on")...)...); code != 2 || !strings.Contains(text, node.FleetAPIKeyEnv) || strings.Contains(text, fleetTestKey) {
		t.Errorf("offer with the API key in the environment: %d %s", code, text)
	}
}

// TestCIThroughARelay uses the real programs the way docs/features/fleet-ci-runners.md says, then kills the runner while a
// job runs: the job's processes end with it, and the next start says "interrupted".
func TestCIThroughARelay(t *testing.T) {
	notOnWindows(t)
	nodeProg, reachProg := buildPrograms(t) // first: afterwards HOME is another one, without Go's caches
	laptop, home, _ := teleportFleet(t)
	repo, dir := checkout(t), t.TempDir()
	tag := filepath.Join(dir, "tag")
	checks := checksFile(t, map[string]string{"good": "cat main.txt", "slow": "setsid sh -c 'sleep 20; :' " + tag + " & sleep 20"})

	certFile, keyFile, _, _ := relayCert(t, dir)
	relayPort := freeTCP(t)
	start(t, reachProg, "relay", "--listen", "127.0.0.1:"+relayPort, "--name", "127.0.0.1", "--cert", certFile, "--key", keyFile, "--dial-allow-list", "on")
	relayArgs := []string{"--relay", "https://127.0.0.1:" + relayPort + "/", "--ca", certFile, "--allow-private-relay", "--require-post-quantum", "on"}
	port := freeTCP(t)
	offer := home.ciAs("offer", "--ci-accept", "on", "--ci-checks", checks, "--ci-listen", "127.0.0.1:"+port)
	runner := start(t, nodeProg, offer...)
	listening(t, &runner.out)
	_, list, _ := fleetCall(t, fleetFlags{op: "devices", log: home.log}, "", "")
	start(t, reachProg, append([]string{"serve", "--key-file", home.key, "--dial-allow-fleet", home.log, "--dial-allow-fleet-id", list["fleet_id"].(string),
		"--port-forward-ports", port}, relayArgs...)...)
	homeKey, _ := hex.DecodeString(home.pub)
	local := "127.0.0.1:" + freeTCP(t)
	for i := 0; ; i++ { // until the agent is registered
		fwd := start(t, reachProg, append([]string{"forward", "--to", reach.RelayName(fleet.DeviceID(home.pub)) + ":" + strconv.Itoa(reach.DefaultPortForwardService),
			"--dialer-key-file", laptop.key, "--to-key", base64.StdEncoding.EncodeToString(homeKey), "--remote-port", port, "--listen", local}, relayArgs...)...)
		if fwd.waitFor(t, " open: ") {
			break
		}
		if i > 60 {
			t.Fatalf("no forward:\n%s", fwd.err.String())
		}
		time.Sleep(250 * time.Millisecond)
	}
	run := func(check string) *program {
		return start(t, nodeProg, laptop.ciAs("run", "--ci-from", repo, "--ci-check", check, "--ci-to", home.pub, "--ci-peer", local, "--ci-yes")...)
	}
	good := run("good")
	select {
	case <-good.done:
	case <-time.After(time.Minute):
		t.Fatal("run hangs")
	}
	var out struct {
		State  string         `json:"state"`
		Result fleetci.Result `json:"result"`
	}
	if err := json.Unmarshal([]byte(good.out.String()), &out); err != nil || good.cmd.ProcessState.ExitCode() != 0 || out.State != "passed" ||
		out.Result.Runner != home.pub || out.Result.Commit != testGit(t, repo, "rev-parse", "HEAD") || !strings.Contains(out.Result.LogTail, "one") {
		t.Fatalf("run through the relay: %v %s\n%s", err, good.out.String(), good.err.String())
	}

	slow := run("slow")
	slow.waitFor(t, "ci: running")
	children := func() (n int) {
		files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, f := range files {
			if b, _ := os.ReadFile(f); strings.HasSuffix(string(b), "\x00"+tag+"\x00") {
				n++
			}
		}
		return n
	}
	wait := func(what string, f func() bool) {
		t.Helper()
		for i := 0; !f(); i++ {
			if i > 300 {
				t.Fatalf("still not: %s", what)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if runtime.GOOS == "linux" {
		wait("the job's child runs", func() bool { return children() > 0 })
	}
	_ = runner.cmd.Process.Kill() // our own runner, without a chance to tidy up
	<-runner.done
	wait("the job's processes are gone", func() bool { return children() == 0 })
	<-slow.done
	if code := slow.cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(slow.err.String(), "--ci-op fetch") {
		t.Fatalf("the asker of a killed runner: %d %s", code, slow.err.String())
	}
	runner = start(t, nodeProg, offer...)
	listening(t, &runner.out)
	_, asked, _ := ci(t, "", laptop.ciAs("list")...)
	var last map[string]any
	for _, x := range asked["asked"].([]any) {
		if m := x.(map[string]any); m["check"] == "slow" {
			last = m
		}
	}
	if last["state"] != "no_result_yet" {
		t.Fatalf("a job without a result: %v", asked)
	}
	if code, res, text := ci(t, "", laptop.ciAs("fetch", "--ci-job", last["job"].(string), "--ci-peer", local)...); code != exitNotPassed || res["state"] != "interrupted" {
		t.Fatalf("after the restart: %d %v %s", code, res, text)
	}
}
