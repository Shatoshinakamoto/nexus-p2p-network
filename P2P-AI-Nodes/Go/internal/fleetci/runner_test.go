package fleetci

// runner_test.go -- what a job may and may not do on a runner: its environment, its limits, its processes, its log. Every
// script is bounded by itself, see helpers_test.go.

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

func TestJobIsRunAndSigned(t *testing.T) {
	ms := newFleet(t, 2)
	g := serve(t, ms[0], config(t, map[string]Check{
		"good":  sh("cat hello.txt; git status --porcelain; git rev-parse HEAD"),
		"two":   {Steps: [][]string{{"cat", "inner.txt"}, {"sh", "-c", "exit 7"}, {"echo", "never"}}, Dir: "sub"},
		"nodir": {Steps: [][]string{{"true"}}, Dir: "missing"},
	}))
	dir := repo(t)
	put(t, dir, "hello.txt", "changed and not committed\n") // stays behind
	put(t, dir, "new.txt", "not committed\n")
	head := git(t, dir, "rev-parse", "HEAD")

	r := g.must(ms[1], dir, "good", StatePassed)
	if r.Commit != head || r.From != ms[1].pub || r.Runner != ms[0].pub || r.Check != "good" || r.Step != 1 || r.ExitCode != 0 || r.Sandbox != SandboxNone ||
		r.System != runtime.GOOS+"/"+runtime.GOARCH || r.Started == "" || r.LogTail != "== step sh\ncommitted\n"+head+"\n" ||
		r.LogBytes != int64(len(r.LogTail)) || r.LogSHA256 != shaHex([]byte(r.LogTail)) {
		t.Fatalf("result: %+v", r)
	}
	if b, err := os.ReadFile(g.r.store.at(r.Job, logFile)); err != nil || shaHex(b) != r.LogSHA256 {
		t.Fatalf("the log on the runner is not the one in the result: %v", err)
	}
	if r = g.must(ms[1], dir, "two", StateFailed); r.Step != 2 || r.ExitCode != 7 || !strings.Contains(r.LogTail, "inner") || strings.Contains(r.LogTail, "never") {
		t.Fatalf("a failing step: %+v", r)
	}
	if r = g.must(ms[1], dir, "nodir", StateNotStarted); r.ExitCode != -1 {
		t.Fatalf("a missing folder: %+v", r)
	}
	if a := g.audited(); !strings.Contains(a, "queued check=good commit="+head[:12]) || !strings.Contains(a, "ended check=two state=failed") ||
		strings.Contains(a, r.Job) || strings.Contains(a, ms[1].pub) {
		t.Fatalf("audit lines:\n%s", a)
	}
}

func TestJobEnvironment(t *testing.T) {
	t.Setenv("P2P_FLEET_API_KEY", "made-up-value")
	t.Setenv("SSH_AUTH_SOCK", "/run/agent")
	t.Setenv("SOME_SETTING", "of-the-runner")
	ms := newFleet(t, 2)
	k := sh("env; echo; ls -l /proc/self/fd; touch $HOME/h $TMPDIR/t")
	k.Env = map[string]string{"FLAVOR": "vanilla"}
	g := serve(t, ms[0], config(t, map[string]Check{"env": k}))
	r := g.must(ms[1], repo(t), "env", StatePassed)
	got := map[string]string{}
	env, _, _ := strings.Cut(strings.TrimPrefix(r.LogTail, "== step sh\n"), "\n\n")
	for l := range strings.Lines(env) {
		if n, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			got[n] = v
		}
	}
	for n, want := range map[string]string{"HOME": "<job>/home", "TMPDIR": "<job>/tmp", "TMP": "<job>/tmp", "TEMP": "<job>/tmp", "CI": "true",
		"LANG": "C.UTF-8", "FLAVOR": "vanilla", "PATH": "/usr/local/bin:/usr/bin:/bin", jobMark: r.Job, "PWD": "<job>/src"} {
		if got[n] != want {
			t.Errorf("%s is %q, want %q", n, got[n], want)
		}
		delete(got, n)
	}
	for _, n := range []string{"_", "SHLVL", "OLDPWD"} { // a shell sets these itself
		delete(got, n)
	}
	if len(got) > 0 {
		t.Errorf("more than the small environment: %v", got)
	}
	// SECURITY: the pipes to the runner are not passed on. ls has its own three files and the folder it lists.
	if runtime.GOOS == "linux" && regexp.MustCompile(` ([4-9]|\d\d) -> `).MatchString(r.LogTail) {
		t.Errorf("a step has open files of its supervisor:\n%s", r.LogTail)
	}
}

func TestLimits(t *testing.T) {
	ms := newFleet(t, 2)
	limited := func(script string, edit func(*Check)) Check {
		k := sh(script)
		edit(&k)
		return k
	}
	// Each script goes well over its limit, then waits: only the runner's limit ends it before its 20 seconds are over.
	files := "i=0; while [ $i -lt 30 ]; do head -c 1048576 /dev/zero > f$i; i=$((i+1)); done; sleep 20"
	g := serve(t, ms[0], config(t, map[string]Check{
		"output":     limited("head -c 8000000 /dev/zero | tr '\\0' 'a'; sleep 20", func(k *Check) { k.MaxOutputMB = 1 }),
		"time":       limited("echo begin; trap '' TERM INT HUP; sleep 20", func(k *Check) { k.TimeoutS = 2 }),
		"files":      limited(files, func(k *Check) { k.MaxDiskMB = 15 }),
		"tmp-files":  limited("cd $TMPDIR; "+files, func(k *Check) { k.MaxDiskMB = 15 }),
		"tiny-files": limited("mkdir d; cd d; i=0; while [ $i -lt 3000 ]; do : > f$i; i=$((i+1)); done; sleep 20", func(k *Check) { k.MaxDiskMB = 1 }),
		"processes":  limited("i=0; while [ $i -lt 30 ]; do sleep 20 & i=$((i+1)); done; wait", func(k *Check) { k.MaxProcs = 15 }),
		"one-file":   limited("head -c 30000000 /dev/zero > big && echo written", func(k *Check) { k.MaxDiskMB = 15 }),
	}))
	dir := repo(t)
	for check, state := range map[string]string{"output": StateOutput, "time": StateTimeout, "files": StateDisk, "tmp-files": StateDisk,
		"tiny-files": StateDisk, "processes": StateProcs} {
		if runtime.GOOS != "linux" && check == "processes" {
			continue
		}
		begin := time.Now()
		r := g.must(ms[1], dir, check, state)
		if d := time.Since(begin); d > 18*time.Second {
			t.Errorf("%s took %s: it ended by itself", check, d)
		}
		if r.ExitCode != -1 || r.LogBytes > 1<<20 || len(r.LogTail) > maxTail {
			t.Errorf("%s: exit %d, %d bytes of log, tail %d", check, r.ExitCode, r.LogBytes, len(r.LogTail))
		}
		if n := marked(r.Job); n > 0 {
			t.Errorf("%s left %d process(es)", check, n)
		}
	}
	// One file larger than the share: the system stops the write, or the look at the disk ends the job first.
	r, err := g.send(ms[1], dir, "one-file")
	if err != nil || (r.State != StateFailed && r.State != StateDisk) || strings.Contains(r.LogTail, "written") {
		t.Errorf("a file larger than the share: %+v %v", r, err)
	}
}

// TestNothingSurvivesAJob: children that leave the process group, the session and their parent, ignore signals, or drop the
// mark of the job. Each names a file of this test on its command line, so that the test counts its own and no others.
func TestNothingSurvivesAJob(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("orphans are owned on Linux and Windows only")
	}
	ms := newFleet(t, 2)
	tag, kept := filepath.Join(t.TempDir(), "tag"), t.TempDir()
	put(t, kept, "file", "stays")
	child := " sh -c 'trap \"\" TERM HUP; sleep 20; :' " + tag
	escape := "setsid" + child + " & (setsid" + child + " &) ; (env -i /usr/bin/setsid" + child + " &); nohup" + child + " >/dev/null 2>&1 & sleep 0.5; "
	late := sh(escape + "sleep 20")
	late.TimeoutS = 2
	g := serve(t, ms[0], config(t, map[string]Check{"escape": sh(escape + "echo over"), "late": late,
		"readonly": sh("mkdir -p a/b; echo x > a/b/c; ln -s " + kept + " a/link; chmod 500 a/b a; mkdir $HOME/ro; chmod 0 $HOME/ro")}))
	dir := repo(t)
	alive := func() (n int) {
		files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, f := range files {
			if b, _ := os.ReadFile(f); strings.HasSuffix(string(b), "\x00"+tag+"\x00") {
				n++
			}
		}
		return n
	}
	for check, state := range map[string]string{"escape": StatePassed, "late": StateTimeout} {
		r := g.must(ms[1], dir, check, state)
		if n := alive(); n > 0 || marked(r.Job) > 0 {
			t.Errorf("%s left %d process(es)", check, n)
		}
	}
	r := g.must(ms[1], dir, "readonly", StatePassed)
	if _, err := os.Lstat(g.r.store.at(r.Job, runFolder)); !os.IsNotExist(err) {
		t.Errorf("read-only folders were left: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(kept, "file")); err != nil || string(b) != "stays" {
		t.Fatalf("a link out of the job's folder was followed: %v", err)
	}
}

func TestLogTailHasNoKeys(t *testing.T) {
	ms := newFleet(t, 2)
	// Put together here, so that no scanner takes this file for a leak. Neither was ever a key.
	token := "ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "Zz19qX"
	block := "-----BEGIN PRIVATE " + "KEY-----\nMADEUPMADEUPMADEUP\n-----END PRIVATE " + "KEY-----"
	g := serve(t, ms[0], config(t, map[string]Check{"keys": {Steps: [][]string{
		{"printf", "%s", "use " + token + " now\n" + block + "\n\x1b[31mred\x1b[0m \x1b]0;title\x07bell\x07\u202e\r\n\xff\xfe"},
		{"sh", "-c", "echo $HOME $PWD"}}}}))
	r := g.must(ms[1], repo(t), "keys", StatePassed)
	if strings.Contains(r.LogTail, "ghp_") || strings.Contains(r.LogTail, "MADEUP") || strings.ContainsAny(r.LogTail, "\x1b\r\x07\u202e") ||
		!strings.Contains(r.LogTail, "red bell") || !strings.Contains(r.LogTail, "<job>/home <job>/src") || !strings.Contains(r.LogTail, "[a private key]") {
		t.Fatalf("tail: %q", r.LogTail)
	}
	// A key that the cut of the tail would divide in the middle.
	filler := strings.Repeat("0123456789abcde\n", (maxTail-20)/16)
	for cut := range 80 {
		w := &logWriter{sum: sha256.New(), end: []byte(strings.Repeat("x", 9000) + " " + token + "\n" + filler + strings.Repeat("y", cut))}
		if _, _, tail := w.finish(""); strings.Contains(tail, token[14:30]) {
			t.Fatalf("half a key at cut %d", cut)
		}
	}
}

func TestSandboxWrites(t *testing.T) {
	if sandbox.LandlockABI() < 1 {
		t.Skip("no Landlock here")
	}
	ms := newFleet(t, 2)
	outside := t.TempDir()
	g := serve(t, ms[0], config(t, map[string]Check{"write": sh("echo in > here && echo t > $TMPDIR/t && echo h > $HOME/h && ! echo out > " + outside +
		"/x && ! echo out > ../../job.json && echo confined")}, func(c *Config) { c.Sandbox = SandboxWrites }))
	r := g.must(ms[1], repo(t), "write", StatePassed)
	if !strings.Contains(r.LogTail, "confined") || r.Sandbox != SandboxWrites || len(folder(t, outside)) > 0 {
		t.Fatalf("%+v", r)
	}
}

// TestSandboxNative needs the real p2p-nativebox: FLEETCI_TEST_NATIVEBOX is its full path.
func TestSandboxNative(t *testing.T) {
	helper := os.Getenv("FLEETCI_TEST_NATIVEBOX")
	if helper == "" {
		t.Skip("FLEETCI_TEST_NATIVEBOX is not set")
	}
	ms := newFleet(t, 2)
	put(t, ms[0].dir, "outside.txt", "of the runner")
	t.Chdir(ms[0].dir)
	g := serveIn(t, ms[0], "runner", config(t, map[string]Check{ // a relative folder, as in p2pnode --fleet-log fleet.json
		"box":    sh("cat hello.txt && echo in > here && ! cat " + ms[0].dir + "/outside.txt && echo boxed"),
		"escape": sh("(setsid sleep 20 &); sleep 0.3; echo over")},
		func(c *Config) { c.Sandbox, c.SandboxHelper = SandboxNative, helper }))
	r := g.must(ms[1], repo(t), "box", StatePassed)
	if !strings.Contains(r.LogTail, "committed") || !strings.Contains(r.LogTail, "boxed") || strings.Contains(r.LogTail, "of the runner") || r.Sandbox != SandboxNative {
		t.Fatalf("%+v", r)
	}
	if r = g.must(ms[1], repo(t), "escape", StatePassed); marked(r.Job) > 0 {
		t.Fatal("a process survived the sandbox")
	}
}

func TestStopAndRecover(t *testing.T) {
	ms := newFleet(t, 2)
	c := config(t, map[string]Check{"slow": sh("echo begin; sleep 20"), "fast": sh("true")})
	g := serve(t, ms[0], c)
	dir := repo(t)
	running := g.background(ms[1], dir, "slow")
	running.until(t, StateRunning)
	waiting := g.background(ms[1], dir, "slow")
	waiting.until(t, StateQueued)
	g.stop()
	for _, s := range []*sent{running, waiting} {
		if r, err := s.end(t); err != nil || r.State != StateInterrupted {
			t.Fatalf("switched off: %+v %v", r, err)
		}
	}
	// What a killed runner leaves: a job that is "running" with its folder, and one that was still arriving.
	id, half := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	now := time.Now().UTC().Format(time.RFC3339)
	j := Job{Ask: running.Ask, State: StateRunning, Queued: now, Started: now}
	j.Job = id
	for _, d := range []string{id, half} {
		put(t, g.r.store.at(d, runFolder), "src/file", "x")
	}
	if err := g.r.store.put(id, jobFile, j); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(g.r.store.at(id, logFile), []byte("begin\n")); err != nil {
		t.Fatal(err)
	}
	g2 := serve(t, ms[0], c)
	g2.must(ms[1], dir, "fast", StatePassed)
	r := g2.r.store.result(id)
	if r == nil || r.State != StateInterrupted || r.LogBytes != 6 || r.LogSHA256 != shaHex([]byte("begin\n")) {
		t.Fatalf("after a killed runner: %+v", r)
	}
	if _, err := os.Lstat(g2.r.store.at(half)); !os.IsNotExist(err) {
		t.Fatal("a job that never arrived is still there")
	}
	// The result of an earlier run of the runner can still be fetched, and is the same.
	got, err := g2.client(ms[1]).Follow(bg(), ms[1].asks(), running.Job)
	if err != nil || *got != *running.res {
		t.Fatalf("fetch: %+v %v", got, err)
	}
	// Two runners in one folder.
	second := &Runner{Key: ms[0].key, Fleet: ms[0].keeper, Config: c, Dir: g2.r.Dir, Now: time.Now}
	if err := second.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err := second.Serve(bg(), listen(t)); err == nil || !strings.Contains(err.Error(), "another runner") {
		t.Fatalf("two runners in one folder: %v", err)
	}
}

func TestPrepareFailsClosed(t *testing.T) {
	ms := newFleet(t, 1)
	try := func(m *machine, c *Config) error {
		return (&Runner{Key: m.key, Fleet: m.keeper, Config: c, Dir: filepath.Join(m.dir, "runner"), Now: time.Now}).Prepare()
	}
	if err := try(ms[0], config(t, map[string]Check{"a": {Steps: [][]string{{"no-such-program"}}}})); err == nil {
		t.Error("a missing program was accepted")
	}
	if err := try(newMachine(t), config(t, map[string]Check{"a": sh("true")})); err == nil {
		t.Error("a machine of no fleet can offer")
	}
	if runtime.GOOS == "linux" {
		broken := filepath.Join(t.TempDir(), "p2p-nativebox")
		if err := os.WriteFile(broken, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := try(ms[0], config(t, map[string]Check{"a": sh("true")}, func(c *Config) { c.Sandbox, c.SandboxHelper = SandboxNative, broken })); err == nil {
			t.Error("a sandbox that does not work was accepted")
		}
	}
	// It never listens for everybody.
	r := &Runner{Key: ms[0].key, Fleet: ms[0].keeper, Config: config(t, map[string]Check{"a": sh("true")}), Dir: filepath.Join(ms[0].dir, "runner"), Now: time.Now}
	if err := r.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err := r.Serve(bg(), everywhere{listen(t)}); err == nil {
		t.Error("it listens on another address than a loopback one")
	}
}
