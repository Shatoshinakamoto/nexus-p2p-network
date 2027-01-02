package fleetci

// config_test.go -- the checks file and the store: what is refused, and two processes in one folder.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const base = `{"schema":"nexus-ci-checks/1","sandbox":"none","path":["/usr/bin"],"checks":{"a":{"steps":[["true"]]}}}`

func load(t *testing.T, text string) (*Config, error) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "checks.json")
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(name)
}

func TestConfigWithByteOrderMark(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the example uses Unix folders")
	}
	if _, err := load(t, "\xef\xbb\xbf"+base); err != nil {
		t.Fatal(err)
	}
}

func TestConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the example uses Unix folders")
	}
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if k := c.Checks["a"]; c.Parallel != 1 || c.Queue != 8 || c.QueuePerAsker != 4 || c.MinFreeMB != 2048 || c.MaxPackMB != 512 ||
		k.TimeoutS != 1800 || k.MaxOutputMB != 16 || k.MaxDiskMB != 4096 || k.MaxProcs != 512 {
		t.Fatalf("defaults: %+v", c)
	}
	swap := func(old, with string) string {
		if !strings.Contains(base, old) {
			t.Fatalf("no %s in the example", old)
		}
		return strings.Replace(base, old, with, 1)
	}
	step := func(s string) string { return swap(`["true"]`, s) }
	field := func(s string) string { return swap(`"steps"`, s+`,"steps"`) }
	top := func(s string) string { return swap(`"path"`, s+`,"path"`) }
	for name, text := range map[string]string{
		"nothing": "", "a list": "[]", "two objects": base + "{}", "another schema": swap("checks/1", "checks/2"),
		"no sandbox": swap(`"sandbox":"none",`, ""), "unknown sandbox": swap(`"none"`, `"docker"`),
		"native without helper": swap(`"none"`, `"native"`), "helper of another name": swap(`"none"`, `"native","sandbox_helper":"/bin/true"`),
		"read without native": top(`"read":["/usr"]`), "unknown field": top(`"paralel":4`), "unknown limit": field(`"timeout":5`),
		"relative path": swap(`/usr/bin`, `bin`), "path with a separator": swap(`/usr/bin`, `/usr/bin:.`), "no path": swap(`"/usr/bin"`, ``),
		"relative clone": top(`"clones":["x"]`), "parallel": top(`"parallel":17`), "negative": top(`"queue":-1`), "no checks": swap(`"a":{"steps":[["true"]]}`, ""),
		"name with a space": swap(`"a"`, `"a b"`), "name with a slash": swap(`"a"`, `"../a"`), "upper case": swap(`"a"`, `"A"`),
		"a string for a step": step(`"true; id"`), "no program": step(`[]`), "empty program": step(`[""]`), "program of the checkout": step(`["./test.sh"]`),
		"program of a folder": step(`["bin/x"]`), "zero byte": step(`["true","a\u0000b"]`),
		"dir above": field(`"dir":"../x"`), "absolute dir": field(`"dir":"/etc"`), "git dir": field(`"dir":".git/hooks"`),
		"PATH": field(`"env":{"PATH":"/x"}`), "path": field(`"env":{"path":"/x"}`), "LD_PRELOAD": field(`"env":{"LD_PRELOAD":"/x"}`),
		"DYLD": field(`"env":{"DYLD_INSERT_LIBRARIES":"/x"}`), "mark": field(`"env":{"NEXUS_CI_JOB":"x"}`), "a token": field(`"env":{"GH_TOKEN":"x"}`),
		"a password": field(`"env":{"DB_PASSWORD":"x"}`), "a key": field(`"env":{"apiKey":"x"}`), "a bad name": field(`"env":{"A=B":"x"}`),
		"timeout": field(`"timeout_s":21601`), "negative timeout": field(`"timeout_s":-1`), "output": field(`"max_output_mb":1025`),
		"procs": field(`"max_procs":65537`), "memory without a way to hold it": field(`"memory_mb":64`), "large": base + strings.Repeat(" ", maxConfig),
	} {
		if _, err := load(t, text); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := load(t, field(`"dir":"server/api","env":{"GIT_AUTHOR_NAME":"x","CGO_ENABLED":"0"}`)); err != nil {
		t.Error(err)
	}
	d, err := load(t, field(`"timeout_s":5`))
	if err != nil || c.digest("a") == d.digest("a") { // the digest follows the meaning of a check
		t.Errorf("digest of a check: %v", err)
	}

	// The file itself.
	dir := t.TempDir()
	name, link := filepath.Join(dir, "checks.json"), filepath.Join(dir, "link.json")
	if err := os.WriteFile(name, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(name); err == nil {
		t.Error("a file everybody can read was accepted")
	}
	if err := os.Chmod(name, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil {
		t.Error("a link was accepted")
	}
	if _, err := LoadConfig(filepath.Join(dir, "none.json")); err == nil {
		t.Error("a missing file was accepted")
	}
}

// record is a valid job with an id made of n.
func record(n int) Job {
	x := strings.Repeat("0123456789abcdef", 4)
	id := x[n/16%16:n/16%16+1] + x[n%16:n%16+1] + strings.Repeat("0", 30)
	return Job{Ask: Ask{Job: id, FleetID: x, From: x, Runner: x, Check: "a", Commit: x[:40], Tree: x, Digest: x}, State: StateRunning}
}

// storeWriter is the second process: it rewrites the same job again and again, as a runner does.
func storeWriter(dir string) int {
	s, err := OpenStore(dir)
	if err != nil {
		return 1
	}
	j := record(1)
	for i := range 300 {
		if j.Repo = strings.Repeat("x", 100*(i%50)); s.put(j.Job, jobFile, j) != nil {
			return 1
		}
	}
	j.State = StateCanceled
	if s.put(j.Job, jobFile, j) != nil {
		return 1
	}
	return 0
}

func TestStoreTwoProcesses(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	j := record(1)
	if err := os.Mkdir(s.at(j.Job), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.put(j.Job, jobFile, j); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), "FLEETCI_TEST_STORE="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reads, over, bad := 0, false, 0
	for end := time.Now().Add(60 * time.Second); !over && time.Now().Before(end); reads++ {
		l := s.Jobs() // never half a file, never no file
		if len(l) != 1 || l[0].Job != j.Job {
			bad++
			continue
		}
		over = Final(l[0].State)
		// Windows does not replace a file while someone has it open. Without a pause this loop can have it open at every
		// one of the writer's tries on a busy machine.
		time.Sleep(2 * time.Millisecond)
		if reads%10 == 1 && !over {
			_ = s.AskCancel(j.Job) // the person's command, beside the writer
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if got := folder(t, s.at(j.Job)); !over || bad > 0 || reads < 5 || len(got) != 2 {
		t.Fatalf("%d reads, %d bad ones, left: %q", reads, bad, got)
	}
}

func TestStoreKeepsItsSize(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	for n := range keepJobs + 10 {
		j := record(n)
		j.State, j.Queued = StatePassed, time.Unix(int64(n), 0).UTC().Format(time.RFC3339)
		if n < 2 {
			j.State = StateRunning
		}
		if err := os.Mkdir(s.at(j.Job), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := s.put(j.Job, jobFile, j); err != nil {
			t.Fatal(err)
		}
	}
	s.prune()
	l := s.Jobs()
	if len(l) != keepJobs+2 || l[0].Job != record(0).Job || l[2].Job != record(10).Job {
		t.Fatalf("%d jobs are left", len(l))
	}
	// A strange folder is no job, and a file that others can read is not believed.
	put(t, s.dir, "not-a-job/job.json", "{}")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(s.at(l[5].Job, jobFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if n := len(s.Jobs()); n != keepJobs+1 {
			t.Fatalf("%d jobs with one file that others can read", n)
		}
	}
}

// Programs names what whoever can write there decides about, and no folder that is only an argument.
func TestPrograms(t *testing.T) {
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	script, bare, plain := at("t.sh"), at("bare"), at("clone")
	for _, d := range []string{bare, plain} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{script, filepath.Join(bare, "HEAD")} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &Config{SandboxHelper: at("box"), Path: []string{at("bin")}, Clones: []string{bare, plain},
		Checks: map[string]Check{"a": {Steps: [][]string{{"bash", script, dir, at("none")}, {at("prog"), "x"}}}}}
	want := []string{bare, at("bin"), at("box"), at("prog"), script}
	slices.Sort(want)
	if got := c.Programs(); !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
