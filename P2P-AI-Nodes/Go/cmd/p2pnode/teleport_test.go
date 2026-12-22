package main

// teleport_test.go: `p2pnode --teleport-op` as a person uses it (SHP-N7): the arguments, the questions, the exit codes,
// the JSON, and the whole way through files and over a connection. What is inside a pack is tested in internal/teleport.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// teleportFleet makes two machines of one fleet, the second one with an empty folder for workspaces, and gives git and
// the temporary files a place of their own. Nothing may be left in the temporary folder at the end.
func teleportFleet(t *testing.T) (a, b device, into string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(os.Getenv("HOME"), ".config"))
	write(t, os.Getenv("HOME"), ".gitconfig", "[core]\n\tautocrlf = false\n") // Git for Windows turns it on for everybody
	tmp := t.TempDir()
	a, b = newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org")
	offline(t, a, fleetFlags{op: "genesis", label: "work"})
	offline(t, a, fleetFlags{op: "add", device: b.pub, label: "home"})
	copyFile(t, a.log, b.log)
	for _, n := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(n, tmp)
	}
	t.Cleanup(func() {
		if left := folderNames(t, tmp); len(left) > 0 {
			t.Errorf("left in the temporary folder: %q", left)
		}
	})
	return a, b, t.TempDir()
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err == nil {
		err = os.WriteFile(to, b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func folderNames(t *testing.T, dir string) (names []string) {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

// testGit runs git in dir with settings of its own.
func testGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=test@example.invalid"}, args...)...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GIT_DEFAULT_HASH=sha1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkout makes a git checkout called project with one commit, one changed and one new file.
func checkout(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "project")
	write(t, dir, "main.txt", "one\n")
	testGit(t, dir, "init", "-q")
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "commit", "-q", "-m", "first")
	write(t, dir, "main.txt", "one\ntwo\n")
	write(t, dir, "notes/new.txt", "only here\n")
	return dir
}

// tele runs p2pnode with the --teleport-* and --fleet-* arguments of a command line, as main does.
func tele(t *testing.T, stdin string, args ...string) (code int, out map[string]any, text string) {
	t.Helper()
	var outb, errb bytes.Buffer
	code = teleCtx(t, context.Background(), stdin, &outb, &errb, args...)
	out = map[string]any{}
	if err := json.Unmarshal(outb.Bytes(), &out); err != nil && (code != 2 || outb.Len() > 0) {
		t.Fatalf("%q: exit %d, no JSON on stdout: %s\n%s", args, code, outb.String(), errb.String())
	}
	noKeys(t, outb.String()+errb.String(), args)
	return code, out, errb.String()
}

func teleCtx(t *testing.T, ctx context.Context, stdin string, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := fs.String("config", "", "")
	var f fleetFlags
	var a teleportFlags
	f.register(fs)
	a.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	if err := noStrayWords(fs); err != nil || !a.given(fs) {
		t.Fatalf("%q: %v", args, err)
	}
	return teleportRunCtx(ctx, a, f, *cfg, strings.NewReader(stdin), stdout, stderr)
}

// noKeys fails when text holds the content of the key file a command used, or bytes that change a terminal (CWE-532, CWE-150).
func noKeys(t *testing.T, text string, args []string) {
	t.Helper()
	if strings.ContainsAny(text, "\x1b\r\x00") {
		t.Fatalf("%q printed control characters: %q", args, text)
	}
	for i, a := range args {
		if a == "--fleet-key" && i+1 < len(args) {
			if b, err := os.ReadFile(args[i+1]); err == nil && len(b) >= 64 && strings.Contains(text, string(b[:64])) {
				t.Fatalf("%q printed the identity key", args)
			}
		}
	}
}

// as puts the arguments that name machine d in front of the others.
func (d device) as(op string, args ...string) []string {
	return append([]string{"--teleport-op", op, "--fleet-key", d.key, "--fleet-log", d.log}, args...)
}

func TestTeleportThroughFiles(t *testing.T) {
	a, b, into := teleportFleet(t)
	repo, usb := checkout(t), t.TempDir()
	packFile := filepath.Join(usb, "project.teleport")
	make1 := a.as("pack", "--teleport-from", repo, "--teleport-to", b.pub, "--teleport-file", packFile)

	// The person sees what travels, and only "yes" writes it.
	for _, answer := range []string{"", "y\n", "no\n", "Yes\n", "yes please\n"} {
		code, out, text := tele(t, answer, make1...)
		if code != 1 || out["ok"] != false || out["word"] != nil || !strings.Contains(text, "not confirmed") {
			t.Fatalf("answer %q: %d %v %s", answer, code, out, text)
		}
		for _, want := range []string{"project", "main.txt", "notes/new.txt", "home", b.pub[:12], "not encrypted", "files that git ignores", `Write the pack? Type "yes": `} {
			if !strings.Contains(text, want) {
				t.Errorf("the question does not show %q:\n%s", want, text)
			}
		}
	}
	if left := folderNames(t, usb); len(left) != 0 {
		t.Fatalf("written without a yes: %q", left)
	}
	code, out, text := tele(t, "yes\n", make1...)
	if code != 0 || out["ok"] != true || out["action"] != "pack" || out["file"] != packFile || out["to"] != b.pub || out["to_label"] != "home" ||
		out["repo"] != "project" || out["branch"] != "main" || out["commits"] != 1.0 || out["files"] != 2.0 || out["remote_kept"] != true ||
		out["head"] != testGit(t, repo, "rev-parse", "HEAD") {
		t.Fatalf("pack: %d %v %s", code, out, text)
	}
	id := out["pack_id"].(string)
	st, err := os.Stat(packFile)
	if err != nil || float64(st.Size()) != out["bytes"] || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("pack file: %v %v", st, err)
	}
	if code, out, _ = tele(t, "yes\n", make1...); code != 1 || out["word"] != "folder_exists" {
		t.Fatalf("a second pack over the first: %d %v", code, out)
	}

	// The other machine: shown first as well, and nothing is made without a yes.
	receipt := filepath.Join(usb, "receipt.json")
	open := b.as("unpack", "--teleport-file", packFile, "--teleport-into", into, "--teleport-receipt", receipt)
	if code, out, text = tele(t, "no\n", open...); code != 1 || len(folderNames(t, into)) != 0 || !strings.Contains(text, "main.txt") ||
		!strings.Contains(text, "comes from:    device "+a.pub[:12]+" (work)") || !strings.Contains(text, "history:       all of it, 1 commit(s)") {
		t.Fatalf("unpack without a yes: %d %v %s", code, out, text)
	}
	code, out, text = tele(t, "yes\n", open...)
	if code != 0 || out["folder"] != filepath.Join(into, "project") || out["from"] != a.pub || out["from_label"] != "work" || out["receipt_file"] != receipt || out["pack_id"] != id {
		t.Fatalf("unpack: %d %v %s", code, out, text)
	}
	for name, want := range map[string]string{"main.txt": "one\ntwo\n", "notes/new.txt": "only here\n"} {
		if got := readText(t, filepath.Join(into, "project", filepath.FromSlash(name))); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if code, out, _ = tele(t, "yes\n", open...); code != 1 || out["word"] != "used_before" {
		t.Fatalf("the same pack again: %d %v", code, out)
	}

	// Back on the first machine: the receipt marks the checkout, and the checkout is still there.
	if code, out, text = tele(t, "", a.as("confirm", "--teleport-receipt", receipt)...); code != 0 || out["state"] != "moved" || out["folder"] != repo ||
		out["note"] != repo+".MOVED.txt" || !strings.Contains(readText(t, repo+".MOVED.txt"), "Nothing was deleted here") || !strings.Contains(text, "Delete the old copy yourself") {
		t.Fatalf("confirm: %d %v %s", code, out, text)
	}
	if readText(t, filepath.Join(repo, "main.txt")) != "one\ntwo\n" {
		t.Error("the old copy was changed")
	}
	if code, out, _ = tele(t, "", a.as("confirm", "--teleport-receipt", receipt)...); code != 0 || out["state"] != "moved" || len(folderNames(t, filepath.Dir(repo))) != 2 {
		t.Fatalf("confirm twice: %d %v", code, out)
	}

	// Both logs tell the same story; the receipt can be written again from the log of the machine that took the workspace.
	for d, want := range map[device][2]string{a: {teleport.WayOut, teleport.StateMoved}, b: {teleport.WayIn, teleport.StateUnpacked}} {
		code, out, text = tele(t, "", "--teleport-op", "status", "--fleet-log", d.log)
		list := out["workspaces"].([]any)
		if code != 0 || len(list) != 1 {
			t.Fatalf("status: %d %v", code, out)
		}
		r := list[0].(map[string]any)
		if r["pack_id"] != id || r["way"] != want[0] || r["state"] != want[1] || !strings.Contains(text, want[1]) || strings.Contains(text, r["peer"].(string)) {
			t.Errorf("status: %v %s", r, text)
		}
	}
	again := filepath.Join(usb, "again.json")
	if code, out, _ = tele(t, "", "--teleport-op", "status", "--fleet-log", b.log, "--teleport-pack", id[:8], "--teleport-receipt", again); code != 0 {
		t.Fatalf("receipt from the log: %d %v", code, out)
	}
	if readText(t, again) != readText(t, receipt) {
		t.Error("the receipt from the log is another one")
	}
	for name, args := range map[string][]string{
		"over a file":            {"--fleet-log", b.log, "--teleport-pack", id[:8], "--teleport-receipt", again},
		"without naming a pack":  {"--fleet-log", b.log, "--teleport-receipt", filepath.Join(usb, "x.json")},
		"of a pack that is away": {"--fleet-log", a.log, "--teleport-pack", id[:8], "--teleport-receipt", filepath.Join(usb, "x.json")},
	} {
		if code, out, _ = tele(t, "", append([]string{"--teleport-op", "status"}, args...)...); code != 1 || out["ok"] != false {
			t.Errorf("a receipt %s: %d %v", name, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(usb, "x.json")); err == nil {
		t.Error("a refused receipt left a file")
	}
}

// TestTeleportChangedMeanwhile: the checkout went on living after it was packed, so it is not called moved.
func TestTeleportChangedMeanwhile(t *testing.T) {
	a, b, into := teleportFleet(t)
	repo, usb := checkout(t), t.TempDir()
	packFile, receipt := filepath.Join(usb, "p"), filepath.Join(usb, "r")
	if code, out, _ := tele(t, "", a.as("pack", "--teleport-from", repo, "--teleport-to", b.pub, "--teleport-file", packFile, "--teleport-yes")...); code != 0 {
		t.Fatal(out)
	}
	write(t, repo, "main.txt", "three\n")
	if code, out, _ := tele(t, "", b.as("unpack", "--teleport-file", packFile, "--teleport-into", into, "--teleport-name", "other-name", "--teleport-receipt", receipt, "--teleport-yes")...); code != 0 || out["folder"] != filepath.Join(into, "other-name") {
		t.Fatal(out)
	}
	code, out, text := tele(t, "", a.as("confirm", "--teleport-receipt", receipt)...)
	if code != 0 || out["state"] != teleport.StateDiverged || out["note"] != "" || !strings.Contains(text, "NOT marked as moved") || !strings.Contains(text, "changed after") {
		t.Fatalf("confirm: %d %v %s", code, out, text)
	}
	if n := folderNames(t, filepath.Dir(repo)); len(n) != 1 {
		t.Errorf("a note for a workspace that did not move: %q", n)
	}
	// A receipt that was changed on the way is no receipt.
	bad := filepath.Join(usb, "bad")
	write(t, usb, "bad", strings.Replace(readText(t, receipt), "other-name", "third-name", 1))
	if code, out, _ = tele(t, "", a.as("confirm", "--teleport-receipt", bad)...); code != 1 || out["word"] != "forged" {
		t.Fatalf("a forged receipt: %d %v", code, out)
	}
	if code, out, _ = tele(t, "", a.as("confirm", "--teleport-receipt", packFile)...); code != 1 || out["word"] != "malformed" {
		t.Fatalf("a pack as receipt: %d %v", code, out)
	}
}

// syncBuffer is a buffer that a running command writes and the test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startAccept runs accept until it stops by itself or the test ends. It returns its address and what it printed.
func startAccept(t *testing.T, args []string) (addr string, more func() map[string]any, stop func() (int, string)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	errb := &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- teleCtx(t, ctx, "", pw, errb, args...)
		_ = pw.Close()
	}()
	d := json.NewDecoder(bufio.NewReader(pr))
	more = func() map[string]any {
		out := map[string]any{}
		if err := d.Decode(&out); err != nil {
			t.Fatalf("accept printed nothing more: %v\n%s", err, errb.String())
		}
		return out
	}
	stop = func() (int, string) {
		cancel()
		go func() { _, _ = io.Copy(io.Discard, pr) }()
		select {
		case code := <-done:
			done <- code // for a second call
			noKeys(t, errb.String(), args)
			return code, errb.String()
		case <-time.After(20 * time.Second):
			t.Fatal("accept did not stop")
			return 0, ""
		}
	}
	t.Cleanup(func() { stop() })
	addr, _ = more()["listening"].(string)
	if addr == "" {
		t.Fatalf("accept did not start: %s", errb.String())
	}
	return addr, more, stop
}

func TestTeleportSendAndAccept(t *testing.T) {
	a, b, into := teleportFleet(t)
	repo := checkout(t)
	addr, more, stop := startAccept(t, b.as("accept", "--teleport-accept", "on", "--teleport-into", into, "--teleport-listen", "127.0.0.1:0", "--teleport-once"))
	send := a.as("send", "--teleport-from", repo, "--teleport-to", fleet.DeviceID(b.pub), "--teleport-peer", addr)

	if code, out, text := tele(t, "no\n", send...); code != 1 || len(folderNames(t, into)) != 0 || !strings.Contains(text, `Send it? Type "yes": `) || strings.Contains(text, "not encrypted") {
		t.Fatalf("send without a yes: %d %v %s", code, out, text)
	}
	code, out, text := tele(t, "yes\n", send...)
	if code != 0 || out["state"] != "moved" || out["note"] != repo+".MOVED.txt" || out["receipt"] == nil {
		t.Fatalf("send: %d %v %s", code, out, text)
	}
	in := more()
	if in["folder"] != filepath.Join(into, "project") || in["pack_id"] != out["pack_id"] || in["from_label"] != "work" {
		t.Fatalf("accept printed %v", in)
	}
	code, text = stop()
	if code != 0 || !strings.Contains(text, "a workspace arrived: "+filepath.Join(into, "project")) {
		t.Fatalf("accept: %d %s", code, text)
	}
	// One audit line, with the time, fixed words and short ids; no full key, folder or address (CWE-532, NIST AU-3, AU-8).
	audit := regexp.MustCompile(`(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ teleport audit: from=` + a.pub[:12] + ` arrived pack=` + out["pack_id"].(string)[:8] + `$`)
	if !audit.MatchString(text) || strings.Count(text, "teleport audit:") != 1 {
		t.Errorf("audit: %s", text)
	}
	if readText(t, filepath.Join(into, "project", "main.txt")) != "one\ntwo\n" {
		t.Error("the workspace is not the one that was sent")
	}

	// --teleport-once: the inbox is closed now, and the failed try leaves no entry behind.
	if code, out, text = tele(t, "yes\n", send...); code != 1 || !strings.Contains(text, "p2preach forward") {
		t.Fatalf("send to nobody: %d %v %s", code, out, text)
	}
	if _, out, _ = tele(t, "", "--teleport-op", "status", "--fleet-log", a.log); len(out["workspaces"].([]any)) != 1 {
		t.Errorf("status after a failed send: %v", out)
	}
}

// TestTeleportOnlyMembers: who may take part is decided by the fleet log of the machine that is asked, at that moment.
func TestTeleportOnlyMembers(t *testing.T) {
	a, b, into := teleportFleet(t)
	repo, usb := checkout(t), t.TempDir()
	stranger := newDevice(t, "https://unused.example.org")
	packTo := func(to string) (int, map[string]any, string) {
		return tele(t, "", a.as("pack", "--teleport-from", repo, "--teleport-to", to, "--teleport-file", filepath.Join(usb, "p"), "--teleport-yes")...)
	}
	for name, to := range map[string]string{"a label": "home", "a stranger": stranger.pub, "half a key": b.pub[:32], "nothing real": strings.Repeat("0", 40), "this machine": a.pub} {
		if code, out, _ := packTo(to); code != 1 || out["ok"] != false {
			t.Errorf("a pack for %s: %d %v", name, code, out)
		}
	}
	if len(folderNames(t, usb)) != 0 {
		t.Fatal("a refused pack left a file")
	}
	if code, out, _ := packTo(strings.ToUpper(b.pub)); code != 0 {
		t.Fatalf("a pack for a member: %v", out)
	}
	// Someone who found the pack cannot open it, with the fleet's log or with one of his own.
	copyFile(t, b.log, stranger.log)
	if code, out, _ := tele(t, "", stranger.as("unpack", "--teleport-file", filepath.Join(usb, "p"), "--teleport-into", into, "--teleport-yes")...); code != 1 || out["word"] != "this_device_not_member" {
		t.Errorf("a stranger with the fleet's log: %d %v", code, out)
	}
	// The first machine is stolen and removed: its pack is refused, although it was made while it was a member.
	offline(t, b, fleetFlags{op: "remove", device: a.pub})
	if code, out, _ := tele(t, "", b.as("unpack", "--teleport-file", filepath.Join(usb, "p"), "--teleport-into", into, "--teleport-yes")...); code != 1 || out["word"] != "removed_device" {
		t.Errorf("a pack of a removed device: %d %v", code, out)
	}
	addr, _, _ := startAccept(t, b.as("accept", "--teleport-accept", "on", "--teleport-into", into, "--teleport-listen", "127.0.0.1:0"))
	if code, out, _ := tele(t, "", a.as("send", "--teleport-from", repo, "--teleport-to", b.pub, "--teleport-peer", addr, "--teleport-yes")...); code != 1 || out["word"] != "removed_device" {
		t.Errorf("a removed device at the door: %d %v", code, out)
	}
	if len(folderNames(t, into)) != 0 {
		t.Error("something arrived")
	}
}

func TestTeleportListsSecrets(t *testing.T) {
	a, b, into := teleportFleet(t)
	repo, usb := checkout(t), t.TempDir()
	key := "AKIA" + strings.Repeat("Q7ZX", 4) // no real key: made here, so that no scanner stumbles over this file
	write(t, repo, "deploy.sh", "#!/bin/sh\nexport KEY="+key+"\n")
	write(t, repo, ".env", "COLOR=green\n")
	packFile := filepath.Join(usb, "p")
	try := func(more ...string) (int, map[string]any, string) {
		code, out, text := tele(t, "", a.as("pack", append([]string{"--teleport-from", repo, "--teleport-to", b.pub, "--teleport-file", packFile, "--teleport-yes"}, more...)...)...)
		if strings.Contains(text, key) {
			t.Fatal("the scan printed the key it found")
		}
		return code, out, text
	}
	code, out, text := try()
	if code != 1 || out["word"] != "secret" || len(out["findings"].([]any)) != 2 || !strings.Contains(text, "deploy.sh, line 2: ") ||
		!strings.Contains(text, "  .env: ") || !strings.Contains(text, "--teleport-leave-out") || !strings.Contains(text, "--teleport-name-ok") {
		t.Fatalf("two findings: %d %v %s", code, out, text)
	}
	// A harmless name can be allowed; a detected key never.
	if code, out, _ = try("--teleport-name-ok", ".env"); code != 1 || out["word"] != "secret" || len(out["findings"].([]any)) != 1 {
		t.Fatalf("the name allowed: %d %v", code, out)
	}
	if code, out, _ = try("--teleport-name-ok", ".env", "--teleport-name-ok", "deploy.sh"); code != 1 || out["word"] != "bad_name" {
		t.Fatalf("a key \"allowed\": %d %v", code, out)
	}
	if len(folderNames(t, usb)) != 0 {
		t.Fatal("a pack with a secret was written")
	}
	if code, out, text = try("--teleport-name-ok", ".env", "--teleport-leave-out", "deploy.sh"); code != 0 || len(out["left_out"].([]any)) != 1 || !strings.Contains(text, "deploy.sh") {
		t.Fatalf("left out: %d %v %s", code, out, text)
	}
	if code, out, _ = tele(t, "", b.as("unpack", "--teleport-file", packFile, "--teleport-into", into, "--teleport-yes")...); code != 0 {
		t.Fatal(out)
	}
	if _, err := os.Stat(filepath.Join(into, "project", "deploy.sh")); err == nil || readText(t, filepath.Join(into, "project", ".env")) != "COLOR=green\n" {
		t.Error("the file that was left out arrived, or the allowed one did not")
	}
	// In a commit that no remote has, a key is found as well, and the person is told what helps.
	testGit(t, repo, "add", "-A")
	testGit(t, repo, "commit", "-q", "-m", "oops")
	write(t, repo, "deploy.sh", "#!/bin/sh\n")
	if err := os.Remove(packFile); err != nil {
		t.Fatal(err)
	}
	if code, out, text = try("--teleport-name-ok", ".env"); code != 1 || out["word"] != "secret" || !strings.Contains(text, "in a commit that no remote has") || !strings.Contains(text, "git commit --amend") {
		t.Fatalf("a key in a commit: %d %v %s", code, out, text)
	}
}

// TestTeleportOwnFilesStayOutside: a pack or a log inside the checkout would be a change made after packing.
func TestTeleportOwnFilesStayOutside(t *testing.T) {
	a, b, _ := teleportFleet(t)
	repo := checkout(t)
	for name, args := range map[string][]string{
		"the pack":        {"--teleport-file", filepath.Join(repo, "project.teleport")},
		"the pack deeper": {"--teleport-file", filepath.Join(repo, "notes", "project.teleport")},
		"the log":         {"--teleport-file", filepath.Join(t.TempDir(), "p"), "--teleport-log", filepath.Join(repo, "log.json")},
	} {
		code, out, text := tele(t, "yes\n", a.as("pack", append(args, "--teleport-from", repo, "--teleport-to", b.pub)...)...)
		if code != 1 || out["word"] != "bad_name" || !strings.Contains(text, "outside of it") || strings.Contains(text, "Type") {
			t.Errorf("%s in the checkout: %d %v %s", name, code, out, text)
		}
	}
	if got := testGit(t, repo, "status", "--porcelain"); strings.Contains(got, "teleport") || strings.Contains(got, "log.json") {
		t.Errorf("something was written into the checkout: %s", got)
	}
}

// TestTeleportArguments: what does not fit together is an error before anything is read, asked or written (exit 2).
func TestTeleportArguments(t *testing.T) {
	a, b, into := teleportFleet(t)
	repo, usb := checkout(t), t.TempDir()
	file := filepath.Join(usb, "p")
	pack := []string{"--teleport-from", repo, "--teleport-to", b.pub, "--teleport-file", file, "--teleport-yes"}
	accept := []string{"--teleport-into", into, "--teleport-listen", "127.0.0.1:0"}
	with := func(base []string, more ...string) []string { return append(append([]string{}, base...), more...) }
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no action":            {[]string{"--teleport-from", repo}, "--teleport-op must be"},
		"an unknown action":    {a.as("push"), "--teleport-op must be"},
		"an argument missing":  {a.as("pack", pack[:4]...), "pack needs --teleport-file"},
		"one that has no use":  {a.as("pack", with(pack, "--teleport-into", into)...), "pack takes no --teleport-into"},
		"--teleport-once":      {a.as("pack", with(pack, "--teleport-once")...), "pack takes no --teleport-once"},
		"a base for send":      {a.as("send", "--teleport-from", repo, "--teleport-to", b.pub, "--teleport-peer", "127.0.0.1:1", "--teleport-base", "x"), "send takes no --teleport-base"},
		"a fleet action":       {with(a.as("pack", pack...), "--fleet-op", "show"), "no other --fleet-* argument"},
		"a fleet yes":          {with(a.as("pack", pack...), "--fleet-yes"), "no other --fleet-* argument"},
		"too small":            {a.as("pack", with(pack, "--teleport-max-mb", "0")...), "between 1 and 4096"},
		"too large":            {a.as("pack", with(pack, "--teleport-max-mb", "4097")...), "between 1 and 4096"},
		"no fleet log":         {with([]string{"--teleport-op", "pack", "--fleet-key", a.key}, pack...), "needs --fleet-log"},
		"no log at all":        {[]string{"--teleport-op", "status"}, "give --teleport-log"},
		"a log that is not":    {with([]string{"--teleport-op", "pack", "--fleet-key", a.key, "--fleet-log", filepath.Join(usb, "none")}, pack...), "does not exist"},
		"no key":               {with([]string{"--teleport-op", "pack", "--fleet-log", a.log}, pack...), "--config"},
		"two keys":             {with(a.as("pack", pack...), "--config", a.cfg), "either --config"},
		"a key that is not":    {with([]string{"--teleport-op", "pack", "--fleet-key", filepath.Join(usb, "none"), "--fleet-log", a.log}, pack...), "does not exist"},
		"a key for status":     {a.as("status"), "status reads the teleport log only"},
		"another fleet's id":   {with(a.as("pack", pack...), "--fleet-id", "short"), "fleet"},
		"a short pack id":      {[]string{"--teleport-op", "status", "--fleet-log", a.log, "--teleport-pack", "abc"}, "8 to 32"},
		"a strange pack id":    {[]string{"--teleport-op", "status", "--fleet-log", a.log, "--teleport-pack", "../../../x"}, "8 to 32"},
		"accept without on":    {b.as("accept", accept...), "accept needs --teleport-accept"},
		"accept off":           {b.as("accept", with(accept, "--teleport-accept", "off")...), "--teleport-accept is off"},
		"accept maybe":         {b.as("accept", with(accept, "--teleport-accept", "yes")...), "must be on or off"},
		"accept without place": {b.as("accept", "--teleport-accept", "on", "--teleport-listen", "127.0.0.1:0"), "accept needs --teleport-into"},
	} {
		code, out, text := tele(t, "yes\n", tc.args...)
		if code != 2 || len(out) != 0 || !strings.Contains(text, tc.want) {
			t.Errorf("%s: exit %d, %v, %q; want %q", name, code, out, text, tc.want)
		}
	}
	// These are only known when they are used: exit 1, with a sentence that says what to do.
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"accept on every address": {b.as("accept", "--teleport-accept", "on", "--teleport-into", into, "--teleport-listen", "0.0.0.0:0"), "loopback"},
		"accept on a name":        {b.as("accept", "--teleport-accept", "on", "--teleport-into", into, "--teleport-listen", "localhost:0"), "loopback"},
		"accept into a file":      {b.as("accept", "--teleport-accept", "on", "--teleport-into", a.log, "--teleport-listen", "127.0.0.1:0"), "a folder that exists"},
		"accept into nothing":     {b.as("accept", "--teleport-accept", "on", "--teleport-into", file, "--teleport-listen", "127.0.0.1:0"), "a folder that exists"},
		"send to an address":      {a.as("send", "--teleport-from", repo, "--teleport-to", b.pub, "--teleport-peer", "192.0.2.1:7947", "--teleport-yes"), "loopback"},
		"send to a name":          {a.as("send", "--teleport-from", repo, "--teleport-to", b.pub, "--teleport-peer", "example.org:7947", "--teleport-yes"), "loopback"},
		"unpack nothing":          {b.as("unpack", "--teleport-file", file, "--teleport-into", into, "--teleport-yes"), "cannot be read"},
		"confirm nothing":         {a.as("confirm", "--teleport-receipt", file), "cannot be read"},
		"no checkout":             {a.as("pack", "--teleport-from", usb, "--teleport-to", b.pub, "--teleport-file", file, "--teleport-yes"), "git checkout"},
	} {
		code, out, text := tele(t, "yes\n", tc.args...)
		if code != 1 || out["ok"] != false || !strings.Contains(text, tc.want) {
			t.Errorf("%s: exit %d, %v, %q; want %q", name, code, out, text, tc.want)
		}
	}
	if left := append(folderNames(t, usb), folderNames(t, into)...); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// TestTeleportListenerIsLoopback: what accept reports is where it listens.
func TestTeleportListenerIsLoopback(t *testing.T) {
	_, b, into := teleportFleet(t)
	addr, _, stop := startAccept(t, b.as("accept", "--teleport-accept", "on", "--teleport-into", into, "--teleport-listen", "127.0.0.1:0"))
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if ap := c.RemoteAddr().(*net.TCPAddr); !ap.IP.IsLoopback() || ap.Port == 0 {
		t.Error(ap)
	}
	// A visitor that says nothing does not keep the program from stopping.
	if code, _ := stop(); code != 0 {
		t.Errorf("accept ended with %d", code)
	}
}
