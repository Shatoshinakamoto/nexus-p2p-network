package composebroker

// space_integration_test.go -- spaces against a real Docker engine (docs/features/peer-spaces.md). Runs only when
// P2P_COMPOSE_IT_DOCKER names the engine's socket, like engine_integration_test.go. The preview tests also need
// P2P_COMPOSE_IT_RELAY_IMAGE, the broker's own image (deploy/Dockerfile.compose-broker), and the virtual machine test
// P2P_COMPOSE_IT_VM_IMAGE (deploy/vm/Dockerfile).
//
// P2P_COMPOSE_IT_ISOLATION=gvisor runs all of it under gVisor (registered as "runsc" with --overlay2=none); the preview
// test then also needs P2P_COMPOSE_IT_RELAY_BINARY, a built p2pcompose.
//
// What it shows: an owner's commands, files, previews, freezing, snapshots and joining work; what runs in a space has
// no capability, no way to the host or the internet and no way past its time, memory and disk; every object is gone
// after closing; a new broker takes the spaces of the old one back, and an image with forged labels gets nothing.
//
// Dependencies: Go standard library; the images alpine:3 and busybox:1.37 (pulled when missing).

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const itImage = "docker.io/library/alpine:3"

func itSpaces(t *testing.T, change func(*SpaceConfig)) *Spaces {
	t.Helper()
	eng, lim := itEngine(t)
	r := NewRunner(eng, lim)
	r.Logf = t.Logf
	cfg := DefaultSpaceConfig(4)
	cfg.RelayImage, cfg.VMImage = os.Getenv("P2P_COMPOSE_IT_RELAY_IMAGE"), os.Getenv("P2P_COMPOSE_IT_VM_IMAGE")
	cfg.RelayBinary = os.Getenv("P2P_COMPOSE_IT_RELAY_BINARY")
	if v := os.Getenv("P2P_COMPOSE_IT_ISOLATION"); v != "" {
		cfg.Isolation = v
	}
	if change != nil {
		change(&cfg)
	}
	m := NewSpaces(r, cfg)
	if err := m.setUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.RemoveAll(context.Background()); err != nil {
			t.Error(err)
		}
		cs, _ := eng.ListContainersFull(context.Background(), SpaceKey)
		ns, _ := eng.ListNetworksFull(context.Background(), SpaceKey)
		vs, _ := eng.ListVolumes(context.Background(), SpaceKey)
		if len(cs)+len(ns)+len(vs) != 0 {
			t.Errorf("left on the engine: %v %v %v", cs, ns, vs)
		}
	})
	return m
}

func spID(c string) string { return "sp_" + strings.Repeat(c, 32) }

func openIT(t *testing.T, m *Spaces, body Map) *Error {
	t.Helper()
	r, e := ParseOpen(body, m.Cfg)
	if e == nil {
		_, e = m.Open(context.Background(), r)
	}
	return e
}

func mustOpen(t *testing.T, m *Spaces, body Map) {
	t.Helper()
	if e := openIT(t, m, body); e != nil {
		t.Fatalf("open: %v (%s)", e, e.Reason)
	}
}

func opIT(t *testing.T, m *Spaces, id, op string, extra Map) Map {
	t.Helper()
	res, e := tryOp(m, id, op, extra)
	if e != nil {
		t.Fatalf("%s: %v (%s)", op, e, e.Reason)
	}
	return res
}

func tryOp(m *Spaces, id, op string, extra Map) (Map, *Error) {
	b := Map{"space_id": id, "op": op}
	for k, v := range extra {
		b[k] = v
	}
	return m.Op(context.Background(), b)
}

func sh(script string) Map { return Map{"argv": []any{"sh", "-c", script}} }

func TestSpaceLife(t *testing.T) {
	m := itSpaces(t, nil)
	id := spID("a")
	mustOpen(t, m, Map{"space_id": id, "kind": "container", "image": itImage, "memory_mb": 256.0, "env": Map{"GREETING": "hi there"}})

	// Commands: output, exit code, environment, folder, and the identity they run with.
	r := opIT(t, m, id, "exec", sh(`echo "$GREETING"; pwd; id -u; exit 7`))
	if r["output"] != "hi there\n/workspace\n1000\n" || r["exit_code"] != 7 {
		t.Fatalf("exec: %v", r)
	}
	r = opIT(t, m, id, "exec", sh(`grep -E 'CapEff|CapBnd|NoNewPrivs|Seccomp:' /proc/self/status; ls /sys/class/net; ls /var/run/docker.sock 2>&1; mount | grep -c ' / '`))
	out := strOf(r, "output")
	for _, want := range []string{"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2", "No such file"} {
		if !strings.Contains(out, want) {
			t.Errorf("hardening: %q is not in %q", want, out)
		}
	}
	if strings.Contains(out, "eth0") {
		t.Errorf("a space without a network has an interface: %q", out)
	}

	// Files, a name with every awkward character, and a link that points out of /workspace.
	data := []byte("one\x00two\nthree")
	opIT(t, m, id, "put", Map{"path": "dir/$(id) 'a' \"b\".bin", "data_b64": base64.StdEncoding.EncodeToString(data)})
	opIT(t, m, id, "put", Map{"path": "dir/$(id) 'a' \"b\".bin", "data_b64": base64.StdEncoding.EncodeToString([]byte("+more")), "append": true})
	g := opIT(t, m, id, "get", Map{"path": "/workspace/dir/$(id) 'a' \"b\".bin", "offset": 3.0})
	raw, _ := base64.StdEncoding.DecodeString(strOf(g, "data_b64"))
	if string(raw) != "\x00two\nthree+more" || g["eof"] != true || g["size"] != int64(len(data)+5) {
		t.Fatalf("get: %v %q", g, raw)
	}
	l := opIT(t, m, id, "ls", Map{"path": "dir"})
	if es := l["entries"].([]map[string]any); len(es) != 1 || es[0]["type"] != "file" {
		t.Fatalf("ls: %v", l)
	}
	for _, p := range []string{"../etc/passwd", "a/../../x", "/workspace/../etc", "a\nb"} {
		if _, e := tryOp(m, id, "get", Map{"path": p}); e == nil || e.Code != "invalid_argument" {
			t.Errorf("path %q: %v", p, e)
		}
	}
	if _, e := tryOp(m, id, "put", Map{"path": "big", "data_b64": base64.StdEncoding.EncodeToString(make([]byte, MaxSpaceFile+1))}); e == nil {
		t.Error("a piece above the limit was taken")
	}
	opIT(t, m, id, "put", Map{"path": "full", "data_b64": base64.StdEncoding.EncodeToString(make([]byte, MaxSpaceFile))})
	opIT(t, m, id, "rm", Map{"path": "dir"})
	if _, e := tryOp(m, id, "ls", Map{"path": "dir"}); e == nil || e.Code != "not_found" {
		t.Errorf("rm left the folder: %v", e)
	}

	// A command that passes its time ends with its children.
	r = opIT(t, m, id, "exec", Map{"argv": []any{"sh", "-c", "sleep 777 & echo started; sleep 777"}, "timeout_s": 1.0})
	if r["timed_out"] != true || r["output"] != "started\n" || r["exit_code"] != nil {
		t.Fatalf("timeout: %v", r)
	}
	if r = opIT(t, m, id, "exec", sh(`ps | grep -c '[s]leep 777'`)); r["output"] != "0\n" {
		t.Fatalf("processes stayed after the time limit: %v", r)
	}
	// Long output is cut, not dropped.
	r = opIT(t, m, id, "exec", sh(`head -c 3000000 /dev/zero | tr '\0' x`))
	if len(strOf(r, "output")) != maxSpaceOutput || r["truncated"] != true || r["exit_code"] != 0 {
		t.Fatalf("long output: %d %v %v", len(strOf(r, "output")), r["truncated"], r["exit_code"])
	}

	// Frozen, then woken by the next command, with its files and processes.
	opIT(t, m, id, "exec", Map{"argv": []any{"sh", "-c", "while :; do date >/workspace/tick; sleep 1; done"}, "background": "ticker"})
	if s := opIT(t, m, id, "pause", nil); s["state"] != "paused" {
		t.Fatalf("pause: %v", s)
	}
	info, err := m.R.Eng.InspectContainer(context.Background(), m.get(id[3:]).Services["main"], false)
	if err != nil || info.State.Status != "paused" {
		t.Fatalf("engine state %v %v", info, err)
	}
	if r = opIT(t, m, id, "exec", sh("ls /workspace/.space")); r["output"] != "ticker.log\n" {
		t.Fatalf("after waking: %v", r)
	}

	// A snapshot keeps the files; the new space starts with them.
	snap := "snap_" + strings.Repeat("5", 32)
	opIT(t, m, id, "exec", sh("echo kept > /workspace/note"))
	opIT(t, m, id, "snapshot", Map{"snapshot_id": snap})
	opIT(t, m, id, "close", nil)
	if _, e := tryOp(m, id, "status", nil); e == nil || e.Code != "not_found" {
		t.Errorf("status after closing: %v", e)
	}
	id2 := spID("b")
	mustOpen(t, m, Map{"space_id": id2, "kind": "container", "snapshot": snap})
	if r = opIT(t, m, id2, "exec", sh("cat note; echo more >> note; cat note")); r["output"] != "kept\nkept\nmore\n" {
		t.Fatalf("snapshot: %v", r)
	}
	if e := openIT(t, m, Map{"space_id": spID("c"), "kind": "container", "snapshot": "snap_" + strings.Repeat("6", 32)}); e == nil || e.Code != "not_found" {
		t.Errorf("an unknown snapshot: %v", e)
	}
	opIT(t, m, id2, "close", nil)
	if r := opIT(t, m, id2, "unsnap", Map{"snapshot_id": snap}); r["removed"] != true {
		t.Errorf("unsnap: %v", r)
	}
}

func TestSpaceNetworkAndJoin(t *testing.T) {
	m := itSpaces(t, nil)
	target, scanner, alone := spID("1"), spID("2"), spID("3")
	mustOpen(t, m, Map{"space_id": target, "kind": "container", "image": itImage, "private": true, "name": "target", "memory_mb": 128.0})
	mustOpen(t, m, Map{"space_id": scanner, "kind": "container", "image": itImage, "join": target, "memory_mb": 128.0})
	mustOpen(t, m, Map{"space_id": alone, "kind": "container", "image": itImage, "memory_mb": 128.0})
	opIT(t, m, target, "exec", Map{"argv": []any{"sh", "-c", "while :; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nhello' | nc -l -p 8000; done"}, "background": "web"})
	time.Sleep(500 * time.Millisecond)
	if r := opIT(t, m, scanner, "exec", sh("wget -T 5 -qO- http://target:8000/")); r["output"] != "hello" {
		t.Fatalf("the joined space cannot reach the target: %v", r)
	}
	if r := opIT(t, m, alone, "exec", sh("wget -T 3 -qO- http://target:8000/")); r["exit_code"] == 0 {
		t.Fatal("a space that did not join reaches the target")
	}
	// Neither the host nor the internet nor outside names, from the private network.
	probes := []string{"http://1.1.1.1/", "http://example.com/"}
	for _, a := range hostAddrs(t) {
		probes = append(probes, "http://"+a+":22/", "http://"+a+":2375/")
	}
	for _, u := range probes {
		if r := opIT(t, m, scanner, "exec", sh("wget -T 3 -qO- "+u+" 2>&1")); r["exit_code"] == 0 || !strings.Contains(strOf(r, "output"), "nreachable") && !strings.Contains(strOf(r, "output"), "bad address") {
			t.Errorf("%s from a space: %v", u, r)
		}
	}
	if e := openIT(t, m, Map{"space_id": spID("4"), "kind": "container", "image": itImage, "join": alone, "memory_mb": 128.0}); e == nil || e.Code != "not_found" {
		t.Errorf("joining a space without a private network: %v", e)
	}
	// Closing the target closes what joined it.
	opIT(t, m, target, "close", nil)
	if m.get(scanner[3:]) != nil {
		t.Error("the joined space outlived the network it used")
	}
}

// backAgain checks that a space whose container ended by itself is started again with its files.
func backAgain(t *testing.T, m *Spaces, id string) {
	t.Helper()
	main := m.get(id[3:]).Services["main"]
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if info, err := m.R.Eng.InspectContainer(context.Background(), main, false); err == nil && info.State.Status == "exited" {
			break
		}
	}
	m.watch(context.Background())
	if r := opIT(t, m, id, "exec", sh("cat /workspace/note")); r["output"] != "still here\n" {
		t.Fatalf("the space did not come back with its files: %v", r)
	}
}

// A container that ends by itself comes back with its files, and names work on its private network again.
func TestSpaceComesBack(t *testing.T) {
	m := itSpaces(t, nil)
	a, b := spID("8"), spID("9")
	mustOpen(t, m, Map{"space_id": a, "kind": "container", "image": itImage, "private": true, "name": "one", "memory_mb": 128.0})
	mustOpen(t, m, Map{"space_id": b, "kind": "container", "image": itImage, "join": a, "name": "two", "memory_mb": 128.0})
	opIT(t, m, a, "exec", sh("echo still here > /workspace/note"))
	if _, err := exec.Command("docker", "kill", m.get(a[3:]).Services["main"]).Output(); err != nil {
		t.Skip("the docker client is needed to end a container")
	}
	backAgain(t, m, a)
	for from, name := range map[string]string{a: "two", b: "one"} {
		if r := opIT(t, m, from, "exec", sh("ping -c 1 -W 3 "+name+" 2>&1 || nc -z -w 3 "+name+" 1 2>&1; echo")); strings.Contains(strOf(r, "output"), "bad address") {
			t.Errorf("%s is not known any more: %v", name, r)
		}
	}
}

func TestSpaceLimits(t *testing.T) {
	m := itSpaces(t, func(c *SpaceConfig) { c.Max, c.Memory, c.Disk = 2, 512<<20, 256<<20 })
	id := spID("a")
	mustOpen(t, m, Map{"space_id": id, "kind": "container", "image": itImage, "memory_mb": 256.0, "disk_mb": 64.0})
	opIT(t, m, id, "exec", sh("echo still here > /workspace/note"))
	if e := openIT(t, m, Map{"space_id": spID("b"), "kind": "container", "image": itImage, "memory_mb": 320.0, "disk_mb": 64.0}); e == nil || e.Code != "resource_exhausted" {
		t.Errorf("memory above what is left: %v", e)
	}
	if e := openIT(t, m, Map{"space_id": id, "kind": "container", "image": itImage, "memory_mb": 64.0, "disk_mb": 64.0}); e == nil || e.Code != "invalid_argument" {
		t.Errorf("the same id twice: %v", e)
	}
	if e := openIT(t, m, Map{"space_id": spID("b"), "kind": "container", "image": itImage, "isolation": "vm", "memory_mb": 64.0, "disk_mb": 64.0}); m.runtimeOf("vm") == "" && (e == nil || e.Code != "unavailable") {
		t.Errorf("an isolation the engine lacks: %v", e)
	}
	// Too many processes and too much memory end inside the space.
	r := opIT(t, m, id, "exec", Map{"argv": []any{"sh", "-c", "i=0; while [ $i -lt 1500 ]; do sleep 30 >/dev/null 2>&1 & i=$((i+1)); done 2>&1 | tail -n 1"}, "timeout_s": 20.0})
	if m.Cfg.Isolation == "gvisor" {
		// gVisor's own threads hit the limit: the whole sandbox ends, and with it the space, but nothing outside it.
		if r["exit_code"] == 0 {
			t.Errorf("1500 processes under gVisor: %v", r)
		}
		backAgain(t, m, id)
	} else if !strings.Contains(strOf(r, "output"), "fork") {
		t.Errorf("1500 processes: %v", r)
	}
	if r = opIT(t, m, id, "exec", sh("head -c 600000000 /dev/zero | tail -c 500000000 | wc -c")); r["exit_code"] == 0 && r["output"] == "500000000\n" {
		t.Errorf("a command used more memory than the space has: %v", r)
	}
	if m.Cfg.Isolation == "gvisor" {
		backAgain(t, m, id)
	}
	// The disk budget closes the space.
	opIT(t, m, id, "exec", sh("head -c 90000000 /dev/zero > /workspace/big"))
	m.watch(context.Background())
	if m.get(id[3:]) != nil {
		t.Fatal("a space above its disk budget stayed open")
	}
	// Idle, then over.
	id = spID("d")
	mustOpen(t, m, Map{"space_id": id, "kind": "container", "image": itImage, "memory_mb": 64.0, "disk_mb": 64.0, "idle_s": 60.0, "ttl_s": 300.0})
	at := time.Now()
	m.Now = func() time.Time { return at.Add(2 * time.Minute) }
	m.watch(context.Background())
	if sp := m.get(id[3:]); sp == nil || sp.State != "paused" {
		t.Fatalf("an unused space was not frozen: %+v", sp)
	}
	if s := opIT(t, m, id, "renew", Map{"ttl_s": 600.0}); s["expires_at"].(int64) < at.Add(11*time.Minute).Unix() {
		t.Errorf("renew: %v", s)
	}
	m.Now = func() time.Time { return at.Add(13 * time.Minute) }
	m.watch(context.Background())
	if m.get(id[3:]) != nil {
		t.Error("a space outlived its time")
	}
}

func TestSpaceComposeAndPreview(t *testing.T) {
	m := itSpaces(t, nil)
	if m.relayImg == "" {
		t.Skip("set P2P_COMPOSE_IT_RELAY_IMAGE to test previews")
	}
	id := spID("e")
	doc := docOf(t, `{"services": {
		"web": {"image": "docker.io/library/busybox:1.37", "command": ["sh","-c","mkdir -p /www/cgi-bin; echo '<h1>front</h1>' >/www/index.html; printf '#!/bin/sh\necho \"Content-Type: text/plain\"; echo; echo \"$REQUEST_METHOD $QUERY_STRING $HTTP_COOKIE\"; cat\n' >/www/cgi-bin/echo; chmod +x /www/cgi-bin/echo; head -c 9000000 /dev/zero >/www/huge; httpd -f -p 127.0.0.1:8080 -h /www"], "mem_limit": "64m"},
		"api": {"image": "docker.io/library/busybox:1.37", "command": ["sh","-c","mkdir /www; echo from-api >/www/index.html; httpd -f -p 9000 -h /www"], "mem_limit": "64m"}}}`)
	mustOpen(t, m, Map{"space_id": id, "kind": "compose", "compose": doc, "main": "web", "memory_mb": 1024.0, "cpus": 2.0})
	time.Sleep(500 * time.Millisecond)
	page := func(extra Map) (Map, string) {
		r := opIT(t, m, id, "http", extra)
		b, _ := base64.StdEncoding.DecodeString(strOf(r, "body_b64"))
		return r, string(b)
	}
	start := time.Now()
	if r, b := page(Map{"port": 8080.0, "path": "/"}); r["status"] != 200 || b != "<h1>front</h1>\n" {
		t.Fatalf("page: %v %q", r, b)
	}
	first := time.Since(start)
	start = time.Now()
	if r, b := page(Map{"port": 8080.0, "method": "POST", "path": "/cgi-bin/echo?a=1", "body_b64": base64.StdEncoding.EncodeToString([]byte("body")),
		"headers": []any{[]any{"Cookie", "x=y"}, []any{"Connection", "close"}, []any{"Content-Type", "text/plain"}}}); r["status"] != 200 || b != "POST a=1 x=y\nbody" {
		t.Fatalf("post: %v %q", r, b)
	}
	t.Logf("first request %v, second %v", first, time.Since(start))
	if _, b := page(Map{"port": 9000.0, "service": "api", "path": "/"}); b != "from-api\n" {
		t.Fatalf("second service: %q", b)
	}
	for name, body := range map[string]Map{
		"nothing listens":   {"port": 8081.0, "path": "/"},
		"an address":        {"port": 80.0, "service": "1.1.1.1", "path": "/"},
		"an unknown name":   {"port": 80.0, "service": "host.docker.internal", "path": "/"},
		"a split header":    {"port": 8080.0, "path": "/", "headers": []any{[]any{"X", "a\r\nY: b"}}},
		"a path with space": {"port": 8080.0, "path": "/ HTTP/1.1"},
		"a huge answer":     {"port": 8080.0, "path": "/huge"},
	} {
		if r, e := tryOp(m, id, "http", body); e == nil {
			t.Errorf("%s: %v", name, r["status"])
		}
	}
	if r := opIT(t, m, id, "exec", sh("wget -qO- http://api:9000/")); r["output"] != "from-api\n" {
		t.Errorf("service to service: %v", r)
	}
	if _, e := tryOp(m, id, "snapshot", Map{"snapshot_id": "snap_" + strings.Repeat("5", 32)}); e == nil {
		t.Error("a compose space gave a snapshot")
	}
	opIT(t, m, id, "logs", Map{"service": "api"})
}

func TestSpaceAdoption(t *testing.T) {
	m := itSpaces(t, nil)
	id, gone := spID("a"), spID("b")
	mustOpen(t, m, Map{"space_id": id, "kind": "container", "image": itImage, "memory_mb": 128.0})
	mustOpen(t, m, Map{"space_id": gone, "kind": "container", "image": itImage, "memory_mb": 128.0, "ttl_s": 60.0})
	opIT(t, m, id, "exec", sh("echo mine > /workspace/f"))
	m.freezeAll()
	// SECURITY: a container of the provider whose image carries the broker's labels (CWE-345) stays untouched.
	forged := "p2p-it-forged"
	_ = exec.Command("docker", "rm", "-f", forged).Run()
	if out, err := exec.Command("docker", "run", "-d", "--name", forged, "--label", SpaceKey+"="+strings.Repeat("c", 32), "alpine:3", "sleep", "300").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("docker", "rm", "-f", forged).Run()
	at := time.Now()
	m2 := NewSpaces(m.R, m.Cfg)
	m2.Now = func() time.Time { return at.Add(2 * time.Minute) }
	if err := m2.setUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m2.get(gone[3:]) != nil || m2.get(strings.Repeat("c", 32)) != nil {
		t.Error("a space that is over, or a forged one, was adopted")
	}
	if sp := m2.get(id[3:]); sp == nil || sp.State != "paused" {
		t.Fatalf("the space was not adopted: %+v", sp)
	}
	if r := opIT(t, m2, id, "exec", sh("cat f")); r["output"] != "mine\n" {
		t.Errorf("after adoption: %v", r)
	}
	if out, _ := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", forged).Output(); strings.TrimSpace(string(out)) != "true" {
		t.Error("a container that is not ours was touched")
	}
	// The forged container still carries the label; the clean-up check of itSpaces must not see it.
	_ = exec.Command("docker", "rm", "-f", forged).Run()
}

func TestSpaceVM(t *testing.T) {
	m := itSpaces(t, nil)
	if m.vmImage == nil {
		t.Skip("set P2P_COMPOSE_IT_VM_IMAGE to test virtual machines")
	}
	id := spID("f")
	mustOpen(t, m, Map{"space_id": id, "kind": "vm", "memory_mb": 1024.0, "cpus": 2.0})
	host := opIT(t, m, id, "exec", sh("uname -r"))
	r := opIT(t, m, id, "exec", Map{"argv": []any{"sh", "-c", "uname -r; id -u; echo from-guest > /workspace/out; cat /proc/cmdline; exit 3"},
		"vm": Map{"params": []any{"nokaslr"}}, "timeout_s": 180.0})
	t.Logf("%v", r)
	vm, _ := r["vm"].(map[string]any)
	if vm["result"] != "exit" || vm["exit_code"] != 3 || !strings.Contains(strOf(r, "output"), "nokaslr") {
		t.Fatalf("vm run: %v", r)
	}
	if strings.Contains(strOf(r, "output"), strings.TrimSpace(strOf(host, "output"))) {
		t.Error("the guest runs the host's kernel")
	}
	if r := opIT(t, m, id, "exec", sh("cat out; ls -la .space")); !strings.HasPrefix(strOf(r, "output"), "from-guest\n") {
		t.Errorf("shared folder: %v", r)
	}
	r = opIT(t, m, id, "exec", Map{"argv": []any{"sh", "-c", "echo 1 > /proc/sys/kernel/sysrq; echo c > /proc/sysrq-trigger"}, "vm": Map{}, "timeout_s": 180.0})
	if vm, _ := r["vm"].(map[string]any); vm["result"] != "panic" {
		t.Errorf("a panic of the guest: %v", r)
	}
	if _, e := tryOp(m, id, "exec", Map{"argv": []any{"true"}, "vm": Map{"params": []any{"init=/bin/sh"}}}); e == nil || e.Reason != "vm_param" {
		t.Errorf("a forbidden kernel parameter: %v", e)
	}
}
