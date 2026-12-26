package composebroker

// space_test.go -- the checks of spaces that need no engine: requests, paths, kernel parameters, listings, and the
// broker's door (docs/features/peer-spaces.md). The engine tests are in space_integration_test.go.
//
// SECURITY: malicious values for CWE-20, CWE-22, CWE-78, CWE-88, CWE-918, and unsigned or wrong commands (CWE-345).
//
// Dependencies: Go standard library only.

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseOpenRefuses(t *testing.T) {
	cfg := DefaultSpaceConfig(2)
	cfg.Data = map[string]string{"advisories": "vol"}
	id := spID("a")
	good := func() Map { return Map{"space_id": id, "kind": "container", "image": "alpine:3"} }
	r, e := ParseOpen(good(), cfg)
	if e != nil || r.Memory != 1<<30 || r.TTL != 2*time.Hour || r.Idle != 15*time.Minute || r.Isolation != "container" || r.CPUs != 1 {
		t.Fatalf("defaults: %+v %v", r, e)
	}
	for name, change := range map[string]Map{
		"id":              {"space_id": "sp_XYZ"},
		"unknown field":   {"privileged": true},
		"kind":            {"kind": "host"},
		"two sources":     {"snapshot": "snap_" + strings.Repeat("1", 32)},
		"no source":       {"image": ""},
		"compose main":    {"kind": "compose", "image": nil, "compose": Map{}, "main": "a b"},
		"vm with image":   {"kind": "vm"},
		"memory type":     {"memory_mb": "1024"},
		"memory high":     {"memory_mb": 1e9},
		"memory fraction": {"memory_mb": 100.5},
		"cpus":            {"cpus": 99.0},
		"ttl":             {"ttl_s": 1e9},
		"isolation":       {"isolation": "none"},
		"env name":        {"env": Map{"A=B": "x"}},
		"env NUL":         {"env": Map{"A": "x\x00y"}},
		"data":            {"data": []any{"/etc"}},
		"join":            {"join": "container:abc"},
		"name":            {"name": "-x"},
	} {
		b := good()
		for k, v := range change {
			b[k] = v
		}
		if _, e := ParseOpen(b, cfg); e == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	cfg.Isolation = "gvisor"
	b := good()
	b["isolation"] = "container"
	if _, e := ParseOpen(b, cfg); e == nil || e.Reason != "isolation" {
		t.Errorf("an isolation weaker than the provider's: %v", e)
	}
}

func TestSpacePlanIsHardened(t *testing.T) {
	m := NewSpaces(&Runner{Eng: NewEngine("/nonexistent"), Lim: DefaultLimits()}, DefaultSpaceConfig(1))
	r, _ := ParseOpen(Map{"space_id": spID("a"), "kind": "container", "image": "alpine:3"}, m.Cfg)
	p, e := m.plan(&r)
	if e != nil {
		t.Fatal(e)
	}
	ts := &test{r: m.R, req: Request{ID: r.ID}, plan: p, label: SpaceKey + "=" + r.ID, prefix: spacePrefix, labels: map[string]string{SpaceKey: r.ID}}
	body := ts.containerBody(p.Services[0], &ImageInfo{ID: "sha256:x"})
	h := body["HostConfig"].(map[string]any)
	if body["User"] != "1000:1000" || h["NetworkMode"] != "none" || h["Privileged"] != false || h["CapDrop"].([]string)[0] != "ALL" ||
		len(h["Binds"].([]string)) != 0 || h["MemorySwap"] != h["Memory"] || h["PidsLimit"] != int64(1024) {
		t.Fatalf("host config: %v", h)
	}
	for _, img := range []string{"evil.example.com/x", "localhost:5000/x", "10.0.0.1/x", "alpine:3 --privileged"} {
		r.Image = img
		if _, e := m.plan(&r); e == nil {
			t.Errorf("image %q was accepted", img)
		}
	}
}

func TestSpacePath(t *testing.T) {
	for in, want := range map[string]string{"a/b": "/workspace/a/b", "/workspace/a": "/workspace/a", "/etc/passwd": "/workspace/etc/passwd",
		"./a//b/": "/workspace/a/b", "-rf": "/workspace/-rf", "..a": "/workspace/..a", "/workspacex": "/workspace/workspacex"} {
		if got, e := spacePath(in, ""); e != nil || got != want {
			t.Errorf("%q -> %q %v", in, got, e)
		}
	}
	for _, in := range []any{"", "..", "a/../b", "a\x00", "a\nb", 7.0, strings.Repeat("a", 1025), nil} {
		if got, e := spacePath(in, ""); e == nil {
			t.Errorf("%q was accepted as %q", in, got)
		}
	}
}

func TestVMCommand(t *testing.T) {
	argv, e := vmCommand(Map{"kernel": "linux/arch/x86/boot/bzImage", "params": []any{"nokaslr", "slub_debug=FZP", "loglevel=7"}}, []string{"./t", "a b"}, 60, 1<<30)
	if e == nil || e.Reason != "vm_param" { // upper case is not on the slub_debug list
		t.Fatalf("%v %v", argv, e)
	}
	argv, e = vmCommand(Map{"kernel": "k/bzImage", "params": []any{"nokaslr", "kasan=on"}}, []string{"./t", "a b"}, 60, 1<<30)
	want := "/usr/local/bin/vmrun|--kernel|/workspace/k/bzImage|--memory|512|--timeout|60|--params|nokaslr kasan=on|--|./t|a b"
	if e != nil || strings.Join(argv, "|") != want {
		t.Fatalf("%v %v", argv, e)
	}
	for _, p := range []string{"init=/bin/sh", "rdinit=/x", "console=tty0", "nokaslr init=/x", "", "root=/dev/sda", "kasan=on\ninit=/x"} {
		if _, e := vmCommand(Map{"params": []any{p}}, []string{"x"}, 60, 1<<30); e == nil {
			t.Errorf("parameter %q was accepted", p)
		}
	}
	for _, o := range []Map{{"kernel": "../x"}, {"memory_mb": 4096.0}, {"qemu": "-enable-kvm"}, {"params": "nokaslr"}} {
		if _, e := vmCommand(o, []string{"x"}, 60, 1<<30); e == nil {
			t.Errorf("%v was accepted", o)
		}
	}
	res := Map{}
	vmResult(res, "NEXUS-VM-RESULT exit 0\nx\nNEXUS-VM-RESULT panic\n")
	if res["vm"].(map[string]any)["result"] != "panic" {
		t.Errorf("the last line counts: %v", res)
	}
}

// A runtime with its own network stack gets names through /etc/hosts: only plain names, IPv4, and never "localhost".
func TestHostEntries(t *testing.T) {
	got := hostEntries([]string{"web", "localhost", "LocalHost", "a b", "x\n1.2.3.4 y", "api-1", ""}, "172.18.0.2")
	if !reflect.DeepEqual(got, []string{"api-1:172.18.0.2", "web:172.18.0.2"}) {
		t.Fatalf("%q", got)
	}
	for _, a := range []string{"", "fe80::1", "1.2.3", "1.2.3.4\n"} {
		if got := hostEntries([]string{"web"}, a); got != nil {
			t.Errorf("%q gave %q", a, got)
		}
	}
}

// gVisor's default hides written files from a saved copy; only --overlay2=none keeps them, and the last one counts.
func TestKeepsLayer(t *testing.T) {
	for args, want := range map[string]bool{"": false, "--overlay2=none": true, "-overlay2=none": true, "--overlay2 none": true,
		"--overlay2=root:self": false, "--platform=kvm --overlay2=none": true, "--overlay2=none --overlay2=all:memory": false,
		"--overlay2": false} {
		if got := keepsLayer(strings.Fields(args)); got != want {
			t.Errorf("%q: %v", args, got)
		}
	}
	m := &Spaces{Cfg: DefaultSpaceConfig(2), open: map[string]*Space{}, ready: true, hidden: map[string]bool{"gvisor": true},
		runtimes: map[string]string{"container": "", "gvisor": "runsc"}}
	if n := m.Info()["snapshots"]; n != 4 {
		t.Errorf("a provider with plain containers too: %v", n)
	}
	m.Cfg.Isolation = "gvisor"
	if n := m.Info()["snapshots"]; n != 0 {
		t.Errorf("snapshots that would lose files are offered: %v", n)
	}
	sp := &Space{ID: strings.Repeat("a", 32), Meta: spaceMeta{Kind: "container", Isolation: "gvisor"}}
	if _, e := m.snapshot(context.Background(), sp, "snap_"+strings.Repeat("5", 32)); e == nil || e.Reason != "snapshot" {
		t.Errorf("snapshot: %v", e)
	}
}

func TestListing(t *testing.T) {
	l := listing("directory|4096|1700000000|./src\nregular file|12|1700000001|./a|b\nsymbolic link|3|1700000002|./l\nregular file|1|2|../x\njunk\n", false)
	es := l["entries"].([]map[string]any)
	if len(es) != 3 || es[0]["name"] != "a|b" || es[1]["type"] != "link" || es[2]["type"] != "folder" {
		t.Fatalf("%v", l)
	}
}

func TestSpaceOpRefuses(t *testing.T) {
	m := NewSpaces(&Runner{Eng: NewEngine("/nonexistent"), Lim: DefaultLimits(), Logf: t.Logf}, DefaultSpaceConfig(1))
	for _, b := range []Map{{}, {"space_id": spID("a")}, {"space_id": spID("a"), "op": "sudo"}, {"space_id": spID("a"), "op": "exec", "user": "0"}} {
		if _, e := m.Op(context.Background(), b); e == nil || e.Code != "invalid_argument" {
			t.Errorf("%v: %v", b, e)
		}
	}
	if _, e := m.Op(context.Background(), Map{"space_id": spID("a"), "op": "status"}); e == nil || e.Code != "not_found" {
		t.Errorf("an unknown space: %v", e)
	}
	if m.Info() != nil || (*Spaces)(nil).Info() != nil {
		t.Error("spaces are offered before the engine was read")
	}
}
