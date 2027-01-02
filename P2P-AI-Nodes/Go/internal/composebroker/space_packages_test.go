package composebroker

// space_packages_test.go -- tests of plan row PSB-10. The second one needs a real engine and the egress proxy's image
// (P2P_COMPOSE_IT_EGRESS_IMAGE, deploy/Dockerfile.egress) and reaches pypi.org through it.

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// SECURITY: the field is typed, and only a container of its own may ask (CWE-20, CWE-668).
func TestParsePackages(t *testing.T) {
	cfg := DefaultSpaceConfig(2)
	base := func(extra Map) map[string]any {
		m := Map{"space_id": spID("1"), "kind": "container", "image": "alpine:3.22"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	r, e := ParseOpen(base(Map{"packages": true}), cfg)
	if e != nil || !r.Packages {
		t.Fatalf("packages: %v %v", r.Packages, e)
	}
	for name, extra := range map[string]Map{"text": {"packages": "yes"}, "join": {"packages": true, "join": spID("2")},
		"vm": {"packages": true, "kind": "vm", "image": nil}} {
		b := base(extra)
		if b["image"] == nil {
			delete(b, "image")
		}
		if _, e := ParseOpen(b, cfg); e == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	env := strings.Join(packagesEnv(), " ")
	if !strings.Contains(env, "HTTPS_PROXY=http://p2p-packages:3128") {
		t.Errorf("env: %s", env)
	}
}

// A workspace with packages reaches a registry on the list and nothing else; one without reaches nothing; a container
// without the label is never connected.
func TestSpacePackages(t *testing.T) {
	image := os.Getenv("P2P_COMPOSE_IT_EGRESS_IMAGE")
	if image == "" {
		t.Skip("set P2P_COMPOSE_IT_EGRESS_IMAGE")
	}
	const proxy, plain = "p2pit-packages", "p2pit-unmarked"
	run := func(args ...string) {
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("docker %s: %v %s", args[0], err, out)
		}
	}
	remove := func() { _ = exec.Command("docker", "rm", "-f", proxy, plain).Run() }
	remove()
	t.Cleanup(remove)
	env := []string{"-e", "P2P_EGRESS_MODE=docs", "-e", "P2P_EGRESS_ALLOW_DEFAULTS=0", "-e", "P2P_EGRESS_ALLOW_HOSTS=pypi.org deb.debian.org"}
	run(append(append([]string{"run", "-d", "--name", proxy, "--label", packagesLabel + "=1"}, env...), image)...)
	run(append(append([]string{"run", "-d", "--name", plain}, env...), image)...)

	unmarked := itSpaces(t, func(c *SpaceConfig) { c.Packages = plain })
	if e := openIT(t, unmarked, Map{"space_id": spID("5"), "kind": "container", "image": itImage, "packages": true, "memory_mb": 128.0}); e == nil || e.Reason != "packages" {
		t.Fatalf("an unmarked container was accepted as the proxy: %v", e)
	}
	m := itSpaces(t, func(c *SpaceConfig) { c.Packages = proxy })
	with, without := spID("6"), spID("7")
	mustOpen(t, m, Map{"space_id": with, "kind": "container", "image": itImage, "packages": true, "private": true, "memory_mb": 128.0})
	mustOpen(t, m, Map{"space_id": without, "kind": "container", "image": itImage, "memory_mb": 128.0})
	get := func(id, url string) string {
		return strOf(opIT(t, m, id, "exec", sh("wget -T 20 -qO- "+url+" 2>&1 | head -c 400")), "output")
	}
	tunnel := func(host string) string {
		return strOf(opIT(t, m, with, "exec", sh("(printf 'CONNECT "+host+":443 HTTP/1.1\\r\\nHost: "+host+":443\\r\\n\\r\\n'; sleep 3) | nc p2p-packages 3128 | head -n 1")), "output")
	}
	// Plain HTTP with content, and an HTTPS tunnel (BusyBox wget cannot use a proxy for https itself).
	if out := get(with, "http://deb.debian.org/debian/README"); !strings.Contains(out, "Debian") {
		t.Fatalf("the allowed mirror was not reached: %q", out)
	}
	if out := tunnel("pypi.org"); !strings.Contains(out, " 200") {
		t.Errorf("no tunnel to a listed registry: %q", out)
	}
	if out := tunnel("example.com"); !strings.Contains(out, " 403") {
		t.Errorf("a tunnel to a host that is not on the list: %q", out)
	}
	if out := get(with, "http://example.com/"); !strings.Contains(out, "403") {
		t.Errorf("a page that is not on the list: %q", out)
	}
	if r := opIT(t, m, with, "exec", sh("unset http_proxy HTTP_PROXY; wget -T 5 -qO- http://1.1.1.1/ 2>&1")); r["exit_code"] == 0 {
		t.Errorf("reached the internet past the proxy: %v", r)
	}
	if out := get(without, "http://deb.debian.org/debian/README"); strings.Contains(out, "Debian GNU") {
		t.Errorf("a space without packages reached the mirror: %q", out)
	}
	if e := openIT(t, m, Map{"space_id": spID("8"), "kind": "container", "image": itImage, "join": with, "memory_mb": 128.0}); e == nil {
		t.Error("a space joined a network that has the way out")
	}
	opIT(t, m, with, "close", nil)
	nets, err := m.R.Eng.ListNetworksFull(context.Background(), SpaceKey+"="+with[3:])
	if err != nil || len(nets) != 0 {
		t.Errorf("the network stayed after close: %v %v", nets, err)
	}
}
