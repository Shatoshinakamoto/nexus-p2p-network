//go:build linux

// Tests for the Linux runner's native-backend helpers (ADR-057, docs/features/native-sandbox.md).
//
// Security: the gateway accepts a linux-native record only from a runner whose platform record
// says os.family linux (runs.go parseSandboxBackend); these tests pin that the record is built
// from the Go runtime alone, with no value taken from the environment (CWE-20).
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

// TestNativePlatformNamesLinux checks the record a linux-native runner sends with "auto".
func TestNativePlatformNamesLinux(t *testing.T) {
	t.Setenv("P2P_NODE_IMAGE_NAME", "spoofed")
	rec := nativePlatform()
	osRec, _ := rec["os"].(map[string]any)
	if rec["capabilities_version"] != 1 || osRec["family"] != "linux" || osRec["arch"] != runtime.GOARCH {
		t.Fatalf("record = %v", rec)
	}
	if img, _ := rec["image"].(map[string]any); img["name"] != "p2p-sandbox-native" {
		t.Fatalf("image = %v", rec["image"])
	}
}

// TestReadBackendCodexLinux checks the codex-linux backend's helper path rules (ADR-039 M11).
func TestReadBackendCodexLinux(t *testing.T) {
	d := t.TempDir()
	helper := filepath.Join(d, sandbox.CodexLinuxHelperName)
	if err := os.WriteFile(helper, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("P2P_SANDBOX_BACKEND", "codex-linux")
	t.Setenv("P2P_SANDBOX_CODEXBOX", helper)
	if b, h, err := readBackend(); err != nil || b != sandbox.BackendCodexLinux || h != helper {
		t.Fatalf("readBackend = %q %q %v", b, h, err)
	}
	// The native helper's variable does not count for codex-linux, and other names are refused.
	t.Setenv("P2P_SANDBOX_CODEXBOX", filepath.Join(d, "p2p-nativebox"))
	if _, _, err := readBackend(); err == nil {
		t.Fatal("wrong helper name accepted")
	}
	t.Setenv("P2P_SANDBOX_BACKEND", "codex-macos")
	if _, _, err := readBackend(); err == nil || !strings.Contains(err.Error(), "codex-linux") {
		t.Fatalf("unknown backend: %v", err)
	}
}

// TestCodexBwrapOption: the old-bubblewrap opt-in is off unless the operator says accept.
func TestCodexBwrapOption(t *testing.T) {
	for v, want := range map[string]string{"": "", "refuse": "", "accept": "--accept-unfixed-bwrap"} {
		got, err := codexBwrapOption(v)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: %v %v", v, got, err)
		}
	}
	for _, bad := range []string{"yes", "1", "ACCEPT"} {
		if _, err := codexBwrapOption(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestCodexCLIOption: the installed-Codex-CLI source is off unless the operator names an absolute
// path of a program called codex (ADR-039 O10).
func TestCodexCLIOption(t *testing.T) {
	if got, err := codexCLIOption(""); err != nil || got != nil {
		t.Fatalf("default: %v %v", got, err)
	}
	got, err := codexCLIOption("/opt/codex/bin/codex")
	if err != nil || strings.Join(got, " ") != "--codex-cli /opt/codex/bin/codex" {
		t.Fatalf("path: %v %v", got, err)
	}
	for _, bad := range []string{"codex", "./codex", "/opt/../codex", "/opt/codex/bin/codex-x", "/opt/codex/"} {
		if _, err := codexCLIOption(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestUID0RemappedFrom pins the userns detection that gates container-root in the ARTEX lab image:
// container-root is allowed only when uid 0 is remapped to a non-zero host uid (so it is not real
// host root). Anything unparsable or an identity map must read as NOT remapped (fail closed).
func TestUID0RemappedFrom(t *testing.T) {
	cases := []struct {
		name string
		data string
		want bool
	}{
		{"userns remap", "         0     100000      65536\n", true},
		{"identity (real root)", "         0          0 4294967295\n", false},
		{"empty", "", false},
		{"garbage", "not a map\n", false},
		{"uid0 remapped in a later row", "       100     100100         10\n         0     200000       1000\n", true},
		{"no row covers uid 0", "       100     100100         10\n", false},
		{"zero count ignored", "         0     100000          0\n", false},
	}
	for _, c := range cases {
		if got := uid0RemappedFrom(c.data); got != c.want {
			t.Errorf("%s: uid0RemappedFrom(%q) = %v, want %v", c.name, c.data, got, c.want)
		}
	}
}
