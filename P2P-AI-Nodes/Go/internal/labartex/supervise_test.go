package labartex

import (
	"strings"
	"testing"
)

func TestParseSetupToken(t *testing.T) {
	line := "2026/12/12 12:00:00 [auth] no admin password is set. Setup token for the /setup page: 0123456789abcdef0123456789abcdef"
	got := ParseSetupToken(line)
	if got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("token: %q", got)
	}
	if ParseSetupToken("just a normal log line") != "" {
		t.Fatal("matched a non-token line")
	}
}

func TestArtexEnvHardening(t *testing.T) {
	env := ArtexEnv(ArtexEnvInput{
		Addr: "127.0.0.1:8787", BridgeURL: "http://127.0.0.1:34567/v1", BridgeToken: "tok",
		Model: "m", PGSocketDir: "/run/artex-pg", PGDBName: "artex", PGUser: "artex",
		StateDir: "/work/artex-state",
	})
	j := strings.Join(env, "\n")
	// the load-bearing hardening values must all be present
	for _, want := range []string{
		"ARTEX_SANDBOX=off",
		"ARTEX_UPDATE_CHECK=0",
		"ARTEX_LLM_STREAM=false",
		"ARTEX_LLM_BASE_URL=http://127.0.0.1:34567/v1",
		"ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:34567",
		"OPENAI_API_KEY=tok", // the only key variable ARTEX's openai provider reads
		"ARTEX_JWT_KEY_DIR=/work/artex-state/keys",
		"ARTEX_SKILL_DIR=/work/artex-state/skills",
		"ARTEX_ADDR=127.0.0.1:8787",
	} {
		if !strings.Contains(j, want) {
			t.Fatalf("missing %q in env:\n%s", want, j)
		}
	}
	// SECURITY: the lab never opts out of ARTEX's own fail-closed isolation check.
	if strings.Contains(j, "ARTEX_ALLOW_UNISOLATED") {
		t.Fatal("env disables ARTEX's isolation check")
	}
	// DSN must name the role and be a unix-socket DSN (host=dir), never a TCP host
	if !strings.Contains(j, "ARTEX_PG_DSN=postgres://artex@/artex?host=/run/artex-pg") {
		t.Fatalf("pg dsn not socketed: %s", j)
	}
}

func TestArtexEnvPasswordInDSN(t *testing.T) {
	// SECURITY: with a password set (scram-sha-256 role, CWE-306), the DSN carries it in userinfo so
	// ARTEX can authenticate; it must still be a unix-socket DSN (no TCP) and percent-encoded.
	env := ArtexEnv(ArtexEnvInput{
		Addr: "127.0.0.1:8787", BridgeURL: "http://127.0.0.1:1/v1", BridgeToken: "t", Model: "m",
		PGSocketDir: "/run/artex-pg", PGDBName: "artex", PGUser: "artex", PGPassword: "s3cr3t", StateDir: "/work/s",
	})
	j := strings.Join(env, "\n")
	if !strings.Contains(j, "ARTEX_PG_DSN=postgres://artex:s3cr3t@/artex?host=/run/artex-pg") {
		t.Fatalf("pg dsn missing password userinfo: %s", j)
	}
}

func TestArtexEnvUnisolatedOptIn(t *testing.T) {
	// Default A: the flag is absent (asserted in TestArtexEnvHardening). Mode B: it is present, and
	// only then. SECURITY: dev-only opt-out, never on by default.
	base := ArtexEnvInput{
		Addr: "127.0.0.1:8787", BridgeURL: "http://127.0.0.1:1/v1", BridgeToken: "t",
		Model: "m", PGSocketDir: "/run/pg", PGDBName: "artex", PGUser: "artex", StateDir: "/work/s",
	}
	if strings.Contains(strings.Join(ArtexEnv(base), "\n"), "ARTEX_ALLOW_UNISOLATED") {
		t.Fatal("default env must not disable isolation")
	}
	b := base
	b.AllowUnisolated = true
	if !strings.Contains(strings.Join(ArtexEnv(b), "\n"), "ARTEX_ALLOW_UNISOLATED=1") {
		t.Fatal("mode B did not set ARTEX_ALLOW_UNISOLATED=1")
	}
}

func TestLoopbackHelpers(t *testing.T) {
	if LoopbackURL(9000) != "http://127.0.0.1:9000/v1" {
		t.Fatalf("LoopbackURL: %q", LoopbackURL(9000))
	}
	if loopbackHostPort("http://127.0.0.1:9000/v1") != "127.0.0.1:9000" {
		t.Fatalf("hostport: %q", loopbackHostPort("http://127.0.0.1:9000/v1"))
	}
}
