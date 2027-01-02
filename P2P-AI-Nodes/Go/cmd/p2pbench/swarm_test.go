//go:build !windows

package main

// swarm_test.go — tests for `p2pbench swarm-work` flag handling (NBS-36). The work loop itself is tested in
// internal/benchprov/swarmwork_test.go.
//
// SECURITY cases: a remote runtime address, a relative runner, a damaged admitted-keys file and a missing key are
// refused with exit code 2 before anything is contacted (CWE-20, CWE-636); a pass against an empty runtime ends
// with an empty report and no token in the output (CWE-532).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwarmWorkCmd(t *testing.T) {
	const token = "test-token-0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "epoch": "00000000000000aa", "next": 0, "records": []any{}})
	}))
	defer srv.Close()
	dir := t.TempDir()
	put := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	key := put("k.pk8", der, 0o600)
	tok := put("token", []byte(token+"\n"), 0o600)
	model := put("m.gguf", []byte("weights"), 0o600)
	runner := put("run.sh", []byte("#!/bin/sh\nexit 1\n"), 0o700)
	other := strings.Repeat("ab", 32)
	good := put("admitted", []byte("# providers of our group\n"+other+"\n\n"), 0o600)
	damaged := put("damaged", []byte(other[:60]+"\n"), 0o600)
	scratch := filepath.Join(dir, "scratch")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	base := func(rt, run, adm string) []string {
		return []string{"--once", "--runtime", rt, "--token-file", tok, "--model-file", model, "--suite", "gsm8k", "--key", key,
			"--admitted-file", adm, "--runner", run, "--scratch", scratch, "--floor-mb", "0", "--settle", "0s"}
	}
	var out, errb bytes.Buffer
	if code := swarmWorkCmd(base(srv.URL, runner, good), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if want := `{"jobs":0,"witnessed":0,"ran":[],"runs":[],"lost":[],"skipped":{},"refused":0}`; strings.TrimSpace(out.String()) != want {
		t.Fatalf("report %s, want %s", out.String(), want)
	}
	if strings.Contains(out.String()+errb.String(), token) {
		t.Fatal("the token was printed")
	}
	const pack = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	if code := swarmWorkCmd(append(base(srv.URL, runner, good), "--pack", "gsm8k="+pack), &bytes.Buffer{}, &errb); code != 0 {
		t.Errorf("with a test pack: exit %d: %s", code, errb.String())
	}
	bad := map[string][]string{
		"remote runtime":   base("http://192.0.2.7:11436", runner, good),
		"relative runner":  base(srv.URL, "run.sh", good),
		"damaged key list": base(srv.URL, runner, damaged),
		"missing key list": base(srv.URL, runner, filepath.Join(dir, "none")),
		"short pause":      append(base(srv.URL, runner, good), "--every", "1s"),
		"claim too long":   append(base(srv.URL, runner, good), "--claim-for", "2h"),
		"stray argument":   append(base(srv.URL, runner, good), "extra"),
		"pack without id":  append(base(srv.URL, runner, good), "--pack", "gsm8k"),
		"pack of no suite": append(base(srv.URL, runner, good), "--pack", "bbh="+pack),
		"damaged pack id":  append(base(srv.URL, runner, good), "--pack", "gsm8k="+pack[1:]),
		"two packs":        append(base(srv.URL, runner, good), "--pack", "gsm8k="+pack, "--pack", "gsm8k="+pack),
		"upper-case key":   append(base(srv.URL, runner, good), "--admitted", strings.ToUpper(other)),
		"negative strikes": append(base(srv.URL, runner, good), "--max-strikes", "-1"),
		"too many strikes": append(base(srv.URL, runner, good), "--max-strikes", "1001"),
		"negative reuse":   append(base(srv.URL, runner, good), "--reuse-days", "-1"),
		"long reuse":       append(base(srv.URL, runner, good), "--reuse-days", "91"),
		"overflow":         append(base(srv.URL, runner, good), "--reuse-days", "213503982334601"),
	}
	for name, args := range bad {
		if code := swarmWorkCmd(args, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	// a wrong token is a runtime failure (1), not a flag error
	wrong := base(srv.URL, runner, good)
	wrong[4] = put("token2", []byte("another-token-0123456789\n"), 0o600)
	if code := swarmWorkCmd(wrong, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 {
		t.Errorf("wrong token: exit %d, want 1", code)
	}
}
