package benchprov

// vault_test.go -- NBS-19: opens a real envelope made by the master's TypeScript vault (testdata/
// bench-vault-envelope.json, written by the private master repository, bench_vault.test.ts; test-only key 0x42 * 32) and refuses
// another pack, job, key or a changed byte (CWE-345); a new key file is owner-only and never overwritten (CWE-732).

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestVaultOpensMasterEnvelope(t *testing.T) {
	raw, err := os.ReadFile("testdata/bench-vault-envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Priv string          `json:"recipient_private_x25519"`
		Pub  string          `json:"recipient_public"`
		Env  json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pb, _ := hex.DecodeString(v.Priv)
	key, err := ecdh.X25519().NewPrivateKey(pb)
	if err != nil || hex.EncodeToString(key.PublicKey().Bytes()) != v.Pub {
		t.Fatalf("vector key: %v", err)
	}
	var e VaultEnvelope
	_ = json.Unmarshal(v.Env, &e)
	plain, err := OpenVaultEnvelope(v.Env, key, e.PackID, e.Job)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if n := strings.Count(strings.TrimSpace(string(plain)), "\n") + 1; n != e.Count {
		t.Fatalf("count %d != %d", n, e.Count)
	}
	h := sha256.Sum256(plain)
	if hex.EncodeToString(h[:]) != e.ItemsSHA256 {
		t.Fatal("digest")
	}
	if _, err := OpenVaultEnvelope(v.Env, key, e.PackID, "bj_other"); err == nil || err.Error() != "wrong_pack_or_job" {
		t.Fatalf("other job: %v", err)
	}
	other, _ := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if _, err := OpenVaultEnvelope(v.Env, other, e.PackID, e.Job); err == nil {
		t.Fatal("opened with another key")
	}
	// A changed ciphertext byte, or the envelope relabelled to another job, does not open (AAD and key bind both).
	bad := strings.Replace(string(v.Env), `"ct": "`+e.CT[:2], `"ct": "`+flip(e.CT[:2]), 1)
	if _, err := OpenVaultEnvelope([]byte(bad), key, e.PackID, e.Job); err == nil || err.Error() != "cannot_open" {
		t.Fatalf("tampered: %v", err)
	}
	relabel := strings.Replace(string(v.Env), `"job": "`+e.Job+`"`, `"job": "bj_x"`, 1)
	if _, err := OpenVaultEnvelope([]byte(relabel), key, e.PackID, "bj_x"); err == nil || err.Error() != "cannot_open" {
		t.Fatalf("relabelled: %v", err)
	}
}

func flip(s string) string {
	if s == "00" {
		return "01"
	}
	return "00"
}

func TestVaultKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault.key")
	pub, err := NewVaultKey(p)
	if err != nil || len(pub) != 64 {
		t.Fatalf("new: %v %q", err, pub)
	}
	if _, err := NewVaultKey(p); err == nil {
		t.Fatal("overwrote a key file")
	}
	k, err := ReadVaultKey(p)
	if err != nil || hex.EncodeToString(k.PublicKey().Bytes()) != pub {
		t.Fatalf("read: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode())
		}
		_ = os.Chmod(p, 0o644)
		if _, err := ReadVaultKey(p); err == nil {
			t.Fatal("group-readable key accepted")
		}
	}
}
