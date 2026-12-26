package benchprov

// vault.go -- NBS-19 sealed item vault, provider side. The master (the private master repository, master/registry bench_vault.ts)
// releases a pack's held-out items once, to one job, encrypted to this provider's X25519 vault key. This file makes
// that key and opens the envelope.
//
// Security: X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869, NIST SP 800-56C) + AES-256-GCM (NIST SP 800-38D) from the Go
// standard library only; the key and AAD are bound to the pack id and job id, so an envelope for another job or pack
// does not open (CWE-345); the private key lives in an owner-only file created new (CWE-732, CWE-330 OS CSPRNG);
// plaintext is checked against the envelope's SHA-256 and written owner-only, never logged (CWE-200, CWE-532);
// strict sizes and formats (CWE-20, CWE-400).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strings"
)

// VaultInfo is the HKDF info prefix (must match bench_vault.ts VAULT_INFO).
const VaultInfo = "NEXUS-BENCH-VAULT-V1\n"

// MaxEnvelope caps an envelope file (64 MiB of items, hex-encoded, plus fields).
const MaxEnvelope = 130 << 20

var (
	vaultHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	vaultJob   = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

// VaultEnvelope is the master's release answer.
type VaultEnvelope struct {
	V           int    `json:"v"`
	Alg         string `json:"alg"`
	PackID      string `json:"pack_id"`
	Job         string `json:"job"`
	EPK         string `json:"epk"`
	Nonce       string `json:"nonce"`
	CT          string `json:"ct"`
	ItemsSHA256 string `json:"items_sha256"`
	Count       int    `json:"count"`
}

// NewVaultKey writes a new X25519 private key (hex) to path, owner-only, and returns the public key (hex).
// It never overwrites an existing file.
func NewVaultKey(path string) (string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader) // SECURITY: OS CSPRNG (CWE-330)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // SECURITY: new, owner-only (CWE-732)
	if err != nil {
		return "", errors.New("key file exists or cannot be created")
	}
	defer f.Close()
	if _, err := f.WriteString(hex.EncodeToString(k.Bytes()) + "\n"); err != nil {
		return "", err
	}
	return hex.EncodeToString(k.PublicKey().Bytes()), nil
}

// ReadVaultKey reads an owner-only X25519 private key file.
func ReadVaultKey(path string) (*ecdh.PrivateKey, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("vault key must be a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 && runtime.GOOS != "windows" {
		return nil, errors.New("vault key file must be owner-only (chmod 600)") // SECURITY: CWE-732
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("vault key unreadable")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("vault key must hold 64 hex characters")
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

// OpenVaultEnvelope decrypts an envelope for the expected pack and job with key.
// Errors are fixed words: bad_envelope, wrong_pack_or_job, cannot_open, digest_mismatch.
func OpenVaultEnvelope(raw []byte, key *ecdh.PrivateKey, packID, job string) ([]byte, error) {
	if len(raw) > MaxEnvelope {
		return nil, errors.New("bad_envelope")
	}
	var e VaultEnvelope
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil || e.V != 1 || e.Alg != "x25519-hkdf-sha256-aes-256-gcm" || !vaultHex64.MatchString(e.PackID) ||
		!vaultJob.MatchString(e.Job) || !vaultHex64.MatchString(e.EPK) || !vaultHex64.MatchString(e.ItemsSHA256) {
		return nil, errors.New("bad_envelope")
	}
	// SECURITY: the operator names the pack and job it expects; a swapped envelope is refused (CWE-345).
	if e.PackID != packID || e.Job != job {
		return nil, errors.New("wrong_pack_or_job")
	}
	epk, _ := hex.DecodeString(e.EPK)
	nonce, err1 := hex.DecodeString(e.Nonce)
	ct, err2 := hex.DecodeString(e.CT)
	if err1 != nil || err2 != nil || len(nonce) != 12 || len(ct) < 16 {
		return nil, errors.New("bad_envelope")
	}
	pub, err := ecdh.X25519().NewPublicKey(epk)
	if err != nil {
		return nil, errors.New("bad_envelope")
	}
	shared, err := key.ECDH(pub) // Go refuses an all-zero result (low-order point)
	if err != nil {
		return nil, errors.New("cannot_open")
	}
	info := VaultInfo + e.PackID + "\n" + e.Job
	salt := append(append([]byte{}, epk...), key.PublicKey().Bytes()...)
	k, err := hkdf.Key(sha256.New, shared, salt, info, 32)
	if err != nil {
		return nil, errors.New("cannot_open")
	}
	blk, _ := aes.NewCipher(k)
	gcm, _ := cipher.NewGCM(blk)
	plain, err := gcm.Open(nil, nonce, ct, []byte(info))
	if err != nil {
		return nil, errors.New("cannot_open") // SECURITY: wrong key, pack, job or a changed byte (CWE-345)
	}
	h := sha256.Sum256(plain)
	if hex.EncodeToString(h[:]) != e.ItemsSHA256 {
		return nil, errors.New("digest_mismatch")
	}
	return plain, nil
}
