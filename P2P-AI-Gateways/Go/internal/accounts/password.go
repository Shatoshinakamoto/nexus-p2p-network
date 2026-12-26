// File: password.go — password hashing and rules for universal accounts (ADR-030 phase A1).
//
// Inputs: passwords and emails from the public internet (untrusted).
// Outputs: encoded hashes "pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>" and yes/no checks.
// Security controls:
//   - PBKDF2-HMAC-SHA-256 with 600,000 iterations, a 16-byte random salt and a 32-byte output: the
//     OWASP Password Storage Cheat Sheet value for PBKDF2, and the KDF NIST SP 800-132 approves, so the
//     service runs unchanged in FIPS mode (FIPS 140-3; NIST SP 800-63B 5.1.1.2; CWE-916, CWE-759).
//     This also closes the TODO(security) in decentralized/gateway/src/accounts.ts, which uses scrypt.
//   - Constant-time comparison (CWE-208); at most 2 hashes run at once so floods cannot exhaust CPU
//     (CWE-400); a dummy hash for unknown emails keeps timing equal (CWE-204).
//   - SP 800-63B 5.1.1.2 rules: 10 to 128 characters, any characters, no composition rules, no
//     rotation, a block-list of common passwords and of the account's own email.
//
// Dependencies: Go standard library (crypto/pbkdf2 since Go 1.24, crypto/sha256, crypto/rand).
package accounts

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	pbkdf2Iterations = 600_000
	saltBytes        = 16
	hashBytes        = 32
)

// hashSlots bounds concurrent password hashing (CWE-400).
var hashSlots = make(chan struct{}, 2)

// testIterations lets tests use a smaller count; production always uses pbkdf2Iterations.
var testIterations = 0

func iterations() int {
	if testIterations > 0 {
		return testIterations
	}
	return pbkdf2Iterations
}

// HashPassword returns the encoded PBKDF2 hash of pw with a fresh random salt.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltBytes)
	// SECURITY: salt from the CSPRNG (CWE-338, CWE-759).
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	n := iterations()
	dk, err := derive(pw, salt, n)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", n, enc.EncodeToString(salt), enc.EncodeToString(dk)), nil
}

func derive(pw string, salt []byte, n int) ([]byte, error) {
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	return pbkdf2.Key(sha256.New, pw, salt, n, hashBytes)
}

// dummyHash is checked for unknown emails so that answer time does not reveal which emails exist.
var (
	dummyHash string
	dummyOnce sync.Once
)

// warmDummyHash makes dummyHash once. Safe for concurrent use (sign-ins run in parallel; CWE-362).
func warmDummyHash() {
	dummyOnce.Do(func() { dummyHash, _ = HashPassword("dummy-password-for-timing") })
}

// VerifyPassword reports whether pw matches encoded. An empty or malformed encoded value is
// checked against a dummy hash and returns false (fail closed, CWE-204).
func VerifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		warmDummyHash()
		if dummyHash != "" { // "" only if the hash could not be made; never recurse on it
			_ = VerifyPassword(pw, dummyHash)
		}
		return false
	}
	n, err := strconv.Atoi(parts[1])
	// SECURITY: an iteration count outside the sane range is refused, so a tampered file cannot
	// make every sign-in trivially cheap or burn the CPU (CWE-20, CWE-400).
	if err != nil || n < 1000 || n > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) != hashBytes {
		return false
	}
	got, err := derive(pw, salt, n)
	if err != nil {
		return false
	}
	// SECURITY: constant-time compare (CWE-208).
	return subtle.ConstantTimeCompare(got, want) == 1
}

// commonPasswords is a short block-list of the most used passwords of 10+ characters
// (SP 800-63B 5.1.1.2 asks for a list of commonly used or compromised values).
var commonPasswords = map[string]bool{
	"1234567890": true, "0123456789": true, "qwertyuiop": true, "password12": true, "password123": true,
	"password1234": true, "1q2w3e4r5t": true, "1qaz2wsx3edc": true, "iloveyou12": true, "qwerty1234": true,
	"qwerty12345": true, "abcdefghij": true, "aaaaaaaaaa": true, "passw0rd123": true, "letmein123": true,
	"welcome123": true, "administrator": true, "changeme123": true, "p@ssw0rd123": true, "0987654321": true,
	"1111111111": true, "123123123123": true, "football123": true, "monkey12345": true, "dragon12345": true,
}

// ErrWeakPassword is returned with a user-facing reason.
var ErrWeakPassword = errors.New("weak password")

// CheckPassword applies the SP 800-63B rules. It returns a reason a person can read, or "".
func CheckPassword(pw, email string) string {
	n := utf8.RuneCountInString(pw)
	switch {
	case !utf8.ValidString(pw):
		return "the password is not valid text"
	case n < 10:
		return "use at least 10 characters"
	case n > 128:
		return "use at most 128 characters"
	case commonPasswords[strings.ToLower(pw)]:
		return "that password is too common; choose another"
	case email != "" && (strings.EqualFold(pw, email) || strings.EqualFold(pw, strings.SplitN(email, "@", 2)[0])):
		return "do not use your email address as the password"
	}
	return ""
}
