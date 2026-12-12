// File: tokens.go — the account service's keys and its short access tokens (ADR-030 U3).
//
// Inputs: key files in the data directory; tokens presented by apps and gateways (untrusted).
// Outputs: signed access tokens; verified claims.
// Token format: a JWT access token (RFC 9068 profile) signed with Ed25519 ("alg":"EdDSA", RFC 8037):
// header.payload.signature, base64url without padding. It is produced and parsed here with the
// standard library only, with a fixed header and a closed set of claims, so the classic JWT
// pitfalls ("alg":"none", algorithm confusion, unknown critical headers) cannot occur (CWE-347).
// Security controls:
//   - Audience = exactly one gateway (or this service for its own API); lifetime 5 minutes; issued-at
//     cannot lie in the future; lifetime above 10 minutes is refused (CWE-294, CWE-613, NIST IA-5).
//   - Pairwise subject: HMAC-SHA-256(pairwise key, account id, audience), so two gateways see two
//     unrelated ids for one person and cannot join their logs (OIDC Core 8.1, CWE-359, NIST SP 800-63C).
//   - Ed25519 (FIPS 186-5) signing key and the pairwise key are 0600 files made from the CSPRNG
//     (NIST SC-12, SC-13, SP 800-57; CWE-321, CWE-338).
//   - Size cap on tokens before any parsing (CWE-400).
//
// Dependencies: Go standard library.
package accounts

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Scopes an access token may carry. "account" is only for the service's own account API.
// "operate" (NR-16, docs/brainstorm/21) says "this person runs the gateway that publishes this advert": it is only
// for a directory or master registry audience, never in DefaultScopes, and only in a token when asked for by name.
//
// "contribute" (PRC-B-31, docs/features/contributor-accounts.md) says "this person may bind node keys to their account
// at this gateway": like "operate" it needs a multi-factor sign-in, is never in DefaultScopes and is only for a gateway
// audience, never for this service itself.
var knownScopes = map[string]bool{"chat": true, "projects:read": true, "projects:write": true, "missions": true, "account": true, OperateScope: true, ContributeScope: true}

// OperateScope is the scope a gateway operator's token carries at a directory (NR-16).
const OperateScope = "operate"

// ContributeScope is the scope a contributor's token carries at a gateway to bind and list their nodes (PRC-B-31).
const ContributeScope = "contribute"

// MFAOnlyScope reports whether scope sc may only be granted to a multi-factor sign-in (passkey with user
// verification, or password plus TOTP; NIST SP 800-63B AAL2, IA-2(1)).
func MFAOnlyScope(sc string) bool { return sc == OperateScope || sc == ContributeScope }

// DefaultScopes are granted when an app asks for none.
var DefaultScopes = []string{"chat", "projects:read", "projects:write", "missions"}

// Keys holds the signing key and the pairwise-subject key.
type Keys struct {
	Signing  ed25519.PrivateKey
	Pairwise []byte
	KeyID    string
}

// LoadOrCreateKeys reads signing.key and pairwise.key from dir, creating them on first start.
func LoadOrCreateKeys(dir string) (*Keys, error) {
	seed, err := loadOrCreateSecret(filepath.Join(dir, "signing.key"), ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	pw, err := loadOrCreateSecret(filepath.Join(dir, "pairwise.key"), 32)
	if err != nil {
		return nil, err
	}
	k := &Keys{Signing: ed25519.NewKeyFromSeed(seed), Pairwise: pw}
	k.KeyID = KeyIDOf(k.Signing.Public().(ed25519.PublicKey))
	return k, nil
}

// KeyIDOf is the first 16 hex characters of SHA-256 of the public key.
func KeyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func loadOrCreateSecret(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		return b, writeFileAtomic(path, []byte(base64.StdEncoding.EncodeToString(b)+"\n"))
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// SECURITY: a key file others can read is refused (CWE-732).
	if err := checkPrivateFile(f); err != nil {
		return nil, err
	}
	raw := make([]byte, 256)
	m, _ := f.Read(raw)
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw[:m])))
	if err != nil || len(b) != n {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	return b, nil
}

// PublicKeys returns this service's verification keys by key id.
func (k *Keys) PublicKeys() map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{k.KeyID: k.Signing.Public().(ed25519.PublicKey)}
}

// PairwiseSubject is the id an audience sees for an account.
func (k *Keys) PairwiseSubject(accountID, audience string) string {
	m := hmac.New(sha256.New, k.Pairwise)
	m.Write([]byte(accountID))
	m.Write([]byte{0})
	m.Write([]byte(audience))
	return "u_" + strings.ToLower(b32.EncodeToString(m.Sum(nil))[:26])
}

// PairwiseSession is the session id an audience sees for one session (PRC-B-39): like PairwiseSubject, a different
// value per audience, so gateways cannot link one sign-in across each other (CWE-359), yet the home can name the
// session when it ends, and a gateway can refuse that session's tokens at once.
func (k *Keys) PairwiseSession(sessionID, audience string) string {
	m := hmac.New(sha256.New, k.Pairwise)
	m.Write([]byte("session"))
	m.Write([]byte{0})
	m.Write([]byte(sessionID))
	m.Write([]byte{0})
	m.Write([]byte(audience))
	return "s_" + strings.ToLower(b32.EncodeToString(m.Sum(nil))[:26])
}

// Claims are the closed set of claims in an access token.
type Claims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	Exp      int64  `json:"exp"`
	Iat      int64  `json:"iat"`
	Jti      string `json:"jti"`
	Scope    string `json:"scope"`
	ClientID string `json:"client_id"`
	// Sid is the session id. For this service's own API (audience = issuer) the real id; for other audiences the
	// pairwise session id (PairwiseSession, PRC-B-39), so the session's end revokes its tokens there too.
	Sid string `json:"sid,omitempty"`
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

var b64u = base64.RawURLEncoding

// MaxTokenBytes bounds a token before it is parsed.
const MaxTokenBytes = 4096

// Sign makes an access token from c.
func (k *Keys) Sign(c Claims) (string, error) {
	h, _ := json.Marshal(header{Alg: "EdDSA", Typ: "at+jwt", Kid: k.KeyID})
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := b64u.EncodeToString(h) + "." + b64u.EncodeToString(p)
	sig := ed25519.Sign(k.Signing, []byte(input))
	return input + "." + b64u.EncodeToString(sig), nil
}

// ErrBadToken is returned for every verification failure (one answer, no oracle: CWE-203).
var ErrBadToken = errors.New("invalid or expired token")

// Verify checks a token against the public keys (by key id), issuer and audience at now.
//
// Gateways (phase A2) call this with the home's key learned from the hub.
// Security: the header must be exactly {alg: EdDSA, typ: at+jwt, kid}; unknown claims, a wrong
// issuer or audience, expiry, a future iat, a lifetime above 10 minutes or unknown scopes all fail.
func Verify(token string, pubs map[string]ed25519.PublicKey, issuer, audience string, now time.Time) (*Claims, error) {
	if len(token) > MaxTokenBytes || strings.Count(token, ".") != 2 {
		return nil, ErrBadToken
	}
	parts := strings.Split(token, ".")
	hb, err1 := b64u.DecodeString(parts[0])
	pb, err2 := b64u.DecodeString(parts[1])
	sig, err3 := b64u.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrBadToken
	}
	var h header
	if strictJSON(hb, &h) != nil || h.Alg != "EdDSA" || h.Typ != "at+jwt" {
		return nil, ErrBadToken
	}
	pub, ok := pubs[h.Kid]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrBadToken
	}
	// SECURITY: the signature is checked before the claims are trusted (CWE-347).
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrBadToken
	}
	var c Claims
	if strictJSON(pb, &c) != nil {
		return nil, ErrBadToken
	}
	t := now.Unix()
	switch {
	case c.Iss != issuer, c.Aud != audience, c.Sub == "", c.Jti == "":
		return nil, ErrBadToken
	case c.Exp <= t, c.Iat > t+60, c.Exp-c.Iat > 600, c.Exp < c.Iat:
		return nil, ErrBadToken
	}
	for _, s := range strings.Fields(c.Scope) {
		if !knownScopes[s] {
			return nil, ErrBadToken
		}
	}
	return &c, nil
}

// HasScope reports whether the space-separated scope list holds want.
func (c *Claims) HasScope(want string) bool {
	for _, s := range strings.Fields(c.Scope) {
		if s == want {
			return true
		}
	}
	return false
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// ValidAudience allows the issuer itself or a gateway id: 3-128 characters of a-z, 0-9, '.', '_',
// ':' and '-', starting with a letter or digit (CWE-20).
//
// With ACCOUNTS_AUDIENCES=hub, Service.checkGrant also limits gateway audiences to the ones the hub lists (hub.go, A2b).
func ValidAudience(aud, issuer string) bool {
	if aud == issuer {
		return true
	}
	if len(aud) < 3 || len(aud) > 128 {
		return false
	}
	for i, r := range aud {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if i > 0 {
			ok = ok || r == '.' || r == '_' || r == ':' || r == '-'
		}
		if !ok {
			return false
		}
	}
	return true
}

// randomToken returns prefix + 43 base64url characters of 256 random bits (CWE-330).
func randomToken(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error()) // fail closed: no weak fallback
	}
	return prefix + b64u.EncodeToString(b)
}

// digest is the hex SHA-256 of a secret token, the only form in which tokens are stored.
func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// randomID returns prefix + n random lowercase base32 characters.
func randomID(prefix string, n int) string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return prefix + strings.ToLower(b32.EncodeToString(b))[:n]
}

func validAccountID(s string) bool {
	if len(s) != 31 || !strings.HasPrefix(s, "acct_") {
		return false
	}
	for _, r := range s[5:] {
		if !(r >= 'a' && r <= 'z' || r >= '2' && r <= '7') {
			return false
		}
	}
	return true
}

// NormalizeEmail lower-cases and trims an email; it returns "" when the value is not a plausible
// address (one '@', 3-254 characters, no spaces or control characters, a dot in the domain).
func NormalizeEmail(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 3 || len(s) > 254 || strings.Count(s, "@") != 1 {
		return ""
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || r == '<' || r == '>' || r == '"' || r == '\\' || r == ',' || r == ';' {
			return ""
		}
	}
	local, domain, _ := strings.Cut(s, "@")
	if local == "" || len(local) > 64 || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return ""
	}
	return s
}
