// File: store.go — the account service's state: accounts, sessions (one per signed-in app install)
// and recent revocations, kept in one owner-only JSON file.
//
// Inputs: the state file (written only by this process) and values already validated by callers.
// Outputs: the state file, written atomically.
// Trust boundary: the data directory must be owner-only; the file is checked on load and a damaged
// or loosely permitted file stops start-up instead of silently dropping accounts (fail closed, CWE-636).
// Security controls:
//   - Files 0600 in a 0700 directory (an owner-only DACL on Windows, perms.go), written to a temporary file then renamed, so a crash never
//     leaves half a file (NIST SC-28, CWE-732, CWE-367).
//   - Refresh tokens are kept only as SHA-256 digests; a stolen file does not hand out sessions
//     (CWE-256, CWE-312). Passwords only as PBKDF2 hashes (password.go).
//   - Strict decode: unknown fields refused (CWE-20).
//
// Dependencies: Go standard library.
package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
)

// Account is one universal account.
type Account struct {
	ID           string `json:"id"`
	Email        string `json:"email"`
	Name         string `json:"name"`
	Hash         string `json:"hash"`
	Created      int64  `json:"created"`
	LastLogin    int64  `json:"last_login"`
	Disabled     bool   `json:"disabled"`
	TOTP         string `json:"totp,omitempty"`
	TOTPPending  string `json:"totp_pending,omitempty"`
	TOTPLastStep int64  `json:"totp_last_step,omitempty"`
	// MustChange is set on operator-created accounts until the person picks their own password.
	MustChange bool `json:"must_change,omitempty"`
	// Passkeys are the account's WebAuthn credentials (passkeys.go), at most maxPasskeys.
	Passkeys []*Passkey `json:"passkeys,omitempty"`
	// EmailVerified is when the person confirmed the address by a mailed link (email.go), 0 = not verified.
	EmailVerified int64 `json:"email_verified,omitempty"`
}

// Passkey is one registered WebAuthn credential. Only public data is stored: the private key never
// leaves the authenticator, so a stolen state file cannot sign anyone in with it.
type Passkey struct {
	ID        string `json:"id"`         // credential id, base64url without padding
	PublicKey string `json:"public_key"` // SubjectPublicKeyInfo DER, base64url
	Alg       int64  `json:"alg"`        // COSE algorithm: -7 ES256, -8 EdDSA, -257 RS256
	SignCount uint32 `json:"sign_count"`
	Synced    bool   `json:"synced"` // backup eligible (synced by a platform or password manager)
	Name      string `json:"name"`
	Created   int64  `json:"created"`
	LastUsed  int64  `json:"last_used"`
}

// Session is one signed-in app install (a "device" in the design): it holds one refresh token.
type Session struct {
	ID        string `json:"id"`
	AccountID string `json:"account_id"`
	Client    string `json:"client"`
	Device    string `json:"device"`
	Created   int64  `json:"created"`
	LastUsed  int64  `json:"last_used"`
	Expires   int64  `json:"expires"`
	Digest    string `json:"digest"`
	// Retired holds the digests of the last rotated-out refresh tokens (at most maxRetired), so a
	// replay of any of them is recognised as theft (RFC 9700 4.14.2).
	Retired []string `json:"retired,omitempty"`
	Scopes  []string `json:"scopes"`
}

// Revocation tells gateways (phase A2) to drop an account's sessions issued before At.
type Revocation struct {
	AccountID string `json:"account_id"`
	// SessionID, when set, revokes only that session's tokens (PRC-B-39); empty = the whole account.
	SessionID string `json:"session_id,omitempty"`
	At        int64  `json:"at"`
}

type state struct {
	Version     int          `json:"version"`
	Accounts    []*Account   `json:"accounts"`
	Sessions    []*Session   `json:"sessions"`
	Revocations []Revocation `json:"revocations"`
}

// Store is the in-memory state with its file. All methods are safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	path     string
	accounts map[string]*Account // by id
	byEmail  map[string]*Account
	sessions map[string]*Session // by id
	byDigest map[string]*Session // current and previous digests
	byCred   map[string]*Account // passkey credential id -> account
	revoked  []Revocation
}

// OpenStore loads (or creates) the state file in dir.
func OpenStore(dir string) (*Store, error) {
	if err := CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "accounts.json"), accounts: map[string]*Account{}, byEmail: map[string]*Account{},
		sessions: map[string]*Session{}, byDigest: map[string]*Session{}, byCred: map[string]*Account{}}
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// SECURITY: check the permissions of the opened file, not the path, to avoid a TOCTOU swap (CWE-367).
	if err := checkPrivateFile(f); err != nil {
		return nil, err
	}
	var st state
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", s.path, err)
	}
	if st.Version != 1 {
		return nil, fmt.Errorf("%s has unknown version %d", s.path, st.Version)
	}
	for _, a := range st.Accounts {
		if a == nil || !validAccountID(a.ID) || s.accounts[a.ID] != nil || s.byEmail[a.Email] != nil || NormalizeEmail(a.Email) != a.Email {
			return nil, fmt.Errorf("%s is damaged: bad or duplicate account", s.path)
		}
		s.accounts[a.ID] = a
		s.byEmail[a.Email] = a
		// SECURITY: every stored passkey must be well formed and unique; a damaged entry stops start-up
		// rather than leaving a credential that might verify the wrong way (fail closed, CWE-636).
		if len(a.Passkeys) > maxPasskeys {
			return nil, fmt.Errorf("%s is damaged: too many passkeys", s.path)
		}
		for _, pk := range a.Passkeys {
			if pk == nil || !validStoredPasskey(pk) || s.byCred[pk.ID] != nil {
				return nil, fmt.Errorf("%s is damaged: bad or duplicate passkey", s.path)
			}
			s.byCred[pk.ID] = a
		}
	}
	for _, x := range st.Sessions {
		if x == nil || s.accounts[x.AccountID] == nil || len(x.Digest) != 64 {
			return nil, fmt.Errorf("%s is damaged: bad session", s.path)
		}
		s.addSessionLocked(x)
	}
	s.revoked = st.Revocations
	return s, nil
}

// saveLocked writes the file atomically. The caller holds mu (or is the constructor).
func (s *Store) saveLocked() error {
	st := state{Version: 1, Accounts: []*Account{}, Sessions: []*Session{}, Revocations: s.revoked}
	for _, a := range s.accounts {
		st.Accounts = append(st.Accounts, a)
	}
	for _, x := range s.sessions {
		st.Sessions = append(st.Sessions, x)
	}
	sort.Slice(st.Accounts, func(i, j int) bool {
		return st.Accounts[i].Created < st.Accounts[j].Created || (st.Accounts[i].Created == st.Accounts[j].Created && st.Accounts[i].ID < st.Accounts[j].ID)
	})
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].ID < st.Sessions[j].ID })
	if st.Revocations == nil {
		st.Revocations = []Revocation{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", " ")
	if err := enc.Encode(st); err != nil {
		return err
	}
	return writeFileAtomic(s.path, buf.Bytes())
}

// writeFileAtomic writes data to path with mode 0600 through a temporary file and rename.
func writeFileAtomic(path string, data []byte) error {
	// SECURITY: the file is owner-only before any secret byte is written: 0600 on POSIX, and on Windows
	// it is created with a protected owner-only DACL in the same call (perms_windows.go), so there is no
	// moment when it carries the folder's inherited access (CWE-732, CWE-367).
	tmp, err := createPrivateTemp(filepath.Dir(path))
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replacefile.Rename(name, path)
}

func (s *Store) addSessionLocked(x *Session) {
	s.sessions[x.ID] = x
	s.byDigest[x.Digest] = x
	for _, d := range x.Retired {
		s.byDigest[d] = x
	}
}

const maxRetired = 16

func (s *Store) dropSessionLocked(x *Session) {
	delete(s.sessions, x.ID)
	delete(s.byDigest, x.Digest)
	for _, d := range x.Retired {
		delete(s.byDigest, d)
	}
}

// endSessionLocked ends one session and records a session revocation, so gateways refuse the tokens it was issued
// (PRC-B-39, CWE-613). Caller holds s.mu.
func (s *Store) endSessionLocked(x *Session, now time.Time) {
	s.dropSessionLocked(x)
	s.addRevocationLocked(Revocation{AccountID: x.AccountID, SessionID: x.ID, At: now.Unix()}, now)
}

// addRevocationLocked appends r and drops revocations older than a day. Caller holds s.mu.
func (s *Store) addRevocationLocked(r Revocation, now time.Time) {
	s.revoked = append(s.revoked, r)
	// Access tokens live 5 minutes; a day of revocations is plenty and keeps the list small.
	cut := now.Add(-24 * time.Hour).Unix()
	keep := s.revoked[:0]
	for _, r := range s.revoked {
		if r.At >= cut {
			keep = append(keep, r)
		}
	}
	// SECURITY: bounded (CWE-770): at most maxRevocations kept, the oldest go first (they cover expired tokens soonest).
	if len(keep) > maxRevocations {
		keep = keep[len(keep)-maxRevocations:]
	}
	s.revoked = keep
}

// maxRevocations bounds the revocation list kept for gateways.
const maxRevocations = 50000

// revokeAccountLocked ends every session of an account and records a revocation for gateways.
func (s *Store) revokeAccountLocked(id string, now time.Time) {
	for _, x := range s.sessions {
		if x.AccountID == id {
			s.dropSessionLocked(x)
		}
	}
	s.addRevocationLocked(Revocation{AccountID: id, At: now.Unix()}, now)
}

// Count returns the number of accounts.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.accounts)
}

// Revocations returns the revocations at or after since (Unix seconds).
func (s *Store) Revocations(since int64) []Revocation {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Revocation{}
	for _, r := range s.revoked {
		if r.At >= since {
			out = append(out, r)
		}
	}
	return out
}

// pruneLocked drops expired sessions.
func (s *Store) pruneLocked(now time.Time) bool {
	changed := false
	for _, x := range s.sessions {
		if x.Expires <= now.Unix() {
			s.dropSessionLocked(x)
			changed = true
		}
	}
	return changed
}
