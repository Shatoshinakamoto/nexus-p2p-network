package reach

// relaylist.go: the signed relay directory `relays.json` (plan row SHP-N4, docs/features/relay-directory.md,
// docs/files/relays-json.md; concept from Sheprd's public relays, Apache-2.0, ideas only, no code copied, credited in
// CREDITS.md).
//
// One file lists the relays a node listens on and a dialer tries: each relay's name, address and the SHA-256 of its
// public key (SPKI pin). The file is signed by a publisher; the person says which publisher counts by configuring its
// public key. There is no built-in publisher and no built-in list: a person who wants their own relays signs their own.
//
// Inputs / trust boundaries: the file is untrusted (it may come from anywhere); only the configured publisher key and
// the local "seen" file (relayseen.go) are trusted. Outputs: checked RelayEndpoints whose TLS is accepted by pin only.
//
// Security controls:
//   - CWE-347, CWE-345: Ed25519 over a domain-separated text (relayListPrefix) that is rebuilt from the parsed values,
//     so what is used is exactly what was signed, whatever the JSON spelling. The key is the configured one; the
//     "publisher" field only gives a clear error.
//   - CWE-294 (rollback, freeze): issued and expiry time, and a rising version checked against the highest one ever
//     seen for that publisher (relayseen.go).
//   - CWE-20: strict JSON (unknown fields and trailing data refused), allow-listed names, addresses, pins and ranges,
//     canonical spellings only, so the signed text is unambiguous; duplicate names and addresses refused (two relays
//     of one name could replay each other's registrations, CWE-294).
//   - CWE-295: every entry must carry a pin; an endpoint made from a list is never checked any other way (tunnel.go).
//   - CWE-918: addresses must be public, checked for literals here and for every resolved address right before the
//     connection (dialEndpoint), unless the person allows private ones.
//   - CWE-400, CWE-770: at most MaxRelayListBytes and MaxListedRelays.
//   - CWE-117, CWE-532: errors name the rule and the entry's position, never the file's text.
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/json).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// RelayListFormat is the only accepted "format" value.
	RelayListFormat = "p2p-ai-relay-list-v1"
	// MaxListedRelays is the most relays one list may hold: a node keeps one connection to each (CWE-770).
	MaxListedRelays = 16
	// MaxRelayListBytes bounds the file before it is parsed (CWE-400).
	MaxRelayListBytes = 16 << 10
	// MaxRelayListLife is the longest time between issued_at and expires_at.
	MaxRelayListLife = 366 * 24 * time.Hour
	// relayListPrefix separates this signature from every other one a key could make (CWE-347).
	relayListPrefix = "P2P-AI-RELAY-LIST-V1\n"
	// relayListSkew is how far ahead of this clock issued_at may be.
	relayListSkew = 10 * time.Minute
	// maxRelayListVersion keeps versions exact in every JSON reader (2^53-1).
	maxRelayListVersion = 1<<53 - 1
	// relayListPoll is how often a running agent looks at the file again.
	relayListPoll = 30 * time.Second
	// spkiPinPrefix marks a RelayEndpoint.Pin that is the SHA-256 of the public key instead of the certificate.
	spkiPinPrefix = "spki:"
)

// Relay list refusals that callers and tests tell apart.
var (
	ErrRelayListSignature = errors.New("reach: relay list is not signed by the configured publisher")
	ErrRelayListExpired   = errors.New("reach: relay list has expired")
	ErrRelayListRollback  = errors.New("reach: relay list is older than one already seen")
	ErrRelayListConflict  = errors.New("reach: relay list differs from another one seen with the same version")
)

// ListedRelay is one relay of a list.
type ListedRelay struct {
	// Name is the relay's own name (`p2preach relay --name`): a lower-case host name or an IP address. The relay names
	// itself so in its challenge, and registrations and dial proofs are signed for it.
	Name string `json:"name"`
	// Address is the host:port to connect to.
	Address string `json:"address"`
	// SPKI is the SHA-256 (64 lowercase hex) of the relay certificate's public key (SubjectPublicKeyInfo). It stays the
	// same when the certificate is renewed with the same key.
	SPKI string `json:"spki_sha256"`
}

// RelayList is the whole file. Times are Unix seconds.
type RelayList struct {
	Format    string        `json:"format"`
	Publisher string        `json:"publisher"` // base64 Ed25519 public key
	Version   int64         `json:"version"`
	IssuedAt  int64         `json:"issued_at"`
	ExpiresAt int64         `json:"expires_at"`
	Relays    []ListedRelay `json:"relays"`
	Sig       string        `json:"sig"` // base64 Ed25519 signature over signedText
}

// SPKIPin is the SHA-256 (64 lowercase hex) of a certificate's public key, the value a relay list carries.
func SPKIPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// signedText is the exact text the publisher signs. Every value was checked by check, so none holds a space or a
// newline and the text has one reading (CWE-20).
func (l *RelayList) signedText() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s%s\n%d\n%d\n%d\n%d\n", relayListPrefix, l.Publisher, l.Version, l.IssuedAt, l.ExpiresAt, len(l.Relays))
	for _, r := range l.Relays {
		b.WriteString(r.Name + " " + r.Address + " " + r.SPKI + "\n")
	}
	return []byte(b.String())
}

// digest identifies the list's content in the seen file.
func (l *RelayList) digest() string {
	sum := sha256.Sum256(l.signedText())
	return hex.EncodeToString(sum[:])
}

// Expires is the time after which the list is refused.
func (l *RelayList) Expires() time.Time { return time.Unix(l.ExpiresAt, 0) }

// ValidHostName checks a lower-case DNS host name (letters, digits, hyphens and dots, 1-253 characters, not a relay
// name), so a signed relay name has one spelling (CWE-20).
func ValidHostName(h string) bool {
	if h == "" || len(h) > 253 || strings.HasSuffix(h, ReachSuffix) {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// validListHost reports whether h is an IP address in its canonical text or a host name whose last label does not
// start with a digit, so "127.1" cannot pass as a name (CWE-20, CWE-918). ip is set for an address.
func validListHost(h string) (ip netip.Addr, ok bool) {
	if a, err := netip.ParseAddr(h); err == nil {
		return a, a.Zone() == "" && a.Unmap().String() == h
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	return ip, ValidHostName(h) && !(last[0] >= '0' && last[0] <= '9')
}

// check validates one entry.
func (r ListedRelay) check(allowPrivate bool) error {
	if _, ok := validListHost(r.Name); !ok {
		return errors.New("bad name (want a lower-case host name or an IP address)")
	}
	host, port, err := net.SplitHostPort(r.Address)
	if err != nil {
		return errors.New("bad address (want host:port)")
	}
	n, perr := strconv.Atoi(port)
	ip, ok := validListHost(host)
	if !ok || perr != nil || n < 1 || n > 65535 || net.JoinHostPort(host, strconv.Itoa(n)) != r.Address {
		return errors.New("bad address (want host:port)")
	}
	if ip.IsValid() && !AddrAllowed(ip, allowPrivate) {
		return errors.New("address is not public")
	}
	if !routeIDRe.MatchString(r.SPKI) { // the same shape: a full SHA-256 in lower-case hex
		return errors.New("bad spki_sha256 (want 64 lowercase hex characters)")
	}
	return nil
}

// check validates everything but the signature and the clock.
func (l *RelayList) check(allowPrivate bool) error {
	if l.Format != RelayListFormat {
		return errors.New("reach: not a relay list of a known format")
	}
	if _, ok := decodeKey(l.Publisher); !ok {
		return errors.New("reach: relay list has a bad publisher key")
	}
	if l.Version < 1 || l.Version > maxRelayListVersion {
		return errors.New("reach: relay list version out of range")
	}
	if l.IssuedAt < 1 || l.IssuedAt > maxRelayListVersion || l.ExpiresAt <= l.IssuedAt ||
		l.ExpiresAt-l.IssuedAt > int64(MaxRelayListLife/time.Second) {
		return errors.New("reach: relay list times out of range (at most 366 days between issued_at and expires_at)")
	}
	if len(l.Relays) < 1 || len(l.Relays) > MaxListedRelays {
		return fmt.Errorf("reach: relay list needs 1 to %d relays", MaxListedRelays)
	}
	names, addrs := map[string]bool{}, map[string]bool{}
	for i, r := range l.Relays {
		if err := r.check(allowPrivate); err != nil {
			return fmt.Errorf("reach: relay list entry %d: %w", i+1, err)
		}
		if names[r.Name] || addrs[r.Address] {
			return fmt.Errorf("reach: relay list entry %d repeats a name or address", i+1)
		}
		names[r.Name], addrs[r.Address] = true, true
	}
	return nil
}

// decodeStrict reads exactly one JSON value into v, refusing unknown fields and trailing data (CWE-20).
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("reach: relay list is not valid JSON of the known fields")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("reach: trailing data after the relay list")
	}
	return nil
}

// ParseRelayDraft reads the unsigned input of the signing command, {"relays":[...]}, with the same strict rules.
func ParseRelayDraft(data []byte) ([]ListedRelay, error) {
	if len(data) > MaxRelayListBytes {
		return nil, errors.New("reach: relay list too large")
	}
	var d struct {
		Relays []ListedRelay `json:"relays"`
	}
	if err := decodeStrict(data, &d); err != nil {
		return nil, err
	}
	return d.Relays, nil
}

// SignRelayList makes a signed list of relays with this version, valid from now for the given time. It returns the
// file's bytes. The result passes VerifyRelayList for key's public half, or an error is returned.
func SignRelayList(key ed25519.PrivateKey, relays []ListedRelay, version int64, now time.Time, valid time.Duration, allowPrivate bool) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("reach: signing needs an Ed25519 key")
	}
	l := &RelayList{Format: RelayListFormat, Publisher: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		Version: version, IssuedAt: now.Unix(), ExpiresAt: now.Add(valid).Unix(), Relays: relays}
	if err := l.check(allowPrivate); err != nil {
		return nil, err
	}
	l.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(key, l.signedText()))
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil || len(b)+1 > MaxRelayListBytes {
		return nil, errors.New("reach: relay list too large")
	}
	return append(b, '\n'), nil
}

// openRelayList parses data and checks everything but the clock.
//
// Security: the size is bounded before parsing; the signature is checked with the configured key, never with the one
// the file names (CWE-347).
func openRelayList(data []byte, publisher ed25519.PublicKey, allowPrivate bool) (*RelayList, error) {
	if len(publisher) != ed25519.PublicKeySize {
		return nil, errors.New("reach: a relay list needs the publisher's public key")
	}
	if len(data) > MaxRelayListBytes {
		return nil, errors.New("reach: relay list too large")
	}
	var l RelayList
	if err := decodeStrict(data, &l); err != nil {
		return nil, err
	}
	if err := l.check(allowPrivate); err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(l.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || l.Publisher != base64.StdEncoding.EncodeToString(publisher) ||
		!ed25519.Verify(publisher, l.signedText(), sig) {
		return nil, ErrRelayListSignature
	}
	return &l, nil
}

// VerifyRelayList checks data against the configured publisher key and the clock. It does not know older lists: the
// rollback check is checkSeen's.
func VerifyRelayList(data []byte, publisher ed25519.PublicKey, now time.Time, allowPrivate bool) (*RelayList, error) {
	l, err := openRelayList(data, publisher, allowPrivate)
	if err != nil {
		return nil, err
	}
	if l.IssuedAt > now.Add(relayListSkew).Unix() {
		return nil, errors.New("reach: relay list is issued in the future (check this computer's clock)")
	}
	if now.Unix() >= l.ExpiresAt {
		return nil, ErrRelayListExpired
	}
	return l, nil
}

// ParseOwnRelayList reads a publisher's own earlier list, which may have expired, to find the next version when signing.
// It must never decide which relays to use.
func ParseOwnRelayList(data []byte, publisher ed25519.PublicKey) (*RelayList, error) {
	return openRelayList(data, publisher, true)
}

// RelayBookConfig says where a relay list is and whose it must be.
type RelayBookConfig struct {
	Path      string            // the relays.json file
	Publisher ed25519.PublicKey // the only key whose lists count
	SeenPath  string            // the highest version seen, per publisher; default Path + ".seen"
	// Only keeps the relays of these names (a dialer whose target listens on some of the relays); empty = all.
	Only         []string
	AllowPrivate bool // relays on private or loopback addresses (LAN, tests)
	Logf         func(format string, args ...any)
}

// RelayBook is a relay list in use: it reads the file again every relayListPoll and keeps the last good list until that
// one expires, so a broken or older file changes nothing and an expired list stops being used. Safe for concurrent use.
type RelayBook struct {
	cfg RelayBookConfig
	now func() time.Time

	mu      sync.Mutex
	cur     *RelayList
	checked time.Time
	lastErr string
}

// NewRelayBook loads the list. A list that does not pass every check is an error here (fail closed at start).
func NewRelayBook(cfg RelayBookConfig) (*RelayBook, error) { return newRelayBook(cfg, time.Now) }

func newRelayBook(cfg RelayBookConfig, now func() time.Time) (*RelayBook, error) {
	if cfg.SeenPath == "" {
		cfg.SeenPath = cfg.Path + ".seen"
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	b := &RelayBook{cfg: cfg, now: now}
	if err := b.Refresh(); err != nil {
		return nil, err
	}
	for _, n := range cfg.Only {
		if !slices.ContainsFunc(b.cur.Relays, func(r ListedRelay) bool { return r.Name == n }) {
			return nil, errors.New("reach: a chosen relay name is not in the relay list")
		}
	}
	return b, nil
}

// Refresh reads the file now. On an error the list in use stays (until it expires) and the error is returned; the same
// error is logged once, not at every poll.
func (b *RelayBook) Refresh() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.refreshLocked()
}

func (b *RelayBook) refreshLocked() error {
	b.checked = b.now()
	l, err := b.load()
	if err != nil {
		if s := err.Error(); s != b.lastErr {
			b.lastErr = s
			b.cfg.Logf("reach relays kind=load outcome=failed err=%q", s)
		}
		return err
	}
	b.lastErr = ""
	if b.cur == nil || b.cur.Version != l.Version {
		b.cfg.Logf("reach relays kind=load outcome=ok version=%d relays=%d expires=%s", l.Version, len(l.Relays),
			l.Expires().UTC().Format(time.RFC3339))
	}
	b.cur = l
	return nil
}

// load reads, verifies and checks the file for rollback.
func (b *RelayBook) load() (*RelayList, error) {
	data, err := readBoundedFile(b.cfg.Path, MaxRelayListBytes, false)
	if err != nil {
		return nil, fmt.Errorf("reach: relay list: %w", err)
	}
	l, err := VerifyRelayList(data, b.cfg.Publisher, b.checked, b.cfg.AllowPrivate)
	if err != nil {
		return nil, err
	}
	// SECURITY: also against the list in memory, so deleting the seen file under a running agent does not allow an
	// older list (CWE-294).
	if b.cur != nil && l.Version < b.cur.Version {
		return nil, ErrRelayListRollback
	}
	if b.cur != nil && l.Version == b.cur.Version && l.digest() != b.cur.digest() {
		return nil, ErrRelayListConflict
	}
	if err := checkSeen(b.cfg.SeenPath, l, true); err != nil {
		return nil, err
	}
	return l, nil
}

// Relays returns the relays to use now, in list order. It returns ErrRelayListExpired once the last good list has run
// out (fail closed: there is no fallback to an unlisted or unpinned relay, CWE-636).
func (b *RelayBook) Relays() ([]RelayEndpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.now().Sub(b.checked); d < 0 || d >= relayListPoll {
		_ = b.refreshLocked() // logged there; the last good list stays
	}
	if b.now().Unix() >= b.cur.ExpiresAt {
		return nil, ErrRelayListExpired
	}
	var out []RelayEndpoint
	for _, r := range b.cur.Relays {
		if len(b.cfg.Only) == 0 || slices.Contains(b.cfg.Only, r.Name) {
			out = append(out, RelayEndpoint{Addr: r.Address, Name: r.Name, Pin: spkiPinPrefix + r.SPKI, PublicOnly: !b.cfg.AllowPrivate})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("reach: no chosen relay is in the relay list")
	}
	return out, nil
}
