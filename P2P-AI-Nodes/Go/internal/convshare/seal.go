// Package convshare shows a conversation with an agent to a guest, read-only (SHP-N13).
//
//	seal.go     this file: the link, the keys and the sealed parts
//	carrier.go  the store that carries the parts: a gateway's settings-share relay
//	shares.go   this machine's list of what it shares, and how a share ends
//	send.go     making a share: a fixed copy, or a copy that grows
//	view.go     the guest's side
//
// Feature page: docs/features/session-sharing.md. Command: docs/commands/p2pnode-share.md.
package convshare

// seal.go -- the link, the keys and the sealed parts.
//
// Purpose: every guest has a link of their own with 32 random bytes in it. All else comes out of these bytes with HKDF:
// where the parts lie (id 0, 1, 2 ...) and the key of every part. A part is one envelope for the carrier:
//
//	"NXE" 'C' 1 | flag | with flag 1 in part 0: HPKE encapsulation (1120 bytes) | nonce 12 | AES-256-GCM ciphertext, tag
//
// "NXE" is what the relay asks for; 'C' stands where a settings envelope has its version, so neither is taken for the other.
// With flag 1 the share is also bound to the guest's own key: the keys need the link AND the private key (HPKE, RFC 9180,
// with ML-KEM-768 and X25519; only its exporter is used). The plaintext is JSON behind its length, filled up with zeros to
// one of nine sizes, so the carrier sees the size only roughly.
//
// Inputs / trust boundaries: envelopes come from the carrier and are untrusted until the tag fits. The header and the
// part's place are authenticated, so parts cannot be exchanged or moved. Outputs: envelopes and links.
//
// Security controls: CWE-311 / CWE-319 (end to end), CWE-327 (AES-256-GCM, HKDF-SHA-256 and HPKE of the Go standard
// library; no construction of its own), CWE-323 (one key per part, random nonce), CWE-330 (crypto/rand), CWE-345, CWE-354,
// CWE-770 (sizes), NIST SC-8, SC-13, SC-28; FIPS 203 with a guest key.
//
// Dependencies: Go standard library (crypto/aes, cipher, hkdf, hpke); internal/convo, internal/ownfile.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/convo"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
)

const (
	magic      = "NXEC\x01"
	keyPrefix  = "nxc1."   // the secret of a link
	cardPrefix = "nxg1."   // a guest's public key
	maxPlain   = 240 << 10 // JSON of one part, with its length
	encSize    = 1120      // ML-KEM-768 ciphertext and X25519 key
	hpkeInfo   = "p2p-ai conversation share v1"
	saltText   = "p2p-ai conversation share v1 root"
	// MaxParts bounds one share: 16 parts of a fixed copy, more of one that grows.
	MaxParts = 512
)

// A Part is the plaintext of one envelope.
type Part struct {
	N        int             `json:"n"`
	Title    string          `json:"title,omitempty"`   // part 0
	Made     int64           `json:"made,omitempty"`    // part 0, unix seconds
	Expires  int64           `json:"expires,omitempty"` // part 0, unix seconds
	Live     bool            `json:"live,omitempty"`    // part 0: more parts may come
	Parts    int             `json:"parts,omitempty"`   // part 0: how many there are at the start
	Messages []convo.Message `json:"messages,omitempty"`
	End      string          `json:"end,omitempty"` // the last part of a live share: EndStopped or EndRevoked
}

// Why a live share ended.
const (
	EndStopped = "stopped"
	EndRevoked = "revoked"
)

// ErrSealed is the answer to an envelope that does not open.
var ErrSealed = errors.New("this part does not open with the link: it was changed on the way, or the link or the guest key is another one")

// keys are the keys of one share. A share that is bound to a guest key has another content key than the link alone gives.
type keys struct {
	ids     []byte // place of the parts
	content []byte
	enc     []byte // HPKE encapsulation, nil when the share is not bound
	bound   bool
}

func expand(key []byte, info string, n int) []byte {
	out, err := hkdf.Expand(sha256.New, key, info, n)
	if err != nil { // only for a length HKDF cannot give; every length here is a constant
		panic("convshare: hkdf")
	}
	return out
}

func rootOf(secret []byte) []byte {
	root, err := hkdf.Extract(sha256.New, secret, []byte(saltText))
	if err != nil {
		panic("convshare: hkdf")
	}
	return root
}

// newKeys makes the keys for the link secret; guest is nil or the guest's public key.
func newKeys(secret []byte, guest hpke.PublicKey) (*keys, error) {
	root := rootOf(secret)
	k := &keys{ids: expand(root, "ids", 32), content: expand(root, "content", 32)}
	if guest == nil {
		return k, nil
	}
	enc, s, err := hpke.NewSender(guest, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte(hpkeInfo))
	if err != nil {
		return nil, errors.New("the guest key cannot be used")
	}
	shared, err := s.Export("content", 32)
	if err != nil {
		return nil, errors.New("the guest key cannot be used")
	}
	return k, k.bind(enc, shared)
}

// bind mixes the secret that only the guest key gives into the content key.
func (k *keys) bind(enc, shared []byte) error {
	mixed, err := hkdf.Extract(sha256.New, shared, k.content)
	if err != nil {
		return errors.New("the guest key cannot be used")
	}
	k.content, k.enc, k.bound = expand(mixed, "bound content", 32), enc, true
	return nil
}

// idOf is where part n lies at the carrier: 32 hex characters that say nothing without the link.
func idOf(ids []byte, n int) string {
	return hex.EncodeToString(expand(ids, "part "+strconv.Itoa(n), 16))
}

func (k *keys) aead(n int) (cipher.AEAD, error) {
	b, err := aes.NewCipher(expand(k.content, "part "+strconv.Itoa(n), 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// aad ties an envelope to its header and to its place.
func aad(header []byte, id string) []byte { return append(append([]byte{}, header...), id...) }

// seal makes the envelope of p.
func (k *keys) seal(p Part) ([]byte, error) {
	js, err := json.Marshal(p)
	if err != nil || len(js)+4 > maxPlain {
		return nil, errors.New("a part of the conversation is too large")
	}
	size := 1 << 10
	for size < len(js)+4 {
		size *= 2
	}
	plain := make([]byte, min(size, maxPlain))
	binary.BigEndian.PutUint32(plain, uint32(len(js))) // #nosec G115 -- at most maxPlain
	copy(plain[4:], js)
	header := []byte(magic)
	if k.bound {
		if header = append(header, 1); p.N == 0 {
			header = append(header, k.enc...)
		}
	} else {
		header = append(header, 0)
	}
	a, err := k.aead(p.N)
	if err != nil {
		return nil, err
	}
	return a.Seal(header, nil, plain, aad(header, idOf(k.ids, p.N))), nil
}

// needsGuestKey reports whether part 0 is bound to a guest key.
func needsGuestKey(env []byte) bool {
	return len(env) > len(magic)+1+encSize && string(env[:len(magic)]) == magic && env[len(magic)] == 1
}

// open reads the envelope of part n.
//
// Security: nothing of the content is looked at before the tag fits; then the JSON is still held to the rules, because
// the person who shares is not trusted with this terminal either (CWE-150).
func (k *keys) open(env []byte, n int) (*Part, error) {
	head := len(magic) + 1
	if len(env) < head || string(env[:len(magic)]) != magic || env[head-1] > 1 || (env[head-1] == 1) != k.bound {
		return nil, ErrSealed
	}
	if k.bound && n == 0 {
		head += encSize
	}
	a, err := k.aead(n)
	if err != nil || len(env) < head {
		return nil, ErrSealed
	}
	plain, err := a.Open(nil, nil, env[head:], aad(env[:head], idOf(k.ids, n)))
	if err != nil || len(plain) < 4 {
		return nil, ErrSealed
	}
	size := binary.BigEndian.Uint32(plain)
	if int64(size) > int64(len(plain)-4) { // both fit: size has 32 bits, plain holds at least 4 bytes
		return nil, ErrSealed
	}
	var p Part
	if ownfile.Strict(plain[4:4+size], &p) != nil || p.N != n || convo.Check(p.Messages) != nil || convo.PlainLine(p.Title, 120) != p.Title ||
		(p.End != "" && p.End != EndStopped && p.End != EndRevoked) || (n == 0 && (p.Parts < 1 || p.Parts > MaxParts || p.Expires < 1)) {
		return nil, errors.New("the part opens, but its content is not what this version expects")
	}
	return &p, nil
}

// Link is what a guest gets.
type Link struct {
	Carrier string // https://host[:port]
	Secret  []byte // 32 bytes
}

func newSecret() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (Go 1.24)
	return b
}

// Key is the secret as text.
func (l Link) Key() string { return keyPrefix + base64.RawURLEncoding.EncodeToString(l.Secret) }

// String is the whole link. The secret stands behind "#": a browser or a mail filter that follows the link does not send
// that part to the server.
func (l Link) String() string { return l.Carrier + "/#" + l.Key() }

// Address is the link without its secret, for a person who hands the key over another way.
func (l Link) Address() string { return l.Carrier + "/#" + strings.TrimSuffix(keyPrefix, ".") }

// ParseLink reads a link. key is the secret when it came another way, else "". needKey says that the link has none.
func ParseLink(text, key string) (l Link, needKey bool, err error) {
	bad := errors.New("this is no link to a shared conversation (https://host/#nxc1...)")
	base, frag, ok := strings.Cut(strings.TrimSpace(text), "#")
	if !ok || len(text) > 1024 {
		return l, false, bad
	}
	if l.Carrier, err = CarrierURL(base); err != nil {
		return l, false, err
	}
	if frag == strings.TrimSuffix(keyPrefix, ".") {
		if frag = strings.TrimSpace(key); frag == "" {
			return l, true, nil
		}
	}
	raw, ok := strings.CutPrefix(frag, keyPrefix)
	if l.Secret, err = base64.RawURLEncoding.Strict().DecodeString(raw); !ok || err != nil || len(l.Secret) != 32 {
		return l, false, bad
	}
	return l, false, nil
}

// CarrierURL holds the address of a carrier to its form and returns it without a slash at the end.
//
// Security: https, or http on this computer only: the request may carry an API key, and a token that ends a share (CWE-319).
func CarrierURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.Trim(u.Path, "/") != "" {
		return "", errors.New("the address of the gateway must be https://host[:port]")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()))) {
		return "", errors.New("the address of the gateway must start with https:// (http only on this computer)")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// NewGuestKey makes a key for a guest: the private half as text for a file of their own, and the card for the person who shares.
func NewGuestKey() (private, card string, err error) {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return "", "", errors.New("no key could be made")
	}
	b, err := k.Bytes()
	if err != nil {
		return "", "", errors.New("no key could be made")
	}
	return hex.EncodeToString(b), cardPrefix + base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func parseGuestKey(private string) (hpke.PrivateKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(private))
	if err == nil {
		if k, kerr := hpke.MLKEM768X25519().NewPrivateKey(b); kerr == nil {
			return k, nil
		}
	}
	return nil, errors.New("the file holds no guest key (p2pnode --share-op guest-key makes one)")
}

func parseCard(card string) (hpke.PublicKey, error) {
	raw, ok := strings.CutPrefix(strings.TrimSpace(card), cardPrefix)
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if ok && err == nil {
		if k, kerr := hpke.MLKEM768X25519().NewPublicKey(b); kerr == nil {
			return k, nil
		}
	}
	return nil, errors.New("this is no guest card (a text that starts with nxg1.)")
}

// CardMark is a short mark of a card that two people can compare on the phone.
func CardMark(card string) (string, error) {
	k, err := parseCard(card)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(k.Bytes())
	h := hex.EncodeToString(sum[:8])
	return h[:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:], nil
}
