package peerhost

// bucket_link.go -- signed links: one file, one action, until a time, without a key (DSV-06).
//
// Purpose: an app gives a visitor's browser a link to load or send one file directly. The link carries everything it allows,
// encrypted and authenticated, so nothing has to be stored for it and nobody can read or change it.
//
// Inputs / trust boundaries: a token from the open internet, UNTRUSTED until it was opened.
//
// Security controls: AES-256-GCM with a key derived for links only and a random nonce (CWE-345, NIST SC-13), end time (CWE-613),
// a count per bucket that ends all its links (NIST AC-12), the id of the API key that made the link, so that the gateway can
// refuse links of a deleted key (CWE-613), and one file and one action per link (NIST AC-6).
//
// Dependencies: Go standard library.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const (
	linkAAD      = "NEXUS-BUCKET-LINK-v1\x00"
	maxLinkToken = 4096

	// MaxLinkSeconds is the longest life of a link: 7 days.
	MaxLinkSeconds = 7 * daySeconds
)

// ErrLink is the one answer for every link that does not work (CWE-204).
var ErrLink = &BucketError{403, "link_not_valid", "this link is wrong or has ended"}

// ErrEnded is for a file whose permission ended while it was sent.
var ErrEnded = &BucketError{403, "permission_ended", "the key or the link that allowed this upload has ended"}

// Link is what a signed link allows.
type Link struct {
	Bucket   string `json:"b"`
	Name     string `json:"n"`
	Put      bool   `json:"p,omitempty"` // send the file; else load it
	Until    int64  `json:"u"`
	By       string `json:"k"`           // id of the API key that made it
	Count    int64  `json:"c"`           // Bucket.Links at that time
	Max      int64  `json:"m,omitempty"` // most bytes to send
	Replace  bool   `json:"r,omitempty"` // a file with this name may be replaced
	Download bool   `json:"d,omitempty"` // save as a file instead of showing it

	ID string `json:"-"` // names the link, without giving it away; set by OpenLink
}

// MakeLink returns the token of l, for a bucket that is there.
func (b *Buckets) MakeLink(l Link) (string, error) {
	now := b.h.now().Unix()
	if l.Until <= now || l.Until > now+MaxLinkSeconds {
		return "", &BucketError{400, "bad_link_time", "a link lasts 1 second to 7 days"}
	}
	if CheckPath(l.Name) != nil {
		return "", ErrFileName
	}
	m, err := b.ByID(l.Bucket)
	if err != nil {
		return "", err
	}
	l.Count = m.Links
	plain, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	g, err := newGCM(b.h.secret.derive(nil, "bucket-links"))
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("random_failed")
	}
	return base64.RawURLEncoding.EncodeToString(g.Seal(nonce, nonce, plain, []byte(linkAAD))), nil
}

// OpenLink returns what a token allows now. The caller still checks that the key Link.By is there.
func (b *Buckets) OpenLink(token string) (Link, error) {
	var l Link
	if len(token) > maxLinkToken {
		return l, ErrLink
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return l, ErrLink
	}
	g, err := newGCM(b.h.secret.derive(nil, "bucket-links"))
	if err != nil {
		return l, err
	}
	if len(raw) < g.NonceSize() {
		return l, ErrLink
	}
	plain, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], []byte(linkAAD))
	if err != nil || strictJSON(plain, &l) != nil || l.Until <= b.h.now().Unix() {
		return Link{}, ErrLink
	}
	if m, err := b.ByID(l.Bucket); err != nil || m.Links != l.Count {
		return Link{}, ErrLink
	}
	l.ID = tokenID(token) // one text for each link: the decoding above is strict
	return l, nil
}
