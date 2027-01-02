package convshare

// view.go -- the guest's side: read the parts, check them, and hand them on in order.
//
// Inputs / trust boundaries: the link comes from the person who shares; the parts come from the carrier. Neither is
// trusted with this terminal: every text passes the rules of internal/convo. Outputs: parts, and why the reading ended.
// The guest's program sends requests for places only. It has no message to the person, the agent or the carrier.
//
// Security controls: CWE-150 / CWE-451 (text that can be shown as it is), CWE-345 (tag, place and number of every part),
// CWE-354 (a fixed copy of which parts are missing is an error, not a shorter text), CWE-400 (a pause between two looks,
// a limit of parts, the end at the expiry).
//
// Dependencies: Go standard library.

import (
	"context"
	"crypto/hpke"
	"errors"
	"strconv"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// Viewer reads one share.
type Viewer struct {
	Carrier *Carrier
	Link    Link
	Private string // the guest's own key as text, "" when there is none
	Now     func() time.Time
	Every   time.Duration    // between two looks for more, default 5 s
	Show    func(Part) error // called for every part in order
}

// ErrNeedKey says that the share is bound to a guest key and none was given.
var ErrNeedKey = errors.New("this share is made for a guest key: give the file of your key with --share-key")

// View reads the share to its end. It returns the word the share ended with: "" for a fixed copy, EndStopped, EndRevoked,
// or StateExpired.
func (v *Viewer) View(ctx context.Context) (string, error) {
	k, err := newKeys(v.Link.Secret, nil)
	if err != nil {
		return "", err
	}
	env, err := v.Carrier.get(ctx, idOf(k.ids, 0))
	if errors.Is(err, errGone) {
		return "", errors.New("there is nothing behind this link: it was ended, it expired, all its views are used up, or the gateway carries no shares")
	}
	if err != nil {
		return "", err
	}
	if needsGuestKey(env) {
		if v.Private == "" {
			return "", ErrNeedKey
		}
		priv, err := parseGuestKey(v.Private)
		if err != nil {
			return "", err
		}
		enc := env[len(magic)+1 : len(magic)+1+encSize]
		r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte(hpkeInfo))
		if err != nil {
			return "", ErrSealed
		}
		shared, err := r.Export("content", 32)
		if err != nil {
			return "", ErrSealed
		}
		if err := k.bind(enc, shared); err != nil {
			return "", err
		}
	}
	head, err := k.open(env, 0)
	if err != nil {
		return "", err
	}
	if err := v.Show(*head); err != nil {
		return "", err
	}
	every := v.Every
	if every <= 0 {
		every = 5 * time.Second
	}
	for n := 1; n < MaxParts; n++ {
		if n >= head.Parts && !head.Live {
			return "", nil
		}
		for {
			env, err = v.Carrier.get(ctx, idOf(k.ids, n))
			if err == nil || n < head.Parts {
				break
			}
			if v.Now().Unix() >= head.Expires {
				return StateExpired, nil
			}
			t := time.NewTimer(every)
			select {
			case <-ctx.Done():
				t.Stop()
				return "", nil
			case <-t.C:
			}
		}
		if err != nil {
			return "", errors.New("the conversation is not complete: part " + itoa(n+1) + " of " + itoa(head.Parts) + " is missing. " + err.Error())
		}
		p, err := k.open(env, n)
		if err != nil {
			return "", err
		}
		if err := v.Show(*p); err != nil {
			return "", err
		}
		if p.End != "" {
			return p.End, nil
		}
	}
	return "", nil
}
