package main

// revocations.go -- the revocation list of `p2phands serve` (embodiedscope.ParseRevocations; EMB-47): where it comes
// from, how it is kept fresh and what happens without it. A master gateway lists the scopes and requester keys that
// must no longer be accepted; `serve` refuses their tasks and stops a running one.
//
//	--revocations URL|FILE        https address of the list (.../v1/embodied/revocations) or an absolute file path
//	--revocations-key HEX[,HEX]   the master's Ed25519 public keys; only lists signed by one of them count
//	--revocations-max-age-s N     how old the newest list may be (60-86400, default 3600)
//
// Trust boundaries: the network or whoever writes the file. The signature and the pinned key decide, not the source.
//
// Security: with --revocations every task needs a list younger than the maximum age (fail closed, CWE-636, NIST AC-3);
// a list older than the one held is ignored, so an old answer cannot bring a revoked key back (CWE-294); bounded size
// and time, no redirects (CWE-400, CWE-918); https only, plain http needs --allow-http (INSECURE, DEV ONLY, CWE-319);
// messages carry fixed words, never the answer's text (CWE-117). Without --revocations there is no such check, and
// serve says so at start.
//
// Dependencies: Go standard library and embodiedscope.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

// revocationSource loads one signed list and keeps the newest one.
type revocationSource struct {
	from   string // https URL or absolute path
	isURL  bool
	keys   []string
	maxAge time.Duration
	client *http.Client
	now    func() time.Time
	held   atomic.Pointer[embodiedscope.Revocations] // read by the task's goroutines
}

// newRevocationSource checks the three flags. It returns nil, nil when from is empty (no revocation check).
// Errors: usageErr for a source, key or age that cannot be used, and for a key or no source given alone.
func newRevocationSource(from, keys string, maxAgeS int, allowHTTP bool) (*revocationSource, error) {
	if from == "" {
		if keys != "" {
			// SECURITY: the owner believes that revocations are checked; do not go on without them (NIST CM-6).
			return nil, usageErr{"--revocations-key needs --revocations"}
		}
		return nil, nil
	}
	if maxAgeS < 60 || maxAgeS > 86400 {
		return nil, usageErr{"--revocations-max-age-s must be from 60 to 86400"}
	}
	s := &revocationSource{from: from, keys: split(keys), maxAge: time.Duration(maxAgeS) * time.Second, now: time.Now}
	if len(s.keys) == 0 {
		return nil, usageErr{"--revocations needs --revocations-key: the public key of the master that signs the list"}
	}
	for _, k := range s.keys {
		if b, err := hex.DecodeString(k); err != nil || len(b) != ed25519.PublicKeySize {
			return nil, usageErr{"--revocations-key must be 64 hex characters per key"}
		}
	}
	if filepath.IsAbs(from) {
		return s, nil
	}
	u, err := url.Parse(from)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return nil, usageErr{"--revocations must be an https address or an absolute file path (http only with --allow-http, INSECURE, DEV ONLY)"}
	}
	s.isURL = true
	s.client = &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s, nil
}

// read returns the raw list, bounded.
func (s *revocationSource) read(ctx context.Context) ([]byte, error) {
	var r io.ReadCloser
	if s.isURL {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.from, nil)
		if err != nil {
			return nil, errors.New("bad address")
		}
		resp, err := s.client.Do(req)
		if err != nil {
			return nil, errors.New("the master did not answer")
		}
		r = resp.Body
		if resp.StatusCode != http.StatusOK {
			_ = r.Close()
			return nil, fmt.Errorf("the master answered %d", resp.StatusCode)
		}
	} else {
		f, err := os.Open(s.from)
		if err != nil {
			return nil, errors.New("the file cannot be read")
		}
		r = f
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, embodiedscope.MaxRevocationBytes+1))
	if err != nil {
		return nil, errors.New("the list could not be read to its end")
	}
	return b, nil // ParseRevocations refuses an over-long one
}

// load fetches the list once and keeps it when it is properly signed and not older than the one held.
func (s *revocationSource) load(ctx context.Context) error {
	b, err := s.read(ctx)
	if err != nil {
		return err
	}
	r, err := embodiedscope.ParseRevocations(b, s.keys, s.now())
	if err != nil {
		return fmt.Errorf("the list was refused: %w", err)
	}
	// SECURITY: never step back to an older list (replay, CWE-294).
	if old := s.held.Load(); old != nil && r.IssuedAt.Before(old.IssuedAt) {
		return errors.New("the list is older than the one held")
	}
	s.held.Store(r)
	if s.now().Sub(r.IssuedAt) > s.maxAge {
		return errors.New("the list is older than --revocations-max-age-s; tasks are refused until a newer one is there")
	}
	return nil
}

// keep loads the list again and again until ctx ends: twelve times per maximum age, so one failed try does no harm.
// A failure is printed; the list held stays in force and ages, and Admit refuses tasks once it is too old.
func (s *revocationSource) keep(ctx context.Context, warn func(string)) {
	t := time.NewTicker(max(s.maxAge/12, 5*time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.load(ctx); err != nil && ctx.Err() == nil {
				warn(strings.TrimSpace("revocation list: " + err.Error()))
			}
		}
	}
}
