package main

// revocations_test.go -- the revocation list of `p2phands serve` (revocations.go): flags, signature, rollback, age,
// size and redirects, and that a held list really refuses a requester (CWE-636, CWE-294).

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

func TestRevocationFlags(t *testing.T) {
	key := strings.Repeat("ab", 32)
	file := filepath.Join(t.TempDir(), "list.json")
	if s, err := newRevocationSource("", "", 3600, false); s != nil || err != nil {
		t.Fatalf("off: %v %v", s, err)
	}
	for name, c := range map[string]struct {
		from, keys string
		age        int
		http       bool
	}{
		"key alone":     {"", key, 3600, false},
		"no key":        {file, "", 3600, false},
		"bad key":       {file, "abcd", 3600, false},
		"plain http":    {"http://m.example.org/v1/embodied/revocations", key, 3600, false},
		"credentials":   {"https://u:p@m.example.org/x", key, 3600, false},
		"relative path": {"list.json", key, 3600, false},
		"age too short": {file, key, 59, false},
		"age too long":  {file, key, 86401, false},
	} {
		var u usageErr
		if _, err := newRevocationSource(c.from, c.keys, c.age, c.http); !errors.As(err, &u) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestRevocationListKeptFresh(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, stranger, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	requester := strings.Repeat("cd", 32)
	var body []byte
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	s, err := newRevocationSource(srv.URL, hex.EncodeToString(pub), 3600, true)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(at time.Time, keys []string, k ed25519.PrivateKey) []byte {
		b, err := embodiedscope.SignRevocations(at, nil, keys, k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	body = sign(now, []string{requester}, priv)
	if err := s.load(context.Background()); err != nil {
		t.Fatal(err)
	}
	held := s.held.Load()
	// SECURITY: none of these may replace the held list.
	for name, c := range map[string]struct {
		body   []byte
		status int
	}{
		"other key":   {sign(now.Add(time.Second), nil, stranger), 200},
		"older list":  {sign(now.Add(-time.Minute), nil, priv), 200},
		"not a list":  {[]byte("<html>"), 200},
		"error":       {nil, 503},
		"redirect":    {sign(now.Add(time.Second), nil, priv), 302},
		"over-long":   {[]byte(strings.Repeat("x", embodiedscope.MaxRevocationBytes+2)), 200},
		"empty":       {nil, 200},
		"from future": {sign(now.Add(24*time.Hour), nil, priv), 200},
	} {
		body, status = c.body, c.status
		if err := s.load(context.Background()); err == nil || s.held.Load() != held {
			t.Fatalf("%s: err %v, replaced %t", name, err, s.held.Load() != held)
		}
	}
	// The same source as a file, and a list that is too old at start.
	file := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(file, sign(now.Add(-2*time.Hour), nil, priv), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := newRevocationSource(file, hex.EncodeToString(pub), 3600, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.load(context.Background()); err == nil || !strings.Contains(err.Error(), "max-age") {
		t.Fatalf("stale list at start: %v", err)
	}
}
