package federation

import "testing"

func TestHTTPSIssuer(t *testing.T) {
	if !HTTPSIssuer("https://accounts.example.org") {
		t.Fatal("expected valid https issuer")
	}
	for _, bad := range []string{
		"http://accounts.example.org",
		"https://",
		"https://user@accounts.example.org",
		"https://accounts.example.org?a=1",
		"https://accounts.example.org#frag",
	} {
		if HTTPSIssuer(bad) {
			t.Fatalf("expected invalid issuer rejected: %q", bad)
		}
	}
}

func TestOperatorSeenReplayAndFullPrune(t *testing.T) {
	s := NewOperatorSeen(2)
	if replay, full := s.Claim("j1", 100, 10); replay || full {
		t.Fatalf("unexpected j1 result: %v %v", replay, full)
	}
	if replay, full := s.Claim("j1", 100, 10); !replay || full {
		t.Fatalf("expected replay for j1, got %v %v", replay, full)
	}
	if replay, full := s.Claim("j2", 200, 10); replay || full {
		t.Fatalf("unexpected j2 result: %v %v", replay, full)
	}
	if replay, full := s.Claim("j3", 300, 50); replay || !full {
		t.Fatalf("expected full before expiry, got %v %v", replay, full)
	}
	// At now=100, j1 expires and is pruned so j3 succeeds.
	if replay, full := s.Claim("j3", 300, 100); replay || full {
		t.Fatalf("expected j3 allowed after prune, got %v %v", replay, full)
	}
	if s.Len() != 2 {
		t.Fatalf("expected 2 entries, got %d", s.Len())
	}
}
