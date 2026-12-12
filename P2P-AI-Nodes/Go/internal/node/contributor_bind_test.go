package node

// contributor_bind_test.go -- tests of ContributorAction (contributor_bind.go) against a small fake gateway: the
// token reaches only the gateway in the Authorization header, the proof verifies, a challenge for another gateway is
// refused, gateway refusals come back with status and message, peer ids are allow-listed, no key is created.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const contribTok = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1X3gifQ.c2lnbmF0dXJl"

func TestContributorAction(t *testing.T) {
	gwID := "gw-1"
	var bound map[string]any
	var auths []string
	var deleted string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/contributor/challenge":
			_ = json.NewEncoder(w).Encode(map[string]any{"challenge": "p2pcb1_" + strings.Repeat("A", 43), "gateway_id": gwID})
		case r.Method == "POST" && r.URL.Path == "/v1/contributor/nodes":
			_ = json.NewDecoder(r.Body).Decode(&bound)
			pub, _ := hex.DecodeString(bound["public_key_hex"].(string))
			sig, _ := hex.DecodeString(bound["signature_hex"].(string))
			if !ed25519.Verify(pub, ContributorBindBytes("gw-1", bound["challenge"].(string), bound["peer_id"].(string)), sig) {
				w.WriteHeader(400)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "bad proof", "code": "invalid_request"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"bound": true})
		case r.Method == "GET" && r.URL.Path == "/v1/contributor/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": []any{map[string]any{"peer_id": bound["peer_id"]}}})
		case r.Method == "GET" && r.URL.Path == "/v1/contributor/score":
			_ = json.NewEncoder(w).Encode(map[string]any{"score": 0.5})
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/contributor/nodes/"):
			deleted = strings.TrimPrefix(r.URL.Path, "/v1/contributor/nodes/")
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "a quarantined node cannot be unbound by its owner", "code": "conflict"}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	key := filepath.Join(dir, "node.key")
	cfg := Config{GatewayURL: srv.URL, GatewayID: "gw-1", IdentityKeyFile: key}
	ctx := context.Background()
	// No key yet: refused, and none is created.
	if _, err := ContributorAction(ctx, cfg, contribTok, "bind", ""); err == nil {
		t.Fatal("bind without a key file")
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("a key file was created")
	}
	id, err := LoadOrCreateIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ContributorAction(ctx, cfg, contribTok, "bind", "")
	if err != nil || out["ok"] != true || out["peer_id"] != id.PeerID || bound["peer_id"] != id.PeerID {
		t.Fatalf("bind: %v %v", out, err)
	}
	for _, a := range auths {
		if a != "Bearer "+contribTok {
			t.Fatalf("authorization header: %q", a)
		}
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), contribTok) {
		t.Fatal("the token is in the output")
	}
	st, err := ContributorAction(ctx, cfg, contribTok, "status", "")
	if err != nil || st["summary"].(map[string]any)["score"] != 0.5 {
		t.Fatalf("status: %v %v", st, err)
	}
	// Refusals carry the gateway's status and message.
	_, err = ContributorAction(ctx, cfg, contribTok, "unbind", "")
	var ce *ContributorError
	if !errors.As(err, &ce) || ce.Status != 409 || ce.Code != "conflict" || !strings.Contains(ce.Message, "quarantined") || deleted != id.PeerID {
		t.Fatalf("unbind refusal: %v", err)
	}
	for _, bad := range []string{"../admin", "ABCDEF", strings.Repeat("a", 41)} {
		if _, err := ContributorAction(ctx, cfg, contribTok, "unbind", bad); err == nil || errors.As(err, &ce) && ce.Status != 0 && deleted == bad {
			t.Fatalf("peer %q accepted", bad)
		}
	}
	if _, err := ContributorAction(ctx, cfg, contribTok, "delete-all", ""); err == nil {
		t.Fatal("unknown action accepted")
	}
	if _, err := ContributorAction(ctx, cfg, "bad token with spaces", "status", ""); err == nil {
		t.Fatal("bad token accepted")
	}
	// A challenge for another gateway id: refused before signing anything.
	gwID = "gw-evil"
	bound = nil
	if _, err := ContributorAction(ctx, cfg, contribTok, "bind", ""); err == nil || bound != nil {
		t.Fatalf("challenge for another gateway: %v", err)
	}
}

func TestReadContributorToken(t *testing.T) {
	if tok, err := ReadContributorToken(strings.NewReader(contribTok + "\n")); err != nil || tok != contribTok {
		t.Fatalf("good: %v", err)
	}
	for _, in := range []string{"", "short", strings.Repeat("a", 5000), "a b c d e f g h i j k l m n o p"} {
		if _, err := ReadContributorToken(strings.NewReader(in)); err == nil {
			t.Fatalf("accepted %q", in[:min(len(in), 20)])
		}
	}
}
