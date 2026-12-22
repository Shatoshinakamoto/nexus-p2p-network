// embodiedhands_test.go — unit tests of the remote-hands provider helper (embodiedhands.go). The end-to-end test
// against the real gateway lives in P2P-AI-Gateways/Go/internal/gateway/embodied_hands_e2e_test.go.
//
// Covers: plain-http gateways refused unless AllowHTTP is set (NIST SC-8); an advert whose node key differs from the
// policy refused before any network call; error words fixed so executor text never leaves the machine (CWE-209);
// a done report refused for a reused receipt is closed as stopped without the digest (ENW-27, CWE-294).
package embodiedhands

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

func TestHTTPRefusedAndNodeMatch(t *testing.T) {
	node := "aa"
	for i := 0; i < 31; i++ {
		node += "aa"
	}
	p := &Provider{Gateway: "http://127.0.0.1:1", Advert: Advert{NodeKey: node}, Policy: embodiedscope.Policy{Node: node}}
	if err := p.Register(context.Background()); err == nil || err.Error() != "gateway must be an https URL" {
		t.Fatalf("http gateway must be refused, got %v", err)
	}
	p.Policy.Node = "bb"
	if err := p.Register(context.Background()); err == nil {
		t.Fatal("advert/policy node mismatch must be refused")
	}
	if _, err := p.PollOnce(context.Background(), 0); err == nil {
		t.Fatal("poll before register must fail")
	}
}

func TestWordsAreFixed(t *testing.T) {
	if w := word(errors.New(`C:\Users\someone\secret.txt: access denied`)); w != "executor_error" {
		t.Fatalf("free text must map to executor_error, got %q", w)
	}
	if w := word(embodiedscope.ErrIrreversible); w != "irreversible_refused" {
		t.Fatalf("got %q", w)
	}
	if w := word(ErrGateway); w != "gateway_unreachable" {
		t.Fatalf("got %q", w)
	}
}

// TestReportReceiptReused: when the gateway answers 409 to a done report that named a receipt digest, the provider
// closes the task as stopped / receipt_reused and does not send the digest again. Reports without a digest and
// reports that are not "done" get no second report.
func TestReportReceiptReused(t *testing.T) {
	var mu sync.Mutex // the handler runs on the server's goroutine
	var got []map[string]any
	answer := http.StatusConflict
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		m := map[string]any{}
		_ = json.Unmarshal(raw, &m)
		m["_path"] = r.URL.Path
		mu.Lock()
		got = append(got, m)
		code := http.StatusOK
		if len(got) == 1 {
			code = answer // only the first report of a case is refused
		}
		mu.Unlock()
		w.WriteHeader(code)
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	calls := func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), got...)
	}
	// SECURITY-WARNING: AllowHTTP is for this loopback test server only (INSECURE - DEV ONLY).
	p := &Provider{Gateway: srv.URL, Key: "test", AllowHTTP: true, id: "hp_0000000000000001"}
	digest := strings.Repeat("ab", 32)

	p.reportR(context.Background(), "ht_0000000000000001", "done", "", digest, 3, nil)
	if len(calls()) != 2 {
		t.Fatalf("a refused done report with a digest needs exactly one closing report, got %d calls", len(calls()))
	}
	second := calls()[1]
	if second["status"] != "stopped" || second["error"] != "receipt_reused" || second["steps"] != float64(3) ||
		second["receipt_digest"] != nil || second["_path"] != "/v1/embodied/hands/hp_0000000000000001/tasks/ht_0000000000000001" {
		t.Fatalf("closing report: %v", second)
	}

	// No digest, another status, or an accepted report: one call only.
	for name, c := range map[string]struct {
		status, digest string
		answer         int
	}{
		"done without a receipt": {"done", "", http.StatusConflict},
		"failed with a receipt":  {"failed", digest, http.StatusConflict},
		"accepted":               {"done", digest, http.StatusOK},
		"another refusal":        {"done", digest, http.StatusBadRequest},
	} {
		mu.Lock()
		got, answer = nil, c.answer
		mu.Unlock()
		p.reportR(context.Background(), "ht_0000000000000002", c.status, "", c.digest, 1, nil)
		if n := len(calls()); n != 1 {
			t.Fatalf("%s: %d calls, want 1", name, n)
		}
	}
}
