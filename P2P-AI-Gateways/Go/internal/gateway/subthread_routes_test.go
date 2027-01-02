package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func newWaveN14TestGateway(t *testing.T) (*Gateway, string, string, string) {
	t.Helper()
	var keyBytes [24]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	adminKey := "adm-" + hex.EncodeToString(keyBytes[:])
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = adminKey
	cfg.AttachmentDir = filepath.Join(dir, "attachments")
	cfg.WorkspaceDir = filepath.Join(dir, "workspaces")
	cfg.StateFile = filepath.Join(dir, "state.json")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	gw := New(cfg)
	if err := gw.InitErr(); err != nil {
		t.Fatalf("init: %v", err)
	}
	t.Cleanup(gw.Close)
	_, tokA, err := gw.Keys.Create("tenant-a", "user", nil, nil)
	if err != nil {
		t.Fatalf("create key A: %v", err)
	}
	_, tokB, err := gw.Keys.Create("tenant-b", "user", nil, nil)
	if err != nil {
		t.Fatalf("create key B: %v", err)
	}
	return gw, adminKey, tokA, tokB
}

func TestSubthreadOrchRoutesOffByDefaultAndTenantIsolated(t *testing.T) {
	globalOrchBoards.mu.Lock()
	globalOrchBoards.boards = make(map[string]*SubthreadBoard)
	globalOrchBoards.mu.Unlock()

	gw, _, tokA, tokB := newWaveN14TestGateway(t)

	// Off by default -> 404 even for authenticated callers.
	t.Setenv(orchBoardEnvFlag, "")
	reqOff := httptest.NewRequest(http.MethodGet, "/v1/p2p/orchestrator/board/messages?parent_thread_id=t1", nil)
	reqOff.Header.Set("Authorization", "Bearer "+tokA)
	wOff := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wOff, reqOff)
	if wOff.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when flag off, got %d (%s)", wOff.Code, wOff.Body.String())
	}

	// Enable opt-in flag.
	t.Setenv(orchBoardEnvFlag, "on")

	// Unauth -> 401.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/v1/p2p/orchestrator/board/messages?parent_thread_id=t1", nil)
	wUnauth := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", wUnauth.Code)
	}

	// Tenant A posts a message.
	msgBody := []byte(`{"id":"m1","parent_thread_id":"t1","from_subthread":"sub-1","kind":"status","text":"ready"}`)
	reqPost := httptest.NewRequest(http.MethodPost, "/v1/p2p/orchestrator/board/messages", bytes.NewReader(msgBody))
	reqPost.Header.Set("Authorization", "Bearer "+tokA)
	reqPost.Header.Set("Content-Type", "application/json")
	wPost := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wPost, reqPost)
	if wPost.Code != http.StatusOK {
		t.Fatalf("post message failed: %d %s", wPost.Code, wPost.Body.String())
	}

	// Tenant A sees its message; tenant B sees an empty board.
	getMsg := func(tok string) []any {
		req := httptest.NewRequest(http.MethodGet, "/v1/p2p/orchestrator/board/messages?parent_thread_id=t1", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		gw.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("get messages failed: %d %s", w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		msgs, _ := out["messages"].([]any)
		return msgs
	}
	if got := len(getMsg(tokA)); got != 1 {
		t.Fatalf("tenant A expected 1 message, got %d", got)
	}
	if got := len(getMsg(tokB)); got != 0 {
		t.Fatalf("tenant B must not see tenant A messages, got %d", got)
	}

	// Reconcile endpoint detects overlap conflict.
	recBody := []byte(`{
		"results": [
			{"parent_thread_id":"t1","subthread_id":"s1","peer_id":"p1","status":"completed","diff_patch":"+++ b/shared.go\n"},
			{"parent_thread_id":"t1","subthread_id":"s2","peer_id":"p2","status":"completed","diff_patch":"+++ b/shared.go\n"}
		],
		"request": {"parent_thread_id":"t1","subthread_id":"s3","goal":"merge","capability_tier":"worker","peer_tier":"free"},
		"peers": [{"PeerID":"p1","Tier":"free","Reliability":0.95,"Healthy":true}]
	}`)
	reqRec := httptest.NewRequest(http.MethodPost, "/v1/p2p/orchestrator/board/reconcile", bytes.NewReader(recBody))
	reqRec.Header.Set("Authorization", "Bearer "+tokA)
	reqRec.Header.Set("Content-Type", "application/json")
	wRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wRec, reqRec)
	if wRec.Code != http.StatusOK {
		t.Fatalf("reconcile failed: %d %s", wRec.Code, wRec.Body.String())
	}
	var recOut struct {
		Report SubthreadSyncReport `json:"report"`
	}
	if err := json.Unmarshal(wRec.Body.Bytes(), &recOut); err != nil {
		t.Fatalf("decode reconcile: %v", err)
	}
	if recOut.Report.ReadyToMerge || len(recOut.Report.Conflicts) != 1 {
		t.Fatalf("expected 1 conflict and ready_to_merge=false, got %+v", recOut.Report)
	}

	// Deltas verify accepts signed trusted delta and refuses unsigned/foreign delta.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	payload := []byte("delta-bytes-round-1")
	sum := sha256.Sum256(payload)
	sig := ed25519.Sign(priv, payload)
	verBody, _ := json.Marshal(orchDeltaVerifyRequest{
		TrustedPeers: map[string]string{"peer-ok": hex.EncodeToString(pub)},
		Deltas: []orchDeltaEnvelope{
			{
				Delta: OrchestratorDelta{
					DeltaID:       "d-good",
					PeerID:        "peer-ok",
					BaseModel:     OrchestratorBaseModel,
					TrainingRound: 1,
					SampleCount:   10,
					RoutingGain:   0.15,
					DigestSHA256:  hex.EncodeToString(sum[:]),
					SignatureHex:  hex.EncodeToString(sig),
				},
				PayloadB64: base64.StdEncoding.EncodeToString(payload),
			},
			{
				Delta: OrchestratorDelta{
					DeltaID:       "d-unsigned",
					PeerID:        "peer-foreign",
					BaseModel:     OrchestratorBaseModel,
					TrainingRound: 1,
					SampleCount:   10,
					RoutingGain:   0.15,
					DigestSHA256:  hex.EncodeToString(sum[:]),
					SignatureHex:  "",
				},
				PayloadB64: base64.StdEncoding.EncodeToString(payload),
			},
		},
	})
	reqVer := httptest.NewRequest(http.MethodPost, "/v1/p2p/orchestrator/deltas/verify", bytes.NewReader(verBody))
	reqVer.Header.Set("Authorization", "Bearer "+tokA)
	reqVer.Header.Set("Content-Type", "application/json")
	wVer := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wVer, reqVer)
	if wVer.Code != http.StatusOK {
		t.Fatalf("deltas verify failed: %d %s", wVer.Code, wVer.Body.String())
	}
	var verOut struct {
		Accepted []OrchestratorDelta `json:"accepted"`
		Rejected []string            `json:"rejected"`
	}
	if err := json.Unmarshal(wVer.Body.Bytes(), &verOut); err != nil {
		t.Fatalf("decode deltas verify: %v", err)
	}
	if len(verOut.Accepted) != 1 || verOut.Accepted[0].DeltaID != "d-good" || len(verOut.Rejected) != 1 || verOut.Rejected[0] != "d-unsigned" {
		t.Fatalf("unexpected delta verdict: %+v", verOut)
	}
}
