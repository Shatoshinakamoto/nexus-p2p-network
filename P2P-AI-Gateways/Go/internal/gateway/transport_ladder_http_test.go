package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/loopguard"
)

func TestMeshDiscoveryTransportLadderAdminOnlyAndFailedProbe(t *testing.T) {
	gw, adminTok, userTok, _ := newWaveN14TestGateway(t)

	// Non-admin refused (403).
	reqUser := httptest.NewRequest(http.MethodGet, "/v1/admin/mesh/discovery", nil)
	reqUser.Header.Set("Authorization", "Bearer "+userTok)
	wUser := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wUser, reqUser)
	if wUser.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d %s", wUser.Code, wUser.Body.String())
	}

	// Admin updates transport probes with a failed priority-1 transport.
	payload := []byte(`{"transport_probes":[{"Name":"quic","Priority":1,"Healthy":false,"LastError":"udp blocked"},{"Name":"webrtc","Priority":2,"Healthy":true,"LatencyMs":19}]}`)
	reqPost := httptest.NewRequest(http.MethodPost, "/v1/admin/mesh/discovery", bytes.NewReader(payload))
	reqPost.Header.Set("Authorization", "Bearer "+adminTok)
	reqPost.Header.Set("Content-Type", "application/json")
	wPost := httptest.NewRecorder()
	gw.Handler().ServeHTTP(wPost, reqPost)
	if wPost.Code != http.StatusOK {
		t.Fatalf("admin POST mesh discovery failed: %d %s", wPost.Code, wPost.Body.String())
	}

	var out struct {
		TransportLadder loopguard.LadderSummary `json:"transport_ladder"`
	}
	if err := json.Unmarshal(wPost.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode mesh discovery: %v", err)
	}
	if out.TransportLadder.ActiveTransport != "webrtc" || !out.TransportLadder.Degraded || out.TransportLadder.HealthyCount != 1 || out.TransportLadder.TotalCount != 2 {
		t.Fatalf("unexpected transport_ladder: %+v", out.TransportLadder)
	}
	if out.TransportLadder.Ordered[0].Name != "quic" || out.TransportLadder.Ordered[0].Healthy || out.TransportLadder.Ordered[0].LastError != "udp blocked" {
		t.Fatalf("failed transport not surfaced first: %+v", out.TransportLadder.Ordered)
	}
}
