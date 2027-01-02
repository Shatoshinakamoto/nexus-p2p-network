package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/peeradvcap"
)

func TestPeerAdvCapRoutesAndHeaderFilter(t *testing.T) {
	globalPeerAdvCaps.mu.Lock()
	globalPeerAdvCaps.adverts = make(map[string]peeradvcap.PeerCapabilityAdvert)
	globalPeerAdvCaps.mu.Unlock()

	gw, _, tok, _ := newWaveN14TestGateway(t)

	post := func(path string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		gw.Handler().ServeHTTP(w, req)
		return w
	}

	// Register two peers: safe Q8_0 k=[1,4] and lossy Q4_0 k=[1].
	if w := post("/v1/p2p/peers/capabilities", `{"peer_id":"peer-safe","shared_prefix_gqa":true,"loop_k_pools":[1,4],"max_safe_kv_quant":"Q8_0","uses_lossy_kv_helper":false}`); w.Code != 200 {
		t.Fatalf("safe advert failed: %d %s", w.Code, w.Body.String())
	}
	if w := post("/v1/p2p/peers/capabilities", `{"peer_id":"peer-lossy","shared_prefix_gqa":false,"loop_k_pools":[1],"max_safe_kv_quant":"Q4_0","uses_lossy_kv_helper":true}`); w.Code != 200 {
		t.Fatalf("lossy advert failed: %d %s", w.Code, w.Body.String())
	}

	// Select for exact_quote_rag + requested_loop_k=4 returns only peer-safe.
	wSel := post("/v1/p2p/peers/capabilities/select", `{"requirement":{"workload":"exact_quote_rag","requested_loop_k":4}}`)
	if wSel.Code != 200 {
		t.Fatalf("select failed: %d %s", wSel.Code, wSel.Body.String())
	}
	var selOut struct {
		Selected []peeradvcap.PeerCapabilityAdvert `json:"selected"`
	}
	if err := json.Unmarshal(wSel.Body.Bytes(), &selOut); err != nil {
		t.Fatalf("decode select: %v", err)
	}
	if len(selOut.Selected) != 1 || selOut.Selected[0].PeerID != "peer-safe" {
		t.Fatalf("expected only peer-safe, got %+v", selOut.Selected)
	}

	// Header filter helper honours X-Nexus-Workload and X-Nexus-Loop-K.
	hr := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	hr.Header.Set("X-Nexus-Workload", "exact_quote_rag")
	hr.Header.Set("X-Nexus-Loop-K", "4")
	filtered := gw.filterNodesByAdvCap([]*Node{{Name: "peer-safe"}, {Name: "peer-lossy"}}, hr)
	if len(filtered) != 1 || filtered[0].Name != "peer-safe" {
		t.Fatalf("header filter expected peer-safe only, got %+v", filtered)
	}

	// UMFS looped check returns warnings and hard-refuses custom Python plugin (CWE-94).
	wWarn := post("/v1/p2p/models/umfs-looped-check", `{"unrolled_loop_passes":4,"maker_run_benchmark_only":true,"conditional_factual_precision_bps":8500,"closed_runtime_license":false,"custom_python_plugin_required":false,"weights_license":"Apache-2.0"}`)
	if wWarn.Code != 200 {
		t.Fatalf("umfs warn failed: %d %s", wWarn.Code, wWarn.Body.String())
	}
	var warnOut struct {
		Allowed  bool     `json:"allowed"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(wWarn.Body.Bytes(), &warnOut); err != nil || !warnOut.Allowed || len(warnOut.Warnings) == 0 {
		t.Fatalf("expected allowed with warnings, got %+v err=%v", warnOut, err)
	}
	wBad := post("/v1/p2p/models/umfs-looped-check", `{"unrolled_loop_passes":4,"maker_run_benchmark_only":false,"conditional_factual_precision_bps":9000,"closed_runtime_license":false,"custom_python_plugin_required":true,"weights_license":"MIT"}`)
	if wBad.Code != 400 {
		t.Fatalf("expected CWE-94 refusal 400, got %d %s", wBad.Code, wBad.Body.String())
	}
}
