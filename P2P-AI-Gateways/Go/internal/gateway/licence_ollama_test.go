package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
)

func ollamaShowServer(t *testing.T, modelName, licenseText string, licenses []string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Map{"models": []Map{{"name": modelName, "digest": "sha256:" + digA}}})
	})
	mux.HandleFunc("/api/show", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Map{"license": licenseText, "licenses": licenses})
	})
	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": "ok"}, "done": true})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestOllamaShowLicenceFallbackAndPrecedence(t *testing.T) {
	// 1. Static local Ollama /api/show with Apache-2.0 text fills declaredLicence and /v1/models p2p.licence.
	ol := ollamaShowServer(t, "m", "Apache License\nVersion 2.0, January 2004", nil)
	e := setup(t, func(c *Config) {
		c.OllamaURL = ol.URL
		c.LicenceFacts.SharedNetwork = true
		c.LicenceFacts.Receipts = true
	})
	e.gw.RefreshLocal()
	eq(t, e.gw.declaredLicence("m"), licence.LicenceApache2, "ollama /api/show fallback")

	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), Map{
		"model":    "m",
		"messages": []Map{{"role": "user", "content": "hi"}},
		"licence":  Map{"accepted": []string{"apache-2.0"}},
	})
	eq(t, r.status, 200, r.text)
	eq(t, r.h.Get("X-P2P-Model-License"), "Apache-2.0", "receipt from classified ollama layer")

	rm := e.call("GET", "/v1/models", e.userKey(-1), nil)
	eq(t, rm.status, 200, rm.text)
	data, _ := rm.json["data"].([]any)
	if len(data) != 1 || data[0].(map[string]any)["p2p"].(map[string]any)["licence"] != "apache-2.0" {
		t.Fatalf("/v1/models missing p2p.licence: %v", rm.json)
	}

	// 2. MNPL from Ollama /api/show triggers L0 shared-network block (403 licence_conflict).
	olMNPL := ollamaShowServer(t, "m", "MISTRAL AI NON-PRODUCTION LICENSE (MNPL-0.1)", nil)
	eMNPL := setup(t, func(c *Config) {
		c.OllamaURL = olMNPL.URL
		c.LicenceFacts.SharedNetwork = true
	})
	eMNPL.gw.RefreshLocal()
	r = eMNPL.call("POST", "/v1/chat/completions", eMNPL.userKey(-1), chat("hi", nil))
	eq(t, r.status, 403, r.text)
	if !strings.Contains(r.text, "licence_conflict") {
		t.Fatalf("expected licence_conflict, got %s", r.text)
	}

	// 3. Precedence: facts file overrides Ollama /api/show; catalogue overrides both.
	facts := writeFacts(t, `{"version":1,"models":{"m":{"licence":"cc-by-nc-4.0","source":"facts","verified":true}}}`)
	eFacts := setup(t, func(c *Config) {
		c.OllamaURL = ol.URL
		c.LicenceFacts.File = facts
	})
	eFacts.gw.RefreshLocal()
	eq(t, eFacts.gw.declaredLicence("m"), licence.LicenceCCBYNC4, "facts beats ollama")

	cat := writeCatalog(t, `{"version":1,"models":[{"name":"m","digest":"sha256:`+digA+`","licence":"mit"}]}`)
	eCat := setup(t, func(c *Config) {
		c.OllamaURL = ol.URL
		c.LicenceFacts.File = facts
		c.ModelCatalogFile = cat
	})
	eCat.gw.RefreshLocal()
	eq(t, eCat.gw.declaredLicence("m"), licence.LicenceMIT, "catalogue beats facts and ollama")
}

func TestNodeAdvertModelLicencesNarrowOnly(t *testing.T) {
	// Node A advertises mit on uncatalogued model "m": must NEVER widen unknown -> mit.
	e := setup(t, nil)
	reg := e.call("POST", "/v1/nodes/register", enroll, Map{
		"name":           "n-widen",
		"kind":           "gpu",
		"vram_gb":        24,
		"endpoint":       "http://127.0.0.1:19991",
		"models":         []string{"m"},
		"model_licences": Map{"m": "mit"},
	})
	eq(t, reg.status, 201, reg.text)
	r := e.call("POST", "/v1/chat/completions", e.userKey(-1), Map{
		"model":    "m",
		"messages": []Map{{"role": "user", "content": "hi"}},
		"licence":  Map{"accepted": []string{"mit"}},
	})
	if r.status == 200 {
		t.Fatalf("node advert widened unknown model to mit: %s", r.text)
	}

	// Operator facts declare apache-2.0; Node1 advertises cc-by-nc-4.0 (narrowing itself out), Node2 serves cleanly.
	facts := writeFacts(t, `{"version":1,"models":{"m":{"licence":"apache-2.0","source":"facts","verified":true}}}`)
	n2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Map{"message": Map{"role": "assistant", "content": "from-clean"}, "done": true})
	}))
	defer n2.Close()
	n1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("narrowed node n1 was called unexpectedly")
	}))
	defer n1.Close()

	e2 := setup(t, func(c *Config) {
		c.LicenceFacts.File = facts
		c.LicenceFacts.SharedNetwork = true
	})
	eq(t, e2.call("POST", "/v1/nodes/register", enroll, Map{
		"name": "n-restricted", "kind": "gpu", "vram_gb": 24, "endpoint": n1.URL, "models": []string{"m"},
		"model_licences": Map{"m": "cc-by-nc-4.0"},
	}).status, 201, "register restricted node")
	eq(t, e2.call("POST", "/v1/nodes/register", enroll, Map{
		"name": "n-clean", "kind": "gpu", "vram_gb": 24, "endpoint": n2.URL, "models": []string{"m"},
	}).status, 201, "register clean node")

	res := e2.call("POST", "/v1/chat/completions", e2.userKey(-1), Map{
		"model":    "m",
		"messages": []Map{{"role": "user", "content": "hi"}},
		"licence":  Map{"accepted": []string{"apache-2.0"}, "required": []string{"commercial-allowed"}},
	})
	eq(t, res.status, 200, res.text)
	if !strings.Contains(res.text, "from-clean") {
		t.Fatalf("expected clean node, got %s", res.text)
	}

	// Malformed model_licences is rejected with 400.
	bad := e2.call("POST", "/v1/nodes/register", enroll, Map{
		"name": "n-bad", "kind": "gpu", "vram_gb": 24, "endpoint": n2.URL, "models": []string{"m"},
		"model_licences": Map{"m": "totally-made-up"},
	})
	eq(t, bad.status, 400, bad.text)
}
