package gateway

import "testing"

func TestMarketplaceCatalogIsolationAndConsentGates(t *testing.T) {
	cat := ListMarketplaceCatalog()
	if len(cat) != 20 {
		t.Fatalf("expected 20 A-10 service primitives, got %d", len(cat))
	}
	// Mutating returned slice must not mutate catalog.
	cat[0].ID = "tampered"
	if ListMarketplaceCatalog()[0].ID == "tampered" {
		t.Fatal("catalog copy was not isolated")
	}

	// Isolated copyleft workers (ComfyUI / SearXNG) refuse non-isolated dispatch.
	for _, id := range []string{"node-graph-media-worker", "metasearch-adapter"} {
		if _, err := AuthorizeMarketplaceDispatch(id, false, true); err == nil {
			t.Fatalf("expected %s to refuse non-isolated execution", id)
		}
		if _, err := AuthorizeMarketplaceDispatch(id, true, true); err != nil {
			t.Fatalf("expected %s isolated execution allowed, got %v", id, err)
		}
	}

	// Avatar/dubbing refuses without explicit consent gate (UNX-ETH-02).
	if _, err := AuthorizeMarketplaceDispatch("avatar-dubbing-worker", true, false); err == nil {
		t.Fatal("expected avatar-dubbing-worker to refuse missing consent")
	}
	if _, err := AuthorizeMarketplaceDispatch("avatar-dubbing-worker", true, true); err != nil {
		t.Fatalf("expected avatar-dubbing-worker allowed with consent, got %v", err)
	}

	// Unknown service fails closed.
	if _, err := AuthorizeMarketplaceDispatch("proprietary-unlisted", true, true); err == nil {
		t.Fatal("expected unknown service refusal")
	}
}
