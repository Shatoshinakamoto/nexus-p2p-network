package domainpacks

import "testing"

func TestLlmsSheetsCoverAllCatalogPacks(t *testing.T) {
	cat := Catalog()
	sheets := LlmsSheets()
	if len(sheets) != len(cat) {
		t.Fatalf("expected %d llms.txt sheets, got %d", len(cat), len(sheets))
	}
	for _, p := range cat {
		s, ok := LookupLlmsSheet(p.ID)
		if !ok || s.LlmsTxt == "" || s.VersionPin == "" {
			t.Errorf("missing or empty llms.txt sheet for pack %q", p.ID)
		}
	}
}
