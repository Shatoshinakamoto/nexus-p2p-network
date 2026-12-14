package registry

// catalog_test.go -- ADR-051 R-3 step 4 (PRC-F-28a): direct tests of the catalog leaf package (the fuller catalog
// suite still runs in package gateway through the forwarding aliases). Security controls checked: fail-closed load
// (CWE-636), digest pinning (CWE-494), allow-listed sources (CWE-829), bounded entries (CWE-770).

import (
	"strings"
	"testing"
)

const dig = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestParseAndPin(t *testing.T) {
	c, err := ParseModelCatalog([]byte(`{"version":1,"models":[{"name":"llama3.2:1b","digest":"` + dig + `","vram_gb":1.6}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := c.PinnedDigest("llama3.2:1b"); !ok || d != NormDigest(dig) {
		t.Fatalf("pin = %q %v", d, ok)
	}
	if _, ok := c.PinnedDigest("other:1b"); ok {
		t.Fatal("unlisted model must be refused")
	}
	var nilCat *ModelCatalog
	if d, ok := nilCat.PinnedDigest("x"); d != "" || !ok {
		t.Fatal("nil catalog pins nothing")
	}
	if len(c.Entries()) != 1 || len(c.Sources()) != 1 || c.VRAMGB("llama3.2:1b") != 1.6 {
		t.Fatalf("accessors: %v %v", c.Entries(), c.Sources())
	}
}

func TestParseRejects(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field": `{"version":1,"x":1,"models":[{"name":"a","digest":"` + dig + `"}]}`,
		"bad digest":    `{"version":1,"models":[{"name":"a","digest":"sha256:zz"}]}`,
		"bad source":    `{"version":1,"models":[{"name":"evil.example/a","digest":"` + dig + `"}]}`,
		"traversal":     `{"version":1,"models":[{"name":"a/../b","digest":"` + dig + `"}]}`,
		"trailing":      `{"version":1,"models":[{"name":"a","digest":"` + dig + `"}]} {}`,
		"bad umd":       `{"version":1,"models":[{"name":"a","digest":"` + dig + `","umd":{"params_b":-1}}]}`,
	} {
		if _, err := ParseModelCatalog([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var many strings.Builder
	many.WriteString(`{"version":1,"models":[`)
	for i := 0; i <= MaxCatalogModels; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`{"name":"m` + strings.Repeat("a", 3) + string(rune('a'+i%26)) + strings.Repeat("b", i/26) + `","digest":"` + dig + `"}`)
	}
	many.WriteString(`]}`)
	if _, err := ParseModelCatalog([]byte(many.String())); err == nil {
		t.Error("over-bound catalog accepted")
	}
}
