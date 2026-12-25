package agent

import "testing"

func TestImproveQualityLeaf(t *testing.T) {
	a := TitleWords("Add rate limiting to the API")
	b := TitleWords("Rate limits on our API")
	c := TitleWords("Add unit tests for the parser")
	d := TitleWords("Add unit tests for the lexer")
	if !SimilarToAny(a, []map[string]bool{b}) {
		t.Fatalf("expected similar titles: %v vs %v", a, b)
	}
	if SimilarTitles(c, d) {
		t.Fatalf("expected distinct titles: %v vs %v", c, d)
	}
	if SimilarTitles(TitleWords("Fix"), TitleWords("Fix")) {
		t.Fatal("single-word titles must not match via Jaccard")
	}
}
