package licence

// classify.go -- bounded, linear-time model licence classifier for Ollama /api/show
// `license` / `licenses` layers (ADR-056 P4).
//
// Purpose: when the operator catalogue and model-licenses.json do not declare a model's
// licence, the gateway can inspect static local Ollama `/api/show` `license` / `licenses`
// text layers and map them to a registry id (or `unknown`). This sits STRICTLY BELOW
// the operator catalogue and model-licenses.json in the trust hierarchy, and NEVER maps
// unrecognised, conflicting, or multi-licence ambiguity to a permissive id.
//
// Inputs / trust boundaries:
//   - Raw licence blobs from local Ollama `/api/show` (`license`, `licenses[]`). Treated as
//     untrusted text (CWE-20, CWE-400).
// Security controls:
//   - CWE-400: layer count (maxClassifyLayers = 16), per-layer byte bound (256 KiB), total
//     byte bound (512 KiB), and NUL-byte rejection before scanning.
//   - CWE-1333: zero backtracking regular expressions; pure linear character scanning,
//     whitespace normalization, and substring phrase matching, matching scripts/license_policy.py
//     and P2P-AI-Web/TypeScript/src/lib/licence-detect.ts.
//   - Fail-closed: if any non-empty layer is oversized/binary/unrecognised, or if two
//     layers resolve to different licences, or if a single layer matches unrelated licence
//     families, ClassifyModelLicenseLayers returns LicenceUnknown ("unknown").
//
// Dependencies: Go standard library only.

import (
	"sort"
	"strings"
	"unicode"
)

const (
	maxClassifyLayers     = 16
	maxClassifyLayerBytes = 256 << 10
	maxClassifyTotalBytes = 512 << 10
	maxShortSPDXBytes     = 256
	spdxHeaderScanBytes   = 4096
	maxSPDXHeaderLen      = 128
	DiceThreshold         = 98.0
	DiceMargin            = 2.0
)

type classifyFingerprint struct {
	id      string
	phrases []string
}

// classifyFingerprints lists all 27 non-sentinel registry licences, most specific first.
// Phrases match normalised lower-case text with whitespace collapsed to single spaces.
var classifyFingerprints = []classifyFingerprint{
	{LicenceAGPL3, []string{"gnu affero general public license", "version 3"}},
	{LicenceLGPL3, []string{"gnu lesser general public license", "version 3"}},
	{LicenceGPL3, []string{"gnu general public license", "version 3"}},
	{LicenceApache2, []string{"apache license", "version 2.0"}},
	{LicenceMIT, []string{"permission is hereby granted, free of charge"}},
	{LicenceBSD3Clause, []string{"redistribution and use in source and binary forms", "neither the name of"}},
	{LicenceCC0, []string{"cc0 1.0 universal"}},
	{LicenceCCBYNCS4, []string{"attribution-noncommercial-sharealike 4.0"}},
	{LicenceCCBYNC4, []string{"attribution-noncommercial 4.0"}},
	{LicenceCCBYSA4, []string{"attribution-sharealike 4.0"}},
	{LicenceCCBY4, []string{"attribution 4.0 international"}},
	{LicenceOpenRAILPlus, []string{"openrail++"}},
	{LicenceCreativeMLOpenRAILM, []string{"creativeml open rail-m"}},
	{LicenceLlama32, []string{"llama 3.2 community license"}},
	{LicenceLlama31, []string{"llama 3.1 community license"}},
	{LicenceLlama33, []string{"llama 3.3 community license"}},
	{LicenceLlama4, []string{"llama 4 community license"}},
	{LicenceQwenResearch, []string{"qwen research license agreement"}},
	{LicenceQwen, []string{"qwen license agreement"}},
	{LicenceStabilityCommunity, []string{"stability ai community license agreement"}},
	{LicenceDeepSeek, []string{"deepseek license agreement"}},
	{LicenceMNPL, []string{"mistral ai non-production license"}},
	{LicenceMistralResearch, []string{"mistral ai research license"}},
	{LicenceLTX2, []string{"ltx-2 community license agreement"}},
	{LicenceLTX2x, []string{"ltx-2.x community license agreement"}},
	{LicenceGemma, []string{"gemma terms of use"}},
	{LicenceFLUXDevNC, []string{"flux.1 [dev] non-commercial license"}},
}

var classifySubsumes = map[string][]string{
	LicenceAGPL3:        {LicenceGPL3},
	LicenceLGPL3:        {LicenceGPL3},
	LicenceCCBYNCS4:     {LicenceCCBY4, LicenceCCBYSA4, LicenceCCBYNC4},
	LicenceCCBYNC4:      {LicenceCCBY4},
	LicenceCCBYSA4:      {LicenceCCBY4},
	LicenceQwenResearch: {LicenceQwen},
	LicenceMNPL:         {LicenceMistralResearch},
	// The LTX-2.x agreement names the Apache licence of the CODE; the weights are not under it.
	LicenceLTX2x: {LicenceApache2},
}

// ClassifyModelLicenseLayers resolves Ollama `/api/show` `license` (single string) and
// `licenses` (slice of layer strings) into a single registry id or LicenceUnknown.
//
// Duplicate identical layers deduplicate cleanly; any non-empty unrecognised, oversized,
// binary, or conflicting layer causes the whole classification to fail closed to "unknown".
func ClassifyModelLicenseLayers(licenseText string, licenses []string) string {
	if len(licenses) > maxClassifyLayers {
		return LicenceUnknown
	}
	rawLayers := make([]string, 0, 1+len(licenses))
	if licenseText != "" {
		rawLayers = append(rawLayers, licenseText)
	}
	rawLayers = append(rawLayers, licenses...)

	seenNorm := make(map[string]bool, len(rawLayers))
	resolvedID := ""
	totalBytes := 0
	for _, raw := range rawLayers {
		if len(raw) > maxClassifyLayerBytes {
			return LicenceUnknown
		}
		totalBytes += len(raw)
		if totalBytes > maxClassifyTotalBytes {
			return LicenceUnknown
		}
		if strings.IndexByte(raw, 0) >= 0 {
			return LicenceUnknown
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm := NormalizeLicenseText(raw)
		if norm == "" || seenNorm[norm] {
			continue
		}
		seenNorm[norm] = true

		id := classifySingleLayer(raw, norm)
		if id == LicenceUnknown || !IsKnownId(id) {
			return LicenceUnknown
		}
		if resolvedID == "" {
			resolvedID = id
		} else if resolvedID != id {
			// Conflicting licence layers fail closed instead of guessing one.
			return LicenceUnknown
		}
	}
	if resolvedID == "" {
		return LicenceUnknown
	}
	return resolvedID
}

func classifySingleLayer(raw, norm string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) <= maxShortSPDXBytes && !strings.ContainsAny(trimmed, "\r\n") {
		expr := ParseExpression(trimmed)
		if !expr.Unknown && len(expr.Licences) == 1 && !containsID(expr.Licences, LicenceUnknown) {
			return expr.Licences[0]
		}
	}
	if hdr := extractSPDXHeader(raw); hdr != "" {
		expr := ParseExpression(hdr)
		if !expr.Unknown && len(expr.Licences) == 1 && !containsID(expr.Licences, LicenceUnknown) {
			return expr.Licences[0]
		}
		return LicenceUnknown
	}
	return classifyNormalizedText(norm)
}

func classifyNormalizedText(norm string) string {
	hits := make([]string, 0, 2)
	for _, fp := range classifyFingerprints {
		allMatch := true
		for _, phrase := range fp.phrases {
			if !strings.Contains(norm, phrase) {
				allMatch = false
				break
			}
		}
		if allMatch {
			hits = append(hits, fp.id)
		}
	}
	if len(hits) == 0 {
		return LicenceUnknown
	}
	sub := make(map[string]bool, 4)
	for _, h := range hits {
		for _, child := range classifySubsumes[h] {
			sub[child] = true
		}
	}
	kept := make([]string, 0, len(hits))
	for _, h := range hits {
		if !sub[h] {
			kept = append(kept, h)
		}
	}
	if len(kept) == 1 {
		return kept[0]
	}
	return LicenceUnknown
}

// extractSPDXHeader reads an SPDX-License-Identifier tag within the first 4 KiB without regex backtracking.
func extractSPDXHeader(text string) string {
	head := text
	if len(head) > spdxHeaderScanBytes {
		head = head[:spdxHeaderScanBytes]
	}
	lower := strings.ToLower(head)
	const tag = "spdx-license-identifier:"
	idx := strings.Index(lower, tag)
	if idx < 0 {
		return ""
	}
	rest := head[idx+len(tag):]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	rest = strings.TrimSpace(rest)
	// Strip trailing block-comment terminators if present (e.g. "/* SPDX-License-Identifier: MIT */").
	rest = strings.TrimSpace(strings.TrimSuffix(rest, "*/"))
	if len(rest) == 0 || len(rest) > maxSPDXHeaderLen {
		return ""
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '+' || c == ' ' || c == '(' || c == ')'
		if !ok {
			return ""
		}
	}
	return rest
}

// NormalizeLicenseText strips YAML front matter (if present), normalizes smart quotes and apostrophes,
// lowercases text, and collapses whitespace runs to single ASCII spaces in linear time.
func NormalizeLicenseText(text string) string {
	if strings.HasPrefix(text, "---\n") || strings.HasPrefix(text, "---\r\n") {
		if end := strings.Index(text[4:], "\n---"); end >= 0 {
			text = text[4+end+4:]
		}
	}
	var b strings.Builder
	b.Grow(min(len(text), 4096))
	spacePending := false
	for _, r := range text {
		switch r {
		case '\u2018', '\u2019':
			r = '\''
		case '\u201c', '\u201d':
			r = '"'
		}
		if unicode.IsSpace(r) {
			if b.Len() > 0 {
				spacePending = true
			}
			continue
		}
		if spacePending {
			b.WriteByte(' ')
			spacePending = false
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

var templateStopWords = map[string]bool{
	"year": true, "fullname": true, "yyyy": true, "copyright": true, "c": true,
}

func tokenizeLicenseWords(text string) []string {
	norm := NormalizeLicenseText(text)
	words := make([]string, 0, 128)
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		w := cur.String()
		cur.Reset()
		if !templateStopWords[w] {
			words = append(words, w)
		}
	}
	for _, r := range norm {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '\'' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return words
}

// DiceSimilarity computes Sorensen-Dice word-set and ordered-bigram percentages [0..100],
// matching scripts/license_policy.py's licensee-style comparison.
func DiceSimilarity(aText, bText string) (wordDice, bigramDice float64) {
	wa, wb := tokenizeLicenseWords(aText), tokenizeLicenseWords(bText)
	wordDice = sliceSetDice(wa, wb)
	ba, bb := make([]string, 0, max(0, len(wa)-1)), make([]string, 0, max(0, len(wb)-1))
	for i := 0; i+1 < len(wa); i++ {
		ba = append(ba, wa[i]+" "+wa[i+1])
	}
	for i := 0; i+1 < len(wb); i++ {
		bb = append(bb, wb[i]+" "+wb[i+1])
	}
	bigramDice = sliceSetDice(ba, bb)
	return wordDice, bigramDice
}

func sliceSetDice(a, b []string) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	sa := make(map[string]struct{}, len(a))
	for _, x := range a {
		sa[x] = struct{}{}
	}
	sb := make(map[string]struct{}, len(b))
	for _, x := range b {
		sb[x] = struct{}{}
	}
	inter := 0
	for x := range sa {
		if _, ok := sb[x]; ok {
			inter++
		}
	}
	return 200.0 * float64(inter) / float64(len(sa)+len(sb))
}

// KnownClassifiedIDs returns the sorted list of registry ids covered by phrase classification.
func KnownClassifiedIDs() []string {
	out := make([]string, 0, len(classifyFingerprints))
	for _, fp := range classifyFingerprints {
		out = append(out, fp.id)
	}
	sort.Strings(out)
	return out
}
