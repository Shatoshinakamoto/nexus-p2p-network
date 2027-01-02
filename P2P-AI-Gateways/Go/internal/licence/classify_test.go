package licence

import (
	"slices"
	"strings"
	"testing"
)

func TestClassifyModelLicenseLayers_AllKnownIDs(t *testing.T) {
	texts := map[string]string{
		LicenceApache2:             "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/",
		LicenceMIT:                 "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy",
		LicenceBSD3Clause:          "Redistribution and use in source and binary forms, with or without modification... Neither the name of the copyright holder",
		LicenceCC0:                 "CC0 1.0 Universal\nStatement of Purpose",
		LicenceCCBY4:               "Attribution 4.0 International\nCreative Commons Corporation",
		LicenceCCBYSA4:             "Attribution-ShareAlike 4.0 International\nCreative Commons",
		LicenceCCBYNC4:             "Attribution-NonCommercial 4.0 International\nCreative Commons",
		LicenceCCBYNCS4:            "Attribution-NonCommercial-ShareAlike 4.0 International\nCreative Commons",
		LicenceCreativeMLOpenRAILM: "CreativeML Open RAIL-M\ndated August 22, 2022",
		LicenceOpenRAILPlus:        "BigCode OpenRAIL-M v1 / OpenRAIL++ License Agreement",
		LicenceLlama31:             "LLAMA 3.1 COMMUNITY LICENSE AGREEMENT\nMeta Platforms, Inc.",
		LicenceLlama32:             "LLAMA 3.2 COMMUNITY LICENSE AGREEMENT\nMeta Platforms, Inc.",
		LicenceLlama33:             "LLAMA 3.3 COMMUNITY LICENSE AGREEMENT\nMeta Platforms, Inc.",
		LicenceLlama4:              "LLAMA 4 COMMUNITY LICENSE AGREEMENT\nMeta Platforms, Inc.",
		LicenceQwen:                "QWEN LICENSE AGREEMENT\nQwen License Agreement effective date",
		LicenceQwenResearch:        "QWEN RESEARCH LICENSE AGREEMENT\nNon-commercial research use only",
		LicenceStabilityCommunity:  "STABILITY AI COMMUNITY LICENSE AGREEMENT\nStability AI Ltd.",
		LicenceDeepSeek:            "DEEPSEEK LICENSE AGREEMENT\nVersion 1.0",
		LicenceMistralResearch:     "MISTRAL AI RESEARCH LICENSE\nPersonal, scientific or academic research only",
		LicenceMNPL:                "MISTRAL AI NON-PRODUCTION LICENSE (MNPL-0.1)\nSection 3.2 No hosted service",
		LicenceLTX2:                "LTX-2 Community License Agreement\nLightricks Ltd.",
		LicenceLTX2x:               "LTX-2.x Community License Agreement\nThe code is under the Apache License Version 2.0",
		LicenceGemma:               "Gemma Terms of Use\nLast Modified: February 21, 2024",
		LicenceFLUXDevNC:           "FLUX.1 [dev] Non-Commercial License\nBlack Forest Labs",
		LicenceAGPL3:               "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\nGNU General Public License",
		LicenceGPL3:                "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007",
		LicenceLGPL3:               "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\nGNU General Public License",
	}

	known := KnownClassifiedIDs()
	if len(known) != 27 {
		t.Fatalf("expected 27 non-sentinel registry ids classified, got %d (%v)", len(known), known)
	}
	for _, id := range LicenceIds() {
		if id == LicenceUnknown {
			continue
		}
		if !slices.Contains(known, id) {
			t.Fatalf("registry id %q missing from classifier coverage", id)
		}
		txt, ok := texts[id]
		if !ok {
			t.Fatalf("missing test fixture for %q", id)
		}
		if got := ClassifyModelLicenseLayers(txt, nil); got != id {
			t.Errorf("full text for %s -> got %q", id, got)
		}
		if got := ClassifyModelLicenseLayers("", []string{SPDXOf(id)}); got != id {
			t.Errorf("short SPDX layer for %s (%q) -> got %q", id, SPDXOf(id), got)
		}
	}
}

func TestClassifyModelLicenseLayers_FailClosedCases(t *testing.T) {
	mit := "Permission is hereby granted, free of charge, to any person obtaining a copy"
	apache := "Apache License\nVersion 2.0, January 2004"

	cases := []struct {
		name     string
		license  string
		licenses []string
	}{
		{"empty", "", nil},
		{"whitespace", "  \n\t ", []string{"   "}},
		{"gpl2 unsupported", "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991", nil},
		{"proprietary text", "All rights reserved. Proprietary internal model.", nil},
		{"mixed single layer", mit + "\n\n" + apache, nil},
		{"conflicting layers", mit, []string{apache}},
		{"dual spdx expression fails closed", "MIT OR Apache-2.0", nil},
		{"spdx unknown", "NOASSERTION", nil},
		{"nul byte", "MIT\x00", nil},
		{"oversized layer", strings.Repeat("a", maxClassifyLayerBytes+1), nil},
		{"too many layers", "", make([]string, maxClassifyLayers+1)},
		{"spdx header conflict", "/* SPDX-License-Identifier: MIT OR GPL-3.0 */", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyModelLicenseLayers(tc.license, tc.licenses); got != LicenceUnknown {
				t.Fatalf("expected %q, got %q", LicenceUnknown, got)
			}
		})
	}
}

func TestClassifyModelLicenseLayers_DuplicatesSubsumptionAndSPDXHeader(t *testing.T) {
	// Duplicate identical layers deduplicate to one unambiguous id.
	apache := "Apache License\nVersion 2.0, January 2004"
	if got := ClassifyModelLicenseLayers(apache, []string{apache, "  "}); got != LicenceApache2 {
		t.Fatalf("duplicate layers: got %q, want %q", got, LicenceApache2)
	}
	// Gemma 4 uses Apache-2.0; Gemma 1-3 uses Gemma Terms of Use.
	if got := ClassifyModelLicenseLayers("Gemma Terms of Use\nSection 1.1(e)", nil); got != LicenceGemma {
		t.Fatalf("gemma 1-3: got %q", got)
	}
	if got := ClassifyModelLicenseLayers(apache, nil); got != LicenceApache2 {
		t.Fatalf("gemma 4 / apache: got %q", got)
	}
	// SPDX header in first 4 KiB resolves cleanly.
	if got := ClassifyModelLicenseLayers("# SPDX-License-Identifier: BSD-3-Clause\nCustom preamble", nil); got != LicenceBSD3Clause {
		t.Fatalf("spdx header: got %q", got)
	}
	// Subsumption: Qwen Research mentions Qwen License Agreement? Must prefer more specific research id.
	if got := ClassifyModelLicenseLayers("QWEN RESEARCH LICENSE AGREEMENT\nIncorporating Qwen License Agreement notice", nil); got != LicenceQwenResearch {
		t.Fatalf("qwen-research subsumption: got %q", got)
	}
	// Sorensen-Dice helper matches identical/near-identical text at >= 98 and separates different licenses.
	w1, b1 := DiceSimilarity(apache, "---\ntitle: Apache\n---\n"+apache)
	if w1 < DiceThreshold || b1 < DiceThreshold {
		t.Fatalf("identical Dice too low: word=%.2f bigram=%.2f", w1, b1)
	}
	w2, b2 := DiceSimilarity(apache, "MIT Permission is hereby granted, free of charge")
	if w2 >= DiceThreshold || b2 >= DiceThreshold {
		t.Fatalf("distinct Dice too high: word=%.2f bigram=%.2f", w2, b2)
	}
}
