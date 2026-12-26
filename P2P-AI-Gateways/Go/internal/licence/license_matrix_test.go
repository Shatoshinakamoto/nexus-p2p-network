package licence

// license_matrix_test.go -- ADR-056 P1: Go table test verifying every cell of
// docs/brainstorm/license-matrix.md (§2 presets x models and §3 multi-stage chains).
//
// In license-matrix.md §2, the preset checkboxes map cleanly onto Accepted.Licences
// (group checkboxes) + Requirement.SharedNetwork (L0 shared hosting rule):
//   - "commercial (default)" accepts permissive, copyleft, and open-weights-policy
//     licences (excluding non-commercial IDs with FlagNonCommercial).
//   - "GPL-3.0 strict-open" accepts only permissive and copyleft IDs.
//   - "Research, non-commercial" accepts all known IDs (L0 still blocks MNPL no-host).
//   - "training a model on outputs" additionally excludes FlagDistillDeriv (Gemma 1-3).
// Separately, Go's FlagCommercialOK subtest checks that community threshold licences
// (llama3.2/3.1, qwen, gemma) remain excluded when a project explicitly mandates FlagCommercialOK.

import (
	"reflect"
	"slices"
	"testing"
)

type matrixModelFact struct {
	model   string
	licence string
}

var matrixModels = []matrixModelFact{
	{"llama3.2:1b", LicenceLlama32},
	{"llama3.2:3b", LicenceLlama32},
	{"llama3.2-vision:11b", LicenceLlama32},
	{"llama3.1:8b", LicenceLlama31},
	{"qwen2.5:0.5b", LicenceApache2},
	{"qwen2.5:3b", LicenceQwenResearch},
	{"qwen2.5-coder:3b", LicenceQwenResearch},
	{"qwen2.5:7b", LicenceApache2},
	{"qwen2.5:14b", LicenceApache2},
	{"qwen2.5:32b", LicenceApache2},
	{"qwen2.5:72b", LicenceQwen},
	{"qwen3:30b", LicenceApache2},
	{"gemma3:12b", LicenceGemma},
	{"gemma4:31b", LicenceApache2},
	{"phi4:14b", LicenceMIT},
	{"mistral:7b", LicenceApache2},
	{"deepseek-coder-v2:16b", LicenceDeepSeek},
	{"starcoder2:15b", LicenceOpenRAILPlus},
	{"codestral:22b", LicenceMNPL},
	{"nomic-embed-text", LicenceApache2},
	{"jina-embeddings-v3", LicenceCCBYNC4},
}

func allLicencesExceptFlags(forbiddenFlags ...string) []string {
	var out []string
	for _, id := range LicenceIds() {
		if id == LicenceUnknown {
			continue
		}
		skip := false
		for _, f := range forbiddenFlags {
			if HasFlag(id, f) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, id)
		}
	}
	return out
}

func TestLicenseMatrixPresetsAndMultiStage(t *testing.T) {
	sharedReq := Requirement{SharedNetwork: true}

	// Mirrors license-matrix.md §2 group checkbox defaults: permissive + copyleft + open-weights-policy.
	defaultCommercialAcc := Accepted{Licences: allLicencesExceptFlags(FlagNonCommercial)}

	strictOpenAcc := Accepted{
		Licences: []string{
			LicenceApache2, LicenceMIT, LicenceBSD3Clause, LicenceCC0, LicenceCCBY4,
			LicenceAGPL3, LicenceGPL3, LicenceLGPL3,
		},
	}

	researchAcc := Accepted{Licences: allLicencesExceptFlags()}

	distillTrainingAcc := Accepted{Licences: allLicencesExceptFlags(FlagNonCommercial, FlagDistillDeriv)}

	cases := []struct {
		name        string
		req         Requirement
		acc         Accepted
		wantAllowed []string
	}{
		{
			name: "MIT commercial (default)",
			req:  sharedReq,
			acc:  defaultCommercialAcc,
			wantAllowed: []string{
				"llama3.2:1b", "llama3.2:3b", "llama3.2-vision:11b", "llama3.1:8b",
				"qwen2.5:0.5b", "qwen2.5:7b", "qwen2.5:14b", "qwen2.5:32b", "qwen2.5:72b",
				"qwen3:30b", "gemma3:12b", "gemma4:31b", "phi4:14b", "mistral:7b",
				"deepseek-coder-v2:16b", "starcoder2:15b", "nomic-embed-text",
			},
		},
		{
			name: "Apache-2.0 commercial",
			req:  sharedReq,
			acc:  defaultCommercialAcc,
			wantAllowed: []string{
				"llama3.2:1b", "llama3.2:3b", "llama3.2-vision:11b", "llama3.1:8b",
				"qwen2.5:0.5b", "qwen2.5:7b", "qwen2.5:14b", "qwen2.5:32b", "qwen2.5:72b",
				"qwen3:30b", "gemma3:12b", "gemma4:31b", "phi4:14b", "mistral:7b",
				"deepseek-coder-v2:16b", "starcoder2:15b", "nomic-embed-text",
			},
		},
		{
			name: "GPL-3.0 strict-open ticked",
			req:  sharedReq,
			acc:  strictOpenAcc,
			wantAllowed: []string{
				"qwen2.5:0.5b", "qwen2.5:7b", "qwen2.5:14b", "qwen2.5:32b",
				"qwen3:30b", "gemma4:31b", "phi4:14b", "mistral:7b", "nomic-embed-text",
			},
		},
		{
			name: "Research non-commercial",
			req:  sharedReq,
			acc:  researchAcc,
			wantAllowed: []string{
				"llama3.2:1b", "llama3.2:3b", "llama3.2-vision:11b", "llama3.1:8b",
				"qwen2.5:0.5b", "qwen2.5:3b", "qwen2.5-coder:3b",
				"qwen2.5:7b", "qwen2.5:14b", "qwen2.5:32b", "qwen2.5:72b",
				"qwen3:30b", "gemma3:12b", "gemma4:31b", "phi4:14b", "mistral:7b",
				"deepseek-coder-v2:16b", "starcoder2:15b", "nomic-embed-text", "jina-embeddings-v3",
			},
		},
		{
			name: "MIT training model on outputs (no distill-derivative)",
			req:  sharedReq,
			acc:  distillTrainingAcc,
			wantAllowed: []string{
				"llama3.2:1b", "llama3.2:3b", "llama3.2-vision:11b", "llama3.1:8b",
				"qwen2.5:0.5b", "qwen2.5:7b", "qwen2.5:14b", "qwen2.5:32b", "qwen2.5:72b",
				"qwen3:30b", "gemma4:31b", "phi4:14b", "mistral:7b",
				"deepseek-coder-v2:16b", "starcoder2:15b", "nomic-embed-text",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var allowed []string
			for _, m := range matrixModels {
				d := Evaluate(m.model, m.licence, tc.req, tc.acc)
				if d.Outcome == Routed {
					allowed = append(allowed, m.model)
				}
			}
			if !reflect.DeepEqual(allowed, tc.wantAllowed) {
				t.Fatalf("allowed=%v (%d), want=%v (%d)", allowed, len(allowed), tc.wantAllowed, len(tc.wantAllowed))
			}
		})
	}

	t.Run("Strict FlagCommercialOK excludes threshold community licences", func(t *testing.T) {
		strictCommReq := Requirement{Required: []string{FlagCommercialOK}, SharedNetwork: true}
		var allowed []string
		for _, m := range matrixModels {
			if d := Evaluate(m.model, m.licence, strictCommReq, researchAcc); d.Outcome == Routed {
				allowed = append(allowed, m.model)
			}
		}
		for _, thresholdModel := range []string{"llama3.2:1b", "llama3.1:8b", "qwen2.5:72b", "gemma3:12b"} {
			if slices.Contains(allowed, thresholdModel) {
				t.Fatalf("expected threshold community model %s excluded by FlagCommercialOK", thresholdModel)
			}
		}
	})

	t.Run("Section 3 multi-stage conjunctions under MIT commercial", func(t *testing.T) {
		factMap := map[string]string{}
		for _, m := range matrixModels {
			factMap[m.model] = m.licence
		}
		chains := []struct {
			stages []string
			wantOK bool
		}{
			{[]string{"qwen2.5:3b", "qwen2.5:7b"}, false},
			{[]string{"qwen2.5:0.5b", "qwen2.5:7b"}, true},
			{[]string{"llama3.2:1b", "llama3.1:8b"}, true},
			{[]string{"qwen2.5:7b", "jina-embeddings-v3"}, false},
			{[]string{"qwen2.5:7b", "nomic-embed-text"}, true},
		}
		for _, ch := range chains {
			var units []ManifestUnit
			for _, st := range ch.stages {
				units = append(units, ManifestUnit{ID: st, Declared: factMap[st], Scope: "stage", Source: "catalog"})
			}
			d, _ := EvaluateLaneOne(ch.stages[0], factMap[ch.stages[0]], "catalog", units, sharedReq, defaultCommercialAcc)
			if gotOK := d.Outcome == Routed; gotOK != ch.wantOK {
				t.Fatalf("chain %v: allowed=%v (%s), want %v", ch.stages, gotOK, d.Outcome, ch.wantOK)
			}
		}
	})
}
