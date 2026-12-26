package workflowcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeStrictRejectsDuplicateJSONKeysAtEveryDepth(t *testing.T) {
	raw, err := json.Marshal(validJob())
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"duplicate top-level key":        strings.TrimSuffix(string(raw), "}") + `, "job_id":"job:attacker"}`,
		"escaped alias of top-level key": strings.TrimSuffix(string(raw), "}") + `, "job\u005fid":"job:attacker"}`,
		"duplicate nested metadata key":  strings.TrimSuffix(string(raw), "}") + `, "metadata":{"owner":"first","owner":"second"}}`,
	}
	for name, candidate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeStrict[Job]([]byte(candidate)); err == nil {
				t.Fatal("duplicate JSON object key was accepted")
			}
		})
	}
}
