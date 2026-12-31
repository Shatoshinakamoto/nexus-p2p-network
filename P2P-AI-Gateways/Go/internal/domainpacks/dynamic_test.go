package domainpacks

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateCustomPackJSON(t *testing.T) {
	valid := []byte(`{
		"schema": "nexus.custom-domain-packs.v1",
		"packs": [{
			"id": "pack-robotics-ros2",
			"title": "Robotics & ROS2 Simulation",
			"default_enabled": false,
			"silent_download_allowed": false,
			"requires_draft_banner": true,
			"opt_in_mcp_ids": ["core-fs", "cad-3dcraft-rust"],
			"model_role_slots": ["coder", "vision"],
			"supported_hardware": ["nvidia-cuda", "cpu-low-ram"]
		}]
	}`)

	m, err := ValidateCustomPackJSON(valid)
	if err != nil {
		t.Fatalf("expected valid manifest, got %v", err)
	}
	if len(m.Packs) != 1 || m.Packs[0].ID != "pack-robotics-ros2" {
		t.Fatalf("unexpected parsed manifest: %+v", m)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"silent download rejected", strings.Replace(string(valid), `"silent_download_allowed": false`, `"silent_download_allowed": true`, 1)},
		{"default enabled rejected", strings.Replace(string(valid), `"default_enabled": false`, `"default_enabled": true`, 1)},
		{"builtin collision", strings.Replace(string(valid), "pack-robotics-ros2", "pack-polyglot-dev", 1)},
		{"unknown mcp", strings.Replace(string(valid), "cad-3dcraft-rust", "bad-mcp", 1)},
		{"unknown hardware", strings.Replace(string(valid), "nvidia-cuda", "quantum-gpu", 1)},
		{"oversize", strings.Repeat(" ", MaxCustomPackBytes+1)},
	}
	for _, tc := range cases {
		if _, err := ValidateCustomPackJSON([]byte(tc.raw)); !errors.Is(err, ErrInvalidCustomPack) {
			t.Errorf("%s: expected ErrInvalidCustomPack, got %v", tc.name, err)
		}
	}
}
