package gateway

import "testing"

func TestValidateCad3DRemoteJob(t *testing.T) {
	// Happy path: SAM 3D Body with full consent, VRAM, and isolated sandbox.
	okSAM := Cad3DRemoteJobSpec{
		BackendID:           "sam-3d-body",
		RequestedFormats:    []string{"glb", "ply"},
		SandboxBackend:      "rootless_container",
		LicenseAccepted:     true,
		GPUConsentGranted:   true,
		ProviderFreeVRAMMiB: 12288,
	}
	if err := ValidateCad3DRemoteJob(okSAM); err != nil {
		t.Fatalf("expected valid SAM 3D Body job, got: %v", err)
	}

	// Happy path: CPU B-Rep CAD in bubblewrap.
	okCAD := Cad3DRemoteJobSpec{
		BackendID:          "build123d",
		RequestedFormats:   []string{"step", "dxf"},
		SandboxBackend:     "bubblewrap",
		HasGeneratedScript: true,
		ScriptBytes:        2048,
		MaxTriangles:       50_000,
	}
	if err := ValidateCad3DRemoteJob(okCAD); err != nil {
		t.Fatalf("expected valid build123d job, got: %v", err)
	}

	cases := []struct {
		name string
		spec Cad3DRemoteJobSpec
	}{
		{"unknown backend", Cad3DRemoteJobSpec{BackendID: "mystery", RequestedFormats: []string{"glb"}}},
		{"sam without license consent", func() Cad3DRemoteJobSpec { s := okSAM; s.LicenseAccepted = false; return s }()},
		{"sam without gpu consent", func() Cad3DRemoteJobSpec { s := okSAM; s.GPUConsentGranted = false; return s }()},
		{"sam low vram", func() Cad3DRemoteJobSpec { s := okSAM; s.ProviderFreeVRAMMiB = 4096; return s }()},
		{"hunyuan without region ack", Cad3DRemoteJobSpec{BackendID: "hunyuan3d", RequestedFormats: []string{"glb"}, SandboxBackend: "micro_vm", LicenseAccepted: true, GPUConsentGranted: true, ProviderFreeVRAMMiB: 16384}},
		{"host execution denied for generated script", func() Cad3DRemoteJobSpec { s := okCAD; s.SandboxBackend = "host"; return s }()},
		{"copyleft in-process denied", Cad3DRemoteJobSpec{BackendID: "openscad", RequestedFormats: []string{"stl"}, SandboxBackend: "bubblewrap", LinkInProcess: true}},
		{"oversized script", func() Cad3DRemoteJobSpec { s := okCAD; s.ScriptBytes = Cad3DMaxScriptBytes + 1; return s }()},
		{"unsupported format", func() Cad3DRemoteJobSpec { s := okSAM; s.RequestedFormats = []string{"step"}; return s }()},
		{"empty formats", func() Cad3DRemoteJobSpec { s := okCAD; s.RequestedFormats = nil; return s }()},
	}
	for _, tc := range cases {
		if err := ValidateCad3DRemoteJob(tc.spec); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}

	// Policy invariant: no backend permits silent weight bundling.
	for _, p := range cad3DBackendPolicies {
		if p.SilentBundleAllowed {
			t.Errorf("backend %s must not allow silent weight bundling", p.ID)
		}
	}
}
