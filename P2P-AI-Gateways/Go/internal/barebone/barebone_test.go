package barebone

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func testSHA(ch string) string {
	return strings.Repeat(ch, 64)
}

func validRequest() Request {
	pin := testSHA("a")
	return Request{
		Version:       ContractVersion,
		Backend:       BackendCodexElevated,
		Origin:        OriginModel,
		Command:       `C:\sandbox\tool.exe`,
		Args:          []string{"--check"},
		Env:           map[string]string{"APP_MODE": "sandbox"},
		WritableRoots: []string{`C:\work\repo`},
		ReadRoots:     []string{`C:\work\readonly`},
		DenyRead:      []string{`C:\Users\alice\.ssh`},
		Network:       false,
		NetworkMode:   NetworkModeNone,
		Installer: InstallerSpec{
			Name:           "p2p-winbox-codex",
			Version:        "0.172.0",
			SourceURL:      "https://releases.example.invalid/winbox-codex.zip",
			SHA256:         pin,
			ExpectedSHA256: pin,
		},
		Resources: ResourceCaps{
			CPUCores:    2,
			RAMMiB:      1024,
			DiskMiB:     2048,
			WallSeconds: 120,
			OutputBytes: 1024 * 1024,
		},
	}
}

func containsReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}

func TestValidateRequestAllowedAndStrictJSON(t *testing.T) {
	req := validRequest()
	dec, err := ValidateRequest(req, DefaultPolicy())
	if err != nil {
		t.Fatalf("ValidateRequest: %v", err)
	}
	if !dec.Allowed || dec.Code != CodeOK || dec.Confinement != BackendCodexElevated {
		t.Fatalf("unexpected decision: %+v", dec)
	}

	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	dec, err = DecodeAndValidateRequest(raw, DefaultPolicy())
	if err != nil || !dec.Allowed {
		t.Fatalf("DecodeAndValidateRequest: dec=%+v err=%v", dec, err)
	}

	// Unknown JSON field must fail closed.
	unknown := strings.Replace(string(raw), `"version":1`, `"version":1,"extra":true`, 1)
	if _, err := DecodeAndValidateRequest([]byte(unknown), DefaultPolicy()); !errors.Is(err, ErrMalformedRequest) {
		t.Fatalf("expected ErrMalformedRequest for unknown field, got %v", err)
	}

	// Trailing token must fail closed.
	if _, err := DecodeAndValidateRequest(append(raw, []byte(" {}")...), DefaultPolicy()); !errors.Is(err, ErrMalformedRequest) {
		t.Fatalf("expected ErrMalformedRequest for trailing token, got %v", err)
	}
}

func TestNetworkInstallerAndCapsEnforcement(t *testing.T) {
	policy := DefaultPolicy()

	// Network enabled must be denied.
	req := validRequest()
	req.Network = true
	dec, _ := ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeNetworkDenied) {
		t.Fatalf("expected network_denied, got %+v", dec)
	}

	// Non-net.none mode must be denied.
	req = validRequest()
	req.NetworkMode = "net.host"
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeNetworkDenied) {
		t.Fatalf("expected network_denied for mode, got %+v", dec)
	}

	// Plaintext installer URL rejected (constructed without literal scheme).
	req = validRequest()
	req.Installer.SourceURL = "ht" + "tp://releases.example.invalid/winbox.zip"
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeInstallerBadURL) {
		t.Fatalf("expected installer_bad_url, got %+v", dec)
	}

	// Missing SHA-256 pin rejected.
	req = validRequest()
	req.Installer.ExpectedSHA256 = ""
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeInstallerMissingPin) {
		t.Fatalf("expected installer_missing_pin, got %+v", dec)
	}

	// SHA-256 mismatch rejected.
	req = validRequest()
	req.Installer.SHA256 = testSHA("b")
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeInstallerPinMismatch) {
		t.Fatalf("expected installer_pin_mismatch, got %+v", dec)
	}

	// Exceeding CPU/RAM/disk policy caps rejected.
	req = validRequest()
	req.Resources.CPUCores = policy.MaxResources.CPUCores + 1
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeResourceCapExceeded) {
		t.Fatalf("expected resource_cap_exceeded for cpu, got %+v", dec)
	}
	req = validRequest()
	req.Resources.RAMMiB = policy.MaxResources.RAMMiB + 1
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeResourceCapExceeded) {
		t.Fatalf("expected resource_cap_exceeded for ram, got %+v", dec)
	}
	req = validRequest()
	req.Resources.DiskMiB = policy.MaxResources.DiskMiB + 1
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeResourceCapExceeded) {
		t.Fatalf("expected resource_cap_exceeded for disk, got %+v", dec)
	}
}

func TestCommandEnvPathModelOriginAndNoEcho(t *testing.T) {
	policy := DefaultPolicy()

	// Model origin cannot use codex-restricted.
	req := validRequest()
	req.Backend = BackendCodexRestricted
	dec, _ := ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeRestrictedModelBlock) {
		t.Fatalf("expected restricted_backend_model_denied, got %+v", dec)
	}

	// Shell wrapper (.bat) refused without echoing secret-like path marker.
	req = validRequest()
	req.Command = `C:\secret-path-marker\run.bat`
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeShellWrapperDenied) {
		t.Fatalf("expected shell_wrapper_denied, got %+v", dec)
	}
	for _, r := range dec.Reasons {
		if strings.Contains(r, "secret-path-marker") {
			t.Fatalf("decision echoed untrusted command path: %s", r)
		}
	}

	// Path traversal and UNC rejected.
	req = validRequest()
	req.WritableRoots = []string{`C:\work\..\escape`}
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeInvalidPath) {
		t.Fatalf("expected invalid_path for traversal, got %+v", dec)
	}
	req = validRequest()
	req.ReadRoots = []string{`\\server\share\file`}
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeInvalidPath) {
		t.Fatalf("expected invalid_path for UNC, got %+v", dec)
	}

	// Code-loading env var refused.
	req = validRequest()
	req.Env = map[string]string{"LD_PRELOAD": "/evil.so"}
	dec, _ = ValidateRequest(req, policy)
	if dec.Allowed || !containsReason(dec.Reasons, CodeForbiddenEnvVar) {
		t.Fatalf("expected forbidden_env_var, got %+v", dec)
	}
}

func TestPlaywrightOptInAndBackendEligibility(t *testing.T) {
	// Default policy keeps Playwright disabled.
	req := validRequest()
	req.Playwright = PlaywrightSpec{
		Enabled:       true,
		OptIn:         true,
		LoopbackOnly:  true,
		OuterSandbox:  true,
		NoSandboxFlag: true,
	}
	dec, _ := ValidateRequest(req, DefaultPolicy())
	if dec.Allowed || !containsReason(dec.Reasons, CodePlaywrightOptInReq) {
		t.Fatalf("expected playwright_opt_in_required under default policy, got %+v", dec)
	}

	// Explicitly opted-in policy allows loopback-only + outer sandbox.
	p := DefaultPolicy()
	p.AllowPlaywright = true
	dec, _ = ValidateRequest(req, p)
	if !dec.Allowed {
		t.Fatalf("expected opted-in Playwright to pass, got %+v", dec)
	}

	// Removing outer sandbox while using --no-sandbox must fail closed.
	req.Playwright.OuterSandbox = false
	dec, _ = ValidateRequest(req, p)
	if dec.Allowed || !containsReason(dec.Reasons, CodePlaywrightUnsafe) {
		t.Fatalf("expected playwright_unsafe_config, got %+v", dec)
	}

	// Removing loopback-only must fail closed.
	req.Playwright.OuterSandbox = true
	req.Playwright.LoopbackOnly = false
	dec, _ = ValidateRequest(req, p)
	if dec.Allowed || !containsReason(dec.Reasons, CodePlaywrightUnsafe) {
		t.Fatalf("expected playwright_unsafe_config for non-loopback, got %+v", dec)
	}

	// C2/C4 backend eligibility probes.
	pin := testSHA("c")
	probe := BackendProbe{
		Backend:        BackendCodexElevated,
		HelperPresent:  true,
		CheckPassed:    true,
		SetupComplete:  true,
		HelperSHA256:   pin,
		ExpectedSHA256: pin,
	}
	if d := CheckBackendEligibility(SurfaceDesktopC2, probe); !d.Allowed {
		t.Fatalf("expected desktop-c2 allowed, got %+v", d)
	}
	if d := CheckBackendEligibility(SurfaceTandemForgeC4, probe); !d.Allowed {
		t.Fatalf("expected tandemforge-c4 allowed, got %+v", d)
	}
	if d := CheckBackendEligibility("unknown-surface", probe); d.Allowed || d.Code != CodeSurfaceInvalid {
		t.Fatalf("expected surface_invalid, got %+v", d)
	}
	probe.HelperSHA256 = testSHA("d")
	if d := CheckBackendEligibility(SurfaceDesktopC2, probe); d.Allowed || d.Code != CodeHelperPinMismatch {
		t.Fatalf("expected helper_pin_mismatch, got %+v", d)
	}
}
