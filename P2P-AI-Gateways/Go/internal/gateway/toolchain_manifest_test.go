package gateway

// toolchain_manifest_test.go -- signed toolchain manifests (toolchain_manifest.go): the signature
// check (good, tampered, wrong key, foreign bundle), fail-closed start-up, the strict schema, the
// match matrix between a runner's record and a signed entry, and the whole flow with the probe:
// the level "manifest" is reached only by a fully probed record whose image digest the signed
// manifest lists with the same claims, and requirements.verification routes on it.
//
// Security controls checked: a manifest not signed by the pinned key is never used (CWE-347);
// a bad configuration stops start-up (CWE-636); a record cannot claim more than its signed entry
// (CWE-345); the level is never raised by an unlisted digest or a partial probe.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	digestOfficial = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestOther    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	digestUnlisted = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// manifestJSON is a valid manifest with two images; mod may change the decoded document.
func manifestJSON(t *testing.T, mod func(Map)) []byte {
	t.Helper()
	doc := Map{"manifest_version": 1.0, "release": "v1.2.3", "images": []any{
		Map{"name": "sandbox-dev-core-debian12", "digest": digestOfficial,
			"os": Map{"family": "linux", "distro": "debian", "version": "12"},
			"toolchains": []any{
				Map{"language": "python", "version": "3.13.1", "tools": []any{"pip", "pytest"}},
				Map{"language": "javascript", "runtime": "node", "version": "22.11.0", "tools": []any{"npm"}},
				Map{"language": "c", "runtime": "gcc", "version": "12.2.0", "tools": []any{"make"}},
			}},
		Map{"name": "sandbox", "digest": digestOther, "os": Map{"family": "linux", "arch": "amd64"},
			"toolchains": []any{Map{"language": "python", "version": "3.12.7"}}},
	}}
	if mod != nil {
		mod(doc)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// manifestFiles signs doc with a fresh key and writes the manifest, the cosign-shaped bundle and
// the public key (mode 0600) into a new directory. It returns their paths and the private key.
func manifestFiles(t *testing.T, doc []byte) (man, bundle, key string, priv *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	man, bundle, key = filepath.Join(dir, "toolchain-manifest.json"), filepath.Join(dir, "toolchain-manifest.sigstore.json"), filepath.Join(dir, "cosign.pub")
	writeFile := func(p string, b []byte, mode os.FileMode) {
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(man, doc, 0o644)
	writeFile(bundle, bundleFor(t, priv, doc), 0o644)
	writeFile(key, publicKeyPEM(t, &priv.PublicKey), 0o600)
	return man, bundle, key, priv
}

func publicKeyPEM(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// bundleFor writes the part of a sigstore bundle (v0.3, key signature) that the gateway reads:
// messageSignature with the SHA-256 digest of the file and the base64 DER ECDSA signature.
func bundleFor(t *testing.T, priv *ecdsa.PrivateKey, doc []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(doc)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(Map{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": Map{"publicKey": Map{"hint": "abc"}},
		"messageSignature": Map{"messageDigest": Map{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(sum[:])},
			"signature": base64.StdEncoding.EncodeToString(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustLoadManifest(t *testing.T, doc []byte) *ToolchainManifest {
	t.Helper()
	man, bundle, key, _ := manifestFiles(t, doc)
	m, err := LoadToolchainManifest(man, bundle, key)
	if err != nil || m == nil {
		t.Fatalf("load: %v", err)
	}
	return m
}

func TestLoadToolchainManifestSignature(t *testing.T) {
	doc := manifestJSON(t, nil)
	man, bundle, key, priv := manifestFiles(t, doc)

	// Good: the default bundle name (toolchain-manifest.sigstore.json) is found by itself.
	for _, b := range []string{bundle, ""} {
		m, err := LoadToolchainManifest(man, b, key)
		if err != nil || m == nil || m.release != "v1.2.3" || len(m.byHash) != 2 {
			t.Fatalf("good manifest (bundle %q): %v %+v", b, err, m)
		}
	}
	// Nothing configured: off, not an error.
	if m, err := LoadToolchainManifest("", "", ""); m != nil || err != nil {
		t.Fatalf("empty: %v %v", m, err)
	}
	// The manifest and the key go together (deny by default, no half-configured check).
	for _, args := range [][3]string{{man, "", ""}, {"", "", key}, {"", bundle, ""}} {
		if m, err := LoadToolchainManifest(args[0], args[1], args[2]); m != nil || err == nil || !strings.Contains(err.Error(), "go together") {
			t.Fatalf("half configured %v: %v %v", args, m, err)
		}
	}
	// SECURITY: one changed byte in the manifest breaks the signature (CWE-347).
	tampered := append([]byte(nil), doc...)
	tampered[len(tampered)-3] ^= 0x01
	if err := os.WriteFile(man, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if m, err := LoadToolchainManifest(man, bundle, key); m != nil || err == nil {
		t.Fatalf("tampered manifest accepted: %v", err)
	}
	// SECURITY: the manifest re-signed by an attacker's key does not verify with the pinned key,
	// even though its bundle is internally consistent.
	rogue, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, bundleFor(t, rogue, tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if m, err := LoadToolchainManifest(man, bundle, key); m != nil || err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("manifest signed by another key: %v", err)
	}
	// A bundle that was made for another file is refused before the signature is tried.
	if err := os.WriteFile(man, doc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle, bundleFor(t, priv, []byte("something else")), 0o644); err != nil {
		t.Fatal(err)
	}
	if m, err := LoadToolchainManifest(man, bundle, key); m != nil || err == nil || !strings.Contains(err.Error(), "another file") {
		t.Fatalf("foreign bundle: %v", err)
	}
	// Garbage bundles and missing files.
	for _, junk := range []string{"", "not json", `{"messageSignature":{"signature":"!!"}}`, `{"messageSignature":{}}`} {
		if err := os.WriteFile(bundle, []byte(junk), 0o644); err != nil {
			t.Fatal(err)
		}
		if m, err := LoadToolchainManifest(man, bundle, key); m != nil || err == nil {
			t.Fatalf("junk bundle %q accepted", junk)
		}
	}
	if m, err := LoadToolchainManifest(man+".missing", bundle, key); m != nil || err == nil {
		t.Fatal("missing manifest accepted")
	}
}

func TestLoadToolchainManifestKey(t *testing.T) {
	doc := manifestJSON(t, nil)
	man, bundle, key, priv := manifestFiles(t, doc)
	dir := filepath.Dir(key)
	put := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// SECURITY: only ECDSA P-256 keys (cosign's type) are accepted; a key file cannot downgrade the check (CWE-327).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	two := append(publicKeyPEM(t, &priv.PublicKey), publicKeyPEM(t, &p384.PublicKey)...)
	for name, content := range map[string][]byte{
		"rsa.pub": publicKeyPEM(t, &rsaKey.PublicKey), "p384.pub": publicKeyPEM(t, &p384.PublicKey),
		"two.pub": two, "text.pub": []byte("not a key"), "empty.pub": nil,
	} {
		if m, err := LoadToolchainManifest(man, bundle, put(name, content, 0o600)); m != nil || err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// A manifest correctly signed by a P-384 key and pinned with that key is still refused: the
	// type check, not only the signature, decides (CWE-327).
	p384Bundle := filepath.Join(dir, "p384.sigstore.json")
	if err := os.WriteFile(p384Bundle, bundleFor(t, p384, doc), 0o644); err != nil {
		t.Fatal(err)
	}
	if m, err := LoadToolchainManifest(man, p384Bundle, filepath.Join(dir, "p384.pub")); m != nil || err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("P-384 signed manifest: %v", err)
	}
	// SECURITY: the trust anchor must not be writable by others (CWE-732). POSIX only.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(key, 0o666); err != nil {
			t.Fatal(err)
		}
		if m, err := LoadToolchainManifest(man, bundle, key); m != nil || err == nil || !strings.Contains(err.Error(), "writable") {
			t.Fatalf("world-writable key accepted: %v", err)
		}
	}
	// A directory is not a key file.
	if m, err := LoadToolchainManifest(man, bundle, dir); m != nil || err == nil {
		t.Fatal("directory accepted as key")
	}
}

func TestParseToolchainManifestSchema(t *testing.T) {
	bad := map[string]func(Map){
		"version":       func(d Map) { d["manifest_version"] = 2.0 },
		"no release":    func(d Map) { d["release"] = "" },
		"bad release":   func(d Map) { d["release"] = "v1 <script>" },
		"unknown field": func(d Map) { d["extra"] = true },
		"no images":     func(d Map) { d["images"] = []any{} },
		"digest":        func(d Map) { d["images"].([]any)[0].(Map)["digest"] = "sha256:abc" },
		"name":          func(d Map) { d["images"].([]any)[0].(Map)["name"] = "has space" },
		"os family":     func(d Map) { d["images"].([]any)[0].(Map)["os"] = Map{"family": "plan9"} },
		"os version":    func(d Map) { d["images"].([]any)[0].(Map)["os"] = Map{"family": "linux", "version": "12; rm"} },
		"toolchain lang": func(d Map) {
			d["images"].([]any)[0].(Map)["toolchains"] = []any{Map{"language": "Python!", "version": "3"}}
		},
		"toolchain ver": func(d Map) {
			d["images"].([]any)[0].(Map)["toolchains"] = []any{Map{"language": "python", "version": "latest"}}
		},
		"tool": func(d Map) {
			d["images"].([]any)[0].(Map)["toolchains"] = []any{Map{"language": "python", "version": "3.1", "tools": []any{"a b"}}}
		},
		"image field": func(d Map) { d["images"].([]any)[0].(Map)["tag"] = "x" },
		"twin digest": func(d Map) {
			d["images"].([]any)[1].(Map)["digest"] = digestOfficial
		},
		"twin toolchain": func(d Map) {
			d["images"].([]any)[0].(Map)["toolchains"] = []any{Map{"language": "python", "version": "3.1"}, Map{"language": "python", "version": "3.1"}}
		},
		"too many tools": func(d Map) {
			tools := []any{}
			for i := 0; i <= maxToolsPerChain; i++ {
				tools = append(tools, "t"+strings.Repeat("a", i%5))
			}
			d["images"].([]any)[0].(Map)["toolchains"] = []any{Map{"language": "python", "version": "3.1", "tools": tools}}
		},
	}
	for name, mod := range bad {
		if m, err := parseToolchainManifest(manifestJSON(t, mod)); m != nil || err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseToolchainManifest(append(manifestJSON(t, nil), []byte(` {"x":1}`)...)); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := parseToolchainManifest(manifestJSON(t, nil)); err != nil {
		t.Errorf("valid manifest: %v", err)
	}
}

func officialRecord() *PlatformCaps {
	return &PlatformCaps{Version: 1, Verification: verificationLevel,
		OS:    PlatformOS{Family: "linux", Distro: "debian", Version: "12", Arch: "amd64"},
		Image: &PlatformImage{Name: "p2p-sandbox", Tag: "dev-core-debian12", Digest: digestOfficial},
		Toolchains: []Toolchain{
			{Language: "python", Version: "3.13.1", Tools: []string{"pip", "pytest"}},
			{Language: "javascript", Runtime: "node", Version: "22.11.0", Tools: []string{"npm"}},
		}}
}

func TestManifestCheckMatrix(t *testing.T) {
	m := mustLoadManifest(t, manifestJSON(t, nil))
	state := func(mod func(p *PlatformCaps)) ManifestCheck {
		p := officialRecord()
		if mod != nil {
			mod(p)
		}
		return m.Check(p)
	}
	if c := state(nil); c.State != manifestMatched || c.Image != "sandbox-dev-core-debian12" || c.Release != "v1.2.3" || len(c.Reasons) != 0 {
		t.Fatalf("honest record: %+v", c)
	}
	// Claiming less than the entry holds is fine; the probe decides the rest.
	if c := state(func(p *PlatformCaps) {
		p.Toolchains = p.Toolchains[:1]
		p.Toolchains[0].Tools = nil
		p.OS.Distro, p.OS.Version = "", ""
	}); c.State != manifestMatched {
		t.Fatalf("a smaller claim: %+v", c)
	}
	if c := state(func(p *PlatformCaps) { p.Image.Digest = digestUnlisted }); c.State != manifestUnlisted || c.Image != "" {
		t.Fatalf("unlisted digest: %+v", c)
	}
	if c := state(func(p *PlatformCaps) { p.Image.Digest = "" }); c.State != manifestNoDigest {
		t.Fatalf("no digest: %+v", c)
	}
	if c := state(func(p *PlatformCaps) { p.Image = nil }); c.State != manifestNoDigest {
		t.Fatalf("no image: %+v", c)
	}
	if c := m.Check(nil); c.State != manifestNoDigest {
		t.Fatalf("nil record: %+v", c)
	}
	// SECURITY: a record may not claim beyond or against its signed entry (CWE-345).
	cases := map[string]struct {
		mod    func(p *PlatformCaps)
		reason string
	}{
		"other version": {func(p *PlatformCaps) { p.Toolchains[1].Version = "22.12.0" }, "toolchain javascript/node@22.12.0"},
		"extra chain": {func(p *PlatformCaps) {
			p.Toolchains = append(p.Toolchains, Toolchain{Language: "go", Version: "1.27.0"})
		}, "toolchain go/@1.27.0"},
		"runtime lost": {func(p *PlatformCaps) { p.Toolchains[1].Runtime = "" }, "toolchain javascript/@22.11.0"},
		"extra tool":   {func(p *PlatformCaps) { p.Toolchains[0].Tools = append(p.Toolchains[0].Tools, "poetry") }, "tool poetry"},
		"other distro": {func(p *PlatformCaps) { p.OS.Distro = "ubuntu" }, "os"},
		"other os ver": {func(p *PlatformCaps) { p.OS.Version = "11" }, "os"},
		"other family": {func(p *PlatformCaps) { p.OS.Family = "windows" }, "os"},
	}
	for name, c := range cases {
		got := state(c.mod)
		if got.State != manifestMismatch || len(got.Reasons) == 0 || !strings.Contains(strings.Join(got.Reasons, ","), c.reason) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A pinned architecture in the manifest entry is compared; an entry without one is not.
	p := officialRecord()
	p.Image.Digest, p.OS = digestOther, PlatformOS{Family: "linux", Arch: "arm64"}
	p.Toolchains = nil
	if c := m.Check(p); c.State != manifestMismatch {
		t.Fatalf("arch against a pinned entry: %+v", c)
	}
	p.OS.Arch = "amd64"
	if c := m.Check(p); c.State != manifestMatched {
		t.Fatalf("pinned arch, same claim: %+v", c)
	}
	// The mismatch listing is bounded and carries only the allow-listed reasons.
	p = officialRecord()
	for i := 0; i < 30; i++ {
		p.Toolchains = append(p.Toolchains, Toolchain{Language: "go", Version: "1." + strings.Repeat("1", i%5+1)})
	}
	if c := m.Check(p); c.State != manifestMismatch || len(c.Reasons) > maxManifestReasons || len(c.listing()["reasons"].([]string)) > maxManifestReasons {
		t.Fatalf("unbounded reasons: %+v", c)
	}
}

func TestVerificationRequirement(t *testing.T) {
	for level, want := range map[string]int{"self_reported": 0, "probed": 1, "manifest": 2, "verified": -1, "": -1, "Manifest": -1} {
		eq(t, verificationRank(level), want, "rank "+level)
	}
	r, e := ParseRequirements(Map{"verification": "manifest", "os": "linux"})
	if e != nil || r.Verification != "manifest" {
		t.Fatalf("parse: %v %+v", e, r)
	}
	if got := r.Describe(); !strings.Contains(got, "verification=manifest") {
		t.Fatalf("describe: %q", got)
	}
	for _, v := range []any{"verified", "", 2.0, nil, true, []any{"probed"}, "probed; drop"} {
		if _, e := ParseRequirements(Map{"verification": v}); e == nil || e.status != 400 {
			t.Errorf("verification %v accepted", v)
		}
	}
	rec := func(level string) *PlatformCaps {
		return &PlatformCaps{OS: PlatformOS{Family: "linux", Arch: "amd64"}, Verification: level}
	}
	for _, c := range []struct {
		need, have string
		ok         bool
	}{
		{"self_reported", "self_reported", true}, {"probed", "self_reported", false}, {"probed", "probed", true},
		{"probed", "manifest", true}, {"manifest", "probed", false}, {"manifest", "manifest", true}, {"manifest", "self_reported", false},
		{"", "self_reported", true},
	} {
		r := &Requirements{Verification: c.need}
		eq(t, r.Meets(rec(c.have)), c.ok, "need "+c.need+" have "+c.have)
	}
}

// manifestRecord is the e2e runner record with an image digest.
func manifestRecord(digest, nodeVersion string) Map {
	m := probeRecordMap(nodeVersion)
	m["image"] = Map{"name": "p2p-sandbox", "tag": "dev-core-debian12", "digest": digest}
	return m
}

func TestManifestWithProbeEndToEnd(t *testing.T) {
	man, bundle, key, _ := manifestFiles(t, manifestJSON(t, nil))
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.MaxBodyBytes, c.AttachmentDir = "all", 64<<10, t.TempDir()
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		c.ToolchainManifestFile, c.ToolchainManifestBundleFile, c.ToolchainManifestKeyFile = man, bundle, key
	})
	if ae.gw.manifest == nil {
		t.Fatalf("manifest not loaded: %v", ae.gw.initErr)
	}
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	run := func(verification string) resp {
		return ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"requirements": Map{"languages": []any{"python>=3.12"}, "verification": verification}}))
	}
	var answers = honestAnswers()
	release := make(chan struct{})
	f.setRunJob(func(b Map) Map {
		if strings.HasPrefix(b["job_id"].(string), "probe-") {
			<-release
			return probeEvidence(b, answers)
		}
		return evidenceFor(b, nil, "")
	})
	listing := func(states ...string) (Map, Map) {
		probe := probeState(t, ae, k, states...)
		r := ae.call("GET", "/v1/peers/capabilities", k, nil)
		sb := r.json["data"].([]any)[0].(Map)["sandbox"].(Map)
		im, _ := sb["image_manifest"].(Map)
		return probe, im
	}

	// 1. An official digest, claims that agree, probe pending: the minimum level waits for the
	// probe like any requirement (503 "still being probed"), and the manifest state is already shown.
	f.sendCapsWith(Map{"sandbox": probeSandbox(manifestRecord(digestOfficial, "22.11.0")), "mode": "PUBLIC"})
	probeState(t, ae, k, probePending)
	r := run("manifest")
	eq(t, r.status, 503, r.text)
	if !strings.Contains(r.text, "probed") {
		t.Fatalf("a pending probe must be named for a level requirement: %s", r.text)
	}
	close(release)
	probe, im := listing(probePassed)
	eq(t, probe["platform"].(Map)["verification"], manifestLevel, "official digest, passed probe")
	if im["state"] != manifestMatched || im["image"] != "sandbox-dev-core-debian12" || im["release"] != "v1.2.3" || im["reasons"] != nil {
		t.Fatalf("image_manifest = %v", im)
	}
	eq(t, run("manifest").status, 200, "manifest level routes a manifest requirement")
	eq(t, run("probed").status, 200, "manifest is at least probed")
	eq(t, run("self_reported").status, 200, "any level meets the lowest")

	// 2. A digest the manifest does not list: probed, never manifest.
	f.sendCapsWith(Map{"sandbox": probeSandbox(manifestRecord(digestUnlisted, "22.11.0")), "mode": "PUBLIC"})
	probe, im = listing(probePassed)
	eq(t, probe["platform"].(Map)["verification"], probeLevel, "unlisted digest")
	eq(t, im["state"], manifestUnlisted, "state for an unlisted digest")
	eq(t, run("manifest").status, 503, "an unlisted digest does not meet manifest")
	eq(t, run("probed").status, 200, "but it meets probed")

	// 3. A listed digest with a claim the signed entry does not hold (node 22.12.0, which the
	// runner honestly has): the probe passes, the manifest mismatches, the level stays probed.
	answers.versions["node"] = "v22.12.0\n"
	f.sendCapsWith(Map{"sandbox": probeSandbox(manifestRecord(digestOfficial, "22.12.0")), "mode": "PUBLIC"})
	probe, im = listing(probePassed)
	eq(t, probe["platform"].(Map)["verification"], probeLevel, "mismatching claim")
	eq(t, im["state"], manifestMismatch, "state for a claim beyond the entry")
	if rs := anyStrings(im["reasons"]); len(rs) != 1 || rs[0] != "toolchain javascript/node@22.12.0" {
		t.Fatalf("reasons = %v", im["reasons"])
	}
	eq(t, run("manifest").status, 503, "mismatch does not meet manifest")
	answers.versions["node"] = "v22.11.0\n"

	// 4. A listed digest whose runner lacks a claimed tool (no pytest): the probe is partial, so
	// the level is not raised even though every claim agrees with the signed entry.
	answers.have = map[string]bool{"pip": true, "npm": true, "make": true}
	f.sendCapsWith(Map{"sandbox": probeSandbox(manifestRecord(digestOfficial, "22.11.0")), "mode": "PUBLIC"})
	probe, im = listing(probePartial)
	eq(t, probe["platform"].(Map)["verification"], probeLevel, "partial probe")
	eq(t, im["state"], manifestMatched, "the claim itself agrees with the entry")
	eq(t, run("manifest").status, 503, "a partial probe does not meet manifest")
	answers.have = honestAnswers().have

	// 5. No digest in the record at all.
	f.sendCapsWith(Map{"sandbox": probeSandbox(probeRecordMap("22.11.0")), "mode": "PUBLIC"})
	_, im = listing(probePassed)
	eq(t, im["state"], manifestNoDigest, "record without a digest")
}

func TestManifestOffByDefault(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.MaxBodyBytes, c.AttachmentDir = "all", 64<<10, t.TempDir()
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
	if ae.gw.manifest != nil {
		t.Fatal("a manifest without configuration")
	}
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	f.setRunJob(func(b Map) Map {
		if strings.HasPrefix(b["job_id"].(string), "probe-") {
			return probeEvidence(b, honestAnswers())
		}
		return evidenceFor(b, nil, "")
	})
	f.sendCapsWith(Map{"sandbox": probeSandbox(manifestRecord(digestOfficial, "22.11.0")), "mode": "PUBLIC"})
	probe := probeState(t, ae, k, probePassed)
	eq(t, probe["platform"].(Map)["verification"], probeLevel, "no manifest: the top level is probed")
	r := ae.call("GET", "/v1/peers/capabilities", k, nil)
	if _, present := r.json["data"].([]any)[0].(Map)["sandbox"].(Map)["image_manifest"]; present {
		t.Fatalf("image_manifest listed without a manifest: %v", r.text)
	}
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"requirements": Map{"verification": "manifest"}})).status, 503, "manifest needed, none configured")
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"requirements": Map{"verification": "probed"}})).status, 200, "probed is reachable")
}

// TestManifestStartupFailsClosed: a configured manifest that does not verify stops the gateway
// from starting (CWE-636); a good one loads; the half-configured case is refused.
func TestManifestStartupFailsClosed(t *testing.T) {
	doc := manifestJSON(t, nil)
	man, bundle, key, _ := manifestFiles(t, doc)
	tmp := t.TempDir()
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken = adminKey, enroll
	// SECURITY: keep tests isolated from production /data paths so non-root runs work (CWE-276).
	c.AttachmentDir, c.WorkspaceDir = filepath.Join(tmp, "attachments"), filepath.Join(tmp, "workspaces")
	c.ToolchainManifestFile, c.ToolchainManifestBundleFile, c.ToolchainManifestKeyFile = man, bundle, key
	g := New(c)
	t.Cleanup(g.Close)
	if g.initErr != nil || g.manifest == nil {
		t.Fatalf("good manifest: %v", g.initErr)
	}
	tampered := append([]byte(nil), doc...)
	tampered[len(tampered)-3] ^= 0x01
	if err := os.WriteFile(man, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if g := New(c); g.initErr == nil || g.manifest != nil || !strings.Contains(g.initErr.Error(), "GATEWAY_TOOLCHAIN_MANIFEST_FILE") {
		t.Fatalf("tampered manifest must stop start-up: %v", g.initErr)
	}
	c.ToolchainManifestKeyFile = ""
	if g := New(c); g.initErr == nil {
		t.Fatal("manifest without a key must stop start-up")
	}
}

// TestReleaseManifestFixture loads the bytes scripts/release.py writes (scripts/test_release.py
// checks the same file byte for byte) through the whole signed path, so the writer and the reader
// of the manifest cannot drift apart.
func TestReleaseManifestFixture(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("testdata", "toolchain-manifest.release.json"))
	if err != nil {
		t.Fatal(err)
	}
	m := mustLoadManifest(t, doc)
	dev := &PlatformCaps{OS: PlatformOS{Family: "linux", Distro: "debian", Version: "12", Arch: "arm64"},
		Image: &PlatformImage{Name: "p2p-sandbox", Digest: "sha256:" + strings.Repeat("11", 32)},
		Toolchains: []Toolchain{{Language: "python", Version: "3.13.1", Tools: []string{"pip", "pytest"}},
			{Language: "c", Runtime: "gcc", Version: "12.2.0", Tools: []string{"make"}}}}
	if c := m.Check(dev); c.State != manifestMatched || c.Image != "sandbox-dev-core-debian12" || c.Release != "v1.2.3" {
		t.Fatalf("dev-core entry (the manifest has no arch, so arm64 is not compared): %+v", c)
	}
	base := &PlatformCaps{OS: PlatformOS{Family: "linux", Arch: "amd64"},
		Image:      &PlatformImage{Name: "p2p-sandbox", Digest: "sha256:" + strings.Repeat("22", 32)},
		Toolchains: []Toolchain{{Language: "python", Version: "3.12.7"}}}
	if c := m.Check(base); c.State != manifestMatched || c.Image != "sandbox" {
		t.Fatalf("base entry: %+v", c)
	}
	base.Toolchains[0].Tools = []string{"pip"} // the base entry lists no tools
	if c := m.Check(base); c.State != manifestMismatch {
		t.Fatalf("a tool the base entry does not list: %+v", c)
	}
}
