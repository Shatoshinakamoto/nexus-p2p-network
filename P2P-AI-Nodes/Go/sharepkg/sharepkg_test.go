// File: P2P-AI-Nodes/Go/sharepkg/sharepkg_test.go
// Purpose: cross-language checks of the community package reader (CSH-14..16): manifests and leases signed by the
// Rust `nexus-share` tool (Ed25519-only and hybrid Ed25519 + ML-DSA-65, testdata/) verify here with the same
// manifest CID; tampering, downgrades, non-canonical text, unknown fields, floats and bad periods are refused.
// Security exercised: CWE-347, CWE-345, CWE-757, CWE-20, CWE-400, CWE-613.
package sharepkg

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"
)

func vec(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// leaseNow is inside both vector leases' periods (lease-hybrid.json runs 1797914007..1799123607).
const leaseNow = 1797914100

func TestRustVectorsVerify(t *testing.T) {
	m1 := vec(t, "manifest-ed25519.json")
	l, err := VerifyManifest(m1, Policy{})
	if err != nil {
		t.Fatalf("ed25519 manifest: %v", err)
	}
	if l.Name != "sql-persona" || l.Kind != "prompt" || l.PQ || l.Bytes != 58 || len(l.Tags) != 1 || !ValidCID(l.CID) {
		t.Fatalf("listing %+v", l)
	}
	m2 := vec(t, "manifest-hybrid.json")
	l2, err := VerifyManifest(m2, Policy{RequirePQ: true})
	if err != nil || !l2.PQ {
		t.Fatalf("hybrid manifest: %v %+v", err, l2)
	}
	if _, err := VerifyManifest(m1, Policy{RequirePQ: true}); err != ErrPQRequired {
		t.Fatalf("v1 under require-pq: %v", err)
	}
	le, err := VerifyLease(vec(t, "lease-ed25519.json"), Policy{}, leaseNow)
	if err != nil || le.ManifestCID != l.CID || le.RootCID != l.RootCID || le.Provider != l.Publisher || !le.Active(leaseNow) {
		t.Fatalf("lease: %v %+v (manifest cid %s)", err, le, l.CID)
	}
	lh, err := VerifyLease(vec(t, "lease-hybrid.json"), Policy{RequirePQ: true}, leaseNow)
	if err != nil || !lh.PQ || lh.ManifestCID != l2.CID {
		t.Fatalf("hybrid lease: %v %+v", err, lh)
	}
	if lh.Active(lh.Until) {
		t.Fatal("a lease is not active at its end")
	}
}

func TestTamperAndDowngradeRefused(t *testing.T) {
	m1 := vec(t, "manifest-ed25519.json")
	bad := bytes.Replace(m1, []byte("Writes careful SQL."), []byte("Writes careless SQL"), 1)
	if _, err := VerifyManifest(bad, Policy{}); err == nil || err.Error() != "bad_signature" {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := VerifyManifest(append([]byte(" "), m1...), Policy{}); err == nil || err.Error() != "not_canonical" {
		t.Fatalf("not canonical: %v", err)
	}
	// Stripping the pq fields of a hybrid manifest leaves an Ed25519 signature over the prefixed message: refused.
	m2 := string(vec(t, "manifest-hybrid.json"))
	i := strings.Index(m2, `"pq_alg"`)
	j := strings.Index(m2, `"public_key"`)
	if i < 0 || j < i {
		t.Fatal("vector layout")
	}
	stripped := m2[:i] + m2[j:]
	stripped = strings.Replace(stripped, `,"signature"`, `,"signature"`, 1)
	k := strings.Index(stripped, `"signature":"`)
	end := strings.Index(stripped[k+13:], `"`) + k + 13
	stripped = stripped[:end+1] + "}}"
	if _, err := VerifyManifest([]byte(stripped), Policy{}); err == nil {
		t.Fatal("downgraded hybrid manifest accepted")
	}
	// A partial pq set is malformed, never v1.
	partial := strings.Replace(m2, `"pq_alg":"ml-dsa-65",`, "", 1)
	if _, err := VerifyManifest([]byte(partial), Policy{}); err == nil || err.Error() != "malformed" {
		t.Fatalf("partial pq: %v", err)
	}
	if _, err := VerifyManifest(make([]byte, MaxManifest+1), Policy{}); err == nil || err.Error() != "too_big" {
		t.Fatalf("too big: %v", err)
	}
}

func goManifest(kind, name string) map[string]any {
	return map[string]any{
		"format": Format, "kind": kind, "name": name, "version": "1.0.0", "title": "T", "summary": "S",
		"categories": []any{"prompts/coding"}, "tags": []any{"sql"}, "licence": "MIT",
		"files": []any{map[string]any{"path": "a.md", "bytes": int64(3),
			"sha256": strings.Repeat("a", 64), "cid": "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye"}},
		"root_cid": "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y",
		"labels":   map[string]any{"contains_scripts": false, "mature": false}, "pointer_only": false,
		"created_at": "2026-12-22T04:00:00Z",
	}
}

func TestGoSignedRecordsAndFieldRules(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	b, err := SignRecord(goManifest("prompt", "go-made"), ed, leaseNow)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := VerifyManifest(b, Policy{}); err != nil || l.Name != "go-made" {
		t.Fatalf("%v %+v", err, l)
	}
	want := PackageFile{"a.md", "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye", 3}
	if l, files, err := VerifyManifestFiles(b, Policy{}); err != nil || l.Name != "go-made" || len(files) != 1 || files[0] != want {
		t.Fatalf("%v %+v %+v", err, l, files)
	}
	// SECURITY: no files without a valid signature (CWE-347).
	forged := []byte(strings.Replace(string(b), `"path":"a.md"`, `"path":"b.md"`, 1))
	if l, files, err := VerifyManifestFiles(forged, Policy{}); err == nil || l != nil || files != nil {
		t.Fatalf("a changed file list: %v %+v %+v", err, l, files)
	}
	// CSH-53: a collection (a signed list of items) is a listing like every other; its list is in the package files.
	if b, err := SignRecord(goManifest("collection", "starter-kit"), ed, leaseNow); err != nil {
		t.Fatal(err)
	} else if l, err := VerifyManifest(b, Policy{}); err != nil || l.Kind != "collection" {
		t.Fatalf("collection: %v %+v", err, l)
	}
	for _, c := range []struct {
		field string
		value any
		code  string
	}{
		{"kind", "pickle", "bad_kind"},
		{"name", "Bad_Name", "bad_name"},
		{"version", "01.0.0", "bad_version"},
		{"title", "a\u001b[31m", "bad_title"},
		{"categories", []any{"secrets/x"}, "bad_categories"},
		{"licence", "MIT; rm -rf", "bad_licence"},
		{"created_at", "yesterday", "bad_created_at"},
		{"extra", "x", "unknown_field"},
	} {
		m := goManifest("prompt", "x")
		m[c.field] = c.value
		if _, err := SignRecord(m, ed, leaseNow); err == nil || err.Error() != c.code {
			t.Errorf("%s: got %v want %s", c.field, err, c.code)
		}
	}
	// Floats and nulls are refused before any signature work.
	if _, err := VerifyManifest([]byte(`{"a":1.5}`), Policy{}); err == nil || err.Error() != "float_refused" {
		t.Fatalf("float: %v", err)
	}
	if _, err := VerifyManifest([]byte(`{"a":null}`), Policy{}); err == nil || err.Error() != "bad_json" {
		t.Fatalf("null: %v", err)
	}
	lease := map[string]any{"format": LeaseFormat, "manifest_cid": CIDOf(b),
		"root_cid": "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y", "from": int64(leaseNow),
		"until": int64(leaseNow + 31*86400)}
	if _, err := SignRecord(lease, ed, leaseNow); err == nil || err.Error() != "bad_period" {
		t.Fatalf("31-day lease: %v", err)
	}
	lease["until"] = int64(leaseNow + 86400)
	lease["from"] = int64(leaseNow + 3600)
	if _, err := SignRecord(lease, ed, leaseNow); err == nil || err.Error() != "post_dated" {
		t.Fatalf("post-dated lease: %v", err)
	}
}

func TestCIDShape(t *testing.T) {
	if !ValidCID("bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye") {
		t.Fatal("raw cid")
	}
	for _, bad := range []string{"", "Bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye", "bafkrei../", "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"} {
		if ValidCID(bad) {
			t.Errorf("accepted %q", bad)
		}
		if d := CIDDigest(bad); d != "" {
			t.Errorf("digest %q of %q", d, bad)
		}
	}
	// SHA-256 of "abc" from FIPS 180-4.
	if d := CIDDigest(CIDOf([]byte("abc"))); d != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("digest %q", d)
	}
}
