// sharestore_test.go — tests of the Go node block store, CAR import, completeness walk, block exchange and lease
// planning (CSH-16), against a package packed and seeded by nexus-engine's `nexus-share` tool (testdata/).
//
// Covers: CID text and binary forms match the Rust tool's store file names (one text form, CWE-436); a CAR written
// by Rust imports into exactly the Rust store layout; a tampered CAR block, a bad header and a too-small cap are
// refused (CWE-345, CWE-400); a block changed on disk is dropped on read; a symlinked store is refused (CWE-59);
// Missing finds a removed leaf; HAVE/GET answers follow exchange.rs (bitmap order, statuses, denied learns nothing,
// busy GET), and malformed requests answer bad request (CWE-20); lease planning keeps, renews, signs, caps and skips
// as the operator's caps say, and a signed lease verifies with sharepkg.
package sharestore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

func vec(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func seeded(t *testing.T) (*Store, CID, *sharepkg.Listing) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "store"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	root, n, err := ImportCAR(s, bytes.NewReader(vec(t, "content.car")), ReadLimits{MaxTotalBytes: 1 << 30, MaxBlocks: 1000})
	if err != nil {
		t.Fatal(err)
	}
	l, err := sharepkg.VerifyManifest(vec(t, "manifest.json"), sharepkg.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if root.String() != l.RootCID || n != 3 {
		t.Fatalf("root %s (manifest %s), blocks %d", root, l.RootCID, n)
	}
	return s, root, l
}

func TestImportMatchesRustStore(t *testing.T) {
	s, root, _ := seeded(t)
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	want := strings.Fields(string(vec(t, "store-cids.txt")))
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("store files %v, Rust store %v", names, want)
	}
	for _, n := range names {
		c, err := ParseCID(n)
		if err != nil || c.String() != n {
			t.Fatalf("CID %s: %v", n, err)
		}
		if b, ok := s.Read(c); !ok || CIDOf(c.Codec, b) != c {
			t.Fatalf("read %s", n)
		}
	}
	if s.Used() != 20210 { // the Rust tool's `seed` reported store_bytes 20210
		t.Fatalf("used %d", s.Used())
	}
	if miss, err := Missing(s, root, 100); err != nil || len(miss) != 0 {
		t.Fatalf("complete package: missing %v %v", miss, err)
	}
	// Reopening counts the same bytes.
	s2, err := Open(s.dir, 1<<30)
	if err != nil || s2.Used() != s.Used() {
		t.Fatal("reopen")
	}
}

func TestCIDTextRefusals(t *testing.T) {
	good := strings.Fields(string(vec(t, "store-cids.txt")))[0]
	for _, bad := range []string{"", "B" + good[1:], strings.ToUpper(good), "z" + good[1:], good + "a", good[:len(good)-1],
		"QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", strings.Repeat("b", 200)} {
		if _, err := ParseCID(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	// Non-minimal varint (CWE-436).
	if _, err := CIDFromBytes(append([]byte{0x81, 0x00}, CIDOf(CodecRaw, nil).Bytes()[1:]...)); err == nil {
		t.Error("non-minimal varint must be refused")
	}
}

func TestImportRefusals(t *testing.T) {
	car := vec(t, "content.car")
	dir := t.TempDir()
	open := func(name string, max int64) *Store {
		s, err := Open(filepath.Join(dir, name), max)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	lim := ReadLimits{MaxTotalBytes: 1 << 30, MaxBlocks: 1000}
	tampered := append([]byte(nil), car...)
	tampered[len(tampered)-10] ^= 1
	cases := map[string]struct {
		b    []byte
		s    *Store
		lim  ReadLimits
		want string
	}{
		"tampered block": {tampered, open("a", 1<<30), lim, "bad_block"},
		"bad header":     {append([]byte{0x05, 0xa1, 1, 2, 3, 4}, car[40:]...), open("b", 1<<30), lim, "bad_header"},
		"truncated":      {car[:len(car)-5], open("c", 1<<30), lim, "truncated"},
		"store cap":      {car, open("d", 1000), lim, "store_full"},
		"total cap":      {car, open("e", 1<<30), ReadLimits{MaxTotalBytes: 100, MaxBlocks: 1000}, "too_big"},
		"block cap":      {car, open("f", 1<<30), ReadLimits{MaxTotalBytes: 1 << 30, MaxBlocks: 1}, "too_many_blocks"},
	}
	for name, c := range cases {
		if _, _, err := ImportCAR(c.s, bytes.NewReader(c.b), c.lim); err == nil || err.Error() != c.want {
			t.Errorf("%s: want %s, got %v", name, c.want, err)
		}
	}
	// A symlinked store folder is refused (CWE-59).
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "link")); err == nil {
		if _, err := Open(filepath.Join(dir, "link"), 1<<30); err == nil || err.Error() != "store_is_link" {
			t.Fatalf("symlink store: %v", err)
		}
	}
	// Write refuses a block that does not hash to its CID.
	s := open("g", 1<<30)
	if err := s.Write(CIDOf(CodecRaw, []byte("a")), []byte("b")); err == nil || err.Error() != "bad_block" {
		t.Fatalf("write mismatch: %v", err)
	}
}

func TestChangedBlockDroppedAndMissing(t *testing.T) {
	s, root, _ := seeded(t)
	leaf, _ := ParseCID(strings.Fields(string(vec(t, "store-cids.txt")))[0])
	if err := os.WriteFile(s.path(leaf), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Read(leaf); ok || s.Has(leaf) {
		t.Fatal("a changed block must be dropped on read (CWE-345)")
	}
	miss, err := Missing(s, root, 100)
	if err != nil || len(miss) != 1 || miss[0] != leaf {
		t.Fatalf("missing: %v %v", miss, err)
	}
	if _, err := Missing(s, root, 1); err == nil || err.Error() != "too_many_blocks" {
		t.Fatalf("walk cap: %v", err)
	}
}

func TestServeExchange(t *testing.T) {
	s, root, _ := seeded(t)
	absent := CIDOf(CodecRaw, []byte("not held"))
	req, _ := HaveRequest([]CID{absent, root, absent, absent, absent, absent, absent, absent, root})
	a := Serve(s, req, Allow)
	// bit i = CID i held, LSB first: bits 1 and 8 -> 0x02, 0x01.
	if !bytes.Equal(a, []byte{StatusOK, 0x02, 0x01}) {
		t.Fatalf("HAVE answer %x", a)
	}
	g := Serve(s, GetRequest(root), Allow)
	blk, _ := s.Read(root)
	if g[0] != StatusOK || !bytes.Equal(g[1:], blk) {
		t.Fatal("GET answer")
	}
	if a := Serve(s, GetRequest(absent), Allow); !bytes.Equal(a, []byte{StatusNotHave}) {
		t.Fatalf("GET absent %x", a)
	}
	// SECURITY: denied learns nothing (CWE-200); busy refuses GET but still answers HAVE.
	if a := Serve(s, req, Deny); !bytes.Equal(a, []byte{StatusDenied}) {
		t.Fatal("deny")
	}
	if a := Serve(s, GetRequest(root), Busy); !bytes.Equal(a, []byte{StatusBusy}) {
		t.Fatal("busy GET")
	}
	if a := Serve(s, req, Busy); a[0] != StatusOK {
		t.Fatal("busy HAVE")
	}
	for name, bad := range map[string][]byte{
		"short":         {1, 48},
		"version":       append([]byte{2}, GetRequest(root)[1:]...),
		"type":          {1, 50, 0, 0},
		"zero count":    {1, 48, 0, 0},
		"count too big": {1, 48, 1, 1},
		"trailing":      append(GetRequest(root), 0),
		"cid len":       {1, 49, 200, 1, 2},
		"count lies":    append([]byte{1, 48, 0, 2}, req[4:4+37]...),
	} {
		if a := Serve(s, bad, Allow); !bytes.Equal(a, []byte{StatusBadRequest}) {
			t.Errorf("%s: want bad request, got %x", name, a)
		}
	}
}

func TestPlanAndSignLeases(t *testing.T) {
	s, _, l := seeded(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	prov := ProviderKey(key)
	now := int64(1797914100)
	m := vec(t, "manifest.json")
	caps := Caps{MaxPackages: 10, Days: 7}
	// A second, Go-signed manifest whose content is not held.
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	other, err := sharepkg.SignRecord(map[string]any{
		"format": sharepkg.Format, "kind": "prompt", "name": "absent", "version": "1.0.0", "title": "Absent",
		"summary": "Not held", "categories": []any{}, "tags": []any{}, "licence": "MIT",
		"files": []any{map[string]any{"path": "a.md", "bytes": int64(10), "sha256": strings.Repeat("b", 64),
			"cid": "bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye"}},
		"root_cid": "bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y",
		"labels":   map[string]any{"contains_scripts": false, "mature": false}, "pointer_only": false,
		"created_at": "2026-12-22T04:00:00Z"}, pub, now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PlanLeases(s, [][]byte{m, other, []byte("{")}, nil, prov, caps, sharepkg.Policy{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sign) != 1 || p.Sign[0].CID != l.CID || len(p.Incomplete) != 1 || p.Skipped["#2"] != "bad_manifest" {
		t.Fatalf("plan: %+v", p)
	}
	lease, err := SignLease(p.Sign[0], "", key, caps.Days, now)
	if err != nil {
		t.Fatal(err)
	}
	vl, err := sharepkg.VerifyLease(lease, sharepkg.Policy{}, now)
	if err != nil || vl.Provider != prov || vl.ManifestCID != l.CID || vl.RootCID != l.RootCID || vl.Until != now+7*86400 {
		t.Fatalf("signed lease: %+v %v", vl, err)
	}
	// With the lease held, the package is kept; two days before the end it is renewed.
	p, _ = PlanLeases(s, [][]byte{m}, [][]byte{lease}, prov, caps, sharepkg.Policy{}, now)
	if len(p.Keep) != 1 || len(p.Sign) != 0 {
		t.Fatalf("keep: %+v", p)
	}
	late := now + 6*86400
	p, _ = PlanLeases(s, [][]byte{m}, [][]byte{lease}, prov, caps, sharepkg.Policy{}, late)
	if len(p.Sign) != 1 {
		t.Fatalf("renew near the end: %+v", p)
	}
	// Another provider's lease does not count.
	_, k2, _ := ed25519.GenerateKey(rand.Reader)
	l2, _ := SignLease(l, "", k2, 7, now)
	if p, _ := PlanLeases(s, [][]byte{m}, [][]byte{l2}, prov, caps, sharepkg.Policy{}, now); len(p.Sign) != 1 {
		t.Fatal("another provider's lease must not count")
	}
	// Operator cap (CWE-770).
	p, _ = PlanLeases(s, [][]byte{m}, nil, prov, Caps{MaxPackages: 1, Days: 1}, sharepkg.Policy{}, now)
	if len(p.Sign) != 1 {
		t.Fatal("cap 1 holds one")
	}
	for _, bad := range []Caps{{MaxPackages: 0, Days: 1}, {MaxPackages: 1, Days: 31}, {MaxPackages: 1, Days: 1, RenewWithin: -1}} {
		if _, err := PlanLeases(s, [][]byte{m}, nil, prov, bad, sharepkg.Policy{}, now); err == nil {
			t.Errorf("caps %+v must be refused", bad)
		}
	}
	if _, err := SignLease(l, "nothex", key, 7, now); err == nil {
		t.Fatal("bad node key must be refused")
	}
	node := strings.Repeat("ab", 32)
	nl, err := SignLease(l, node, key, 30, now)
	if vl, err2 := sharepkg.VerifyLease(nl, sharepkg.Policy{}, now); err != nil || err2 != nil || vl.Node == nil || *vl.Node != node {
		t.Fatalf("lease with node: %v %v", err, err2)
	}
}

// TestWriteCARRoundTrip: the CAR written back from the store has the Rust vector's header and blocks (same length;
// the order is DFS pre-order, root first, as trustless gateways send it, while the Rust writer puts the root last),
// imports again into a fresh store complete, and an incomplete DAG is refused.
func TestWriteCARRoundTrip(t *testing.T) {
	s, root, _ := seeded(t)
	var buf bytes.Buffer
	n, err := WriteCAR(s, root, &buf, 1000)
	if err != nil {
		t.Fatal(err)
	}
	want := vec(t, "content.car")
	if n != int64(buf.Len()) || buf.Len() != len(want) || !bytes.Equal(buf.Bytes()[:59], want[:59]) {
		t.Fatalf("written CAR header/length differs from the Rust vector (%d vs %d bytes)", buf.Len(), len(want))
	}
	s2, err := Open(filepath.Join(t.TempDir(), "again"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	r2, n2, err := ImportCAR(s2, bytes.NewReader(buf.Bytes()), ReadLimits{MaxTotalBytes: 1 << 30, MaxBlocks: 1000})
	if err != nil || r2 != root || n2 != 3 {
		t.Fatalf("re-import: %v %v %d", err, r2, n2)
	}
	if miss, err := Missing(s2, root, 1000); err != nil || len(miss) != 0 {
		t.Fatalf("re-imported DAG incomplete: %v %d", err, len(miss))
	}
	// Drop one leaf: refused, nothing partial is claimed complete.
	links, err := NodeLinks(mustRead(t, s, root))
	if err != nil || len(links) == 0 {
		t.Skip("root has no links in this vector")
	}
	s.Remove(links[0])
	if _, err := WriteCAR(s, root, &bytes.Buffer{}, 1000); err == nil || err.Error() != "incomplete" {
		t.Fatalf("want incomplete, got %v", err)
	}
}

func mustRead(t *testing.T, s *Store, c CID) []byte {
	t.Helper()
	b, ok := s.Read(c)
	if !ok {
		t.Fatal("block missing")
	}
	return b
}
