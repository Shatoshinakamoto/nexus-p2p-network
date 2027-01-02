package peerhost

// peerhost_test.go -- the promises of peer hosting, tested with real sessions on this computer: what a provider can and
// cannot do, what a stranger can and cannot do, and that a site and a private file survive the loss of a provider.
//
// Security: hostile input for every reader of foreign bytes; keys are made per run and nothing leaves the loopback interface.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

var update = flag.Bool("update", false, "write testdata/vectors.json again")

func newHome(t *testing.T) *Home {
	t.Helper()
	h, err := OpenHome(filepath.Join(t.TempDir(), "home"), true)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// rig is one running provider without a relay.
type rig struct {
	p    *Provider
	peer Peer
	opt  ProviderOptions
	srv  *http.Server
	pool *Pool
	dir  string
}

func startRig(t *testing.T, mod func(*ProviderOptions), owners ...*Home) *rig {
	t.Helper()
	r := &rig{dir: t.TempDir()}
	var err error
	if r.pool, err = OpenPool([]Folder{{filepath.Join(r.dir, "a"), 64 << 20}}, 0); err != nil {
		t.Fatal(err)
	}
	r.opt = ProviderOptions{Dir: filepath.Join(r.dir, "state"), Pool: r.pool, Meter: NewMeter("", 0, 0, nil, nil), Logf: t.Logf}
	for _, h := range owners {
		r.opt.Owners = append(r.opt.Owners, Owner{h.DeviceKey(), 32 << 20})
	}
	key, err := ProviderKey(r.opt.Dir)
	if err != nil {
		t.Fatal(err)
	}
	r.opt.Connect = Connector{Key: key}
	if mod != nil {
		mod(&r.opt)
	}
	if r.p, err = NewProvider(r.opt); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dl, err := listenDevices(ln, key, 8)
	if err != nil {
		t.Fatal(err)
	}
	r.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { r.p.Handler().ServeHTTP(w, q) }), ConnContext: connPeer}
	go func() { _ = r.srv.Serve(dl) }()
	t.Cleanup(func() { _ = r.srv.Close(); _ = ln.Close() })
	r.peer = Peer{key.Public().(ed25519.PublicKey), ln.Addr().String()}
	return r
}

func setProviders(t *testing.T, h *Home, copies int, rigs ...*rig) {
	t.Helper()
	p := Providers{Copies: copies}
	for _, r := range rigs {
		p.Peers = append(p.Peers, r.peer.String())
	}
	if err := h.SetProviders(p); err != nil {
		t.Fatal(err)
	}
}

func siteFolder(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, c := range files {
		p := filepath.Join(d, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func allOK(t *testing.T, rs []Report, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if !r.OK {
			t.Fatalf("provider not in order: %+v", r)
		}
	}
}

// browse asks a web handler for host and path.
func browse(h http.Handler, method, host, path string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func code(err error) string {
	var r *RefusedError
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

func TestSitePublishedServedAndRolledBack(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	r := startRig(t, nil, h)
	setProviders(t, h, 1, r)
	big := strings.Repeat("0123456789abcdef", (SiteChunk*2+100)/16) // three blocks
	s, err := h.Publish("my-site", siteFolder(t, map[string]string{"index.html": "<h1>one</h1>", "docs/index.html": "docs", "about.html": "about",
		"404.html": "gone", "big.txt": big, ".env": "HIDDEN=1", ".well-known/security.txt": "Contact: x"}), PublishOptions{Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
	web := r.p.WebHandler("sites.example.org", 8)
	host := s.ID + ".sites.example.org"
	// A person's own name shows the site its DNS proves, and only the proxy on this computer may ask (DSV-14).
	r.p.lookupTXT = func(context.Context, string) ([]string, error) { return []string{"nexus-site=" + s.ID}, nil }
	named := r.p.WebHandler("sites.example.org", 8, "www.example.net")
	if w := browse(named, "GET", "www.example.net", "/"); w.Code != 200 || w.Body.String() != "<h1>one</h1>" {
		t.Errorf("own name: %d %.40q", w.Code, w.Body.String())
	}
	if w := browse(named, "GET", "other.example.net", "/"); w.Code != 404 {
		t.Errorf("a name that is not listed: %d", w.Code)
	}
	for _, c := range []struct {
		path, body string
		status     int
	}{{"/", "<h1>one</h1>", 200}, {"/docs/", "docs", 200}, {"/about", "about", 200}, {"/big.txt", big, 200}, {"/nothing", "gone", 404},
		{"/.env", "gone", 404}, {"/../../state/provider.key", "gone", 404}, {"/.well-known/security.txt", "Contact: x", 200}} {
		if w := browse(web, "GET", host, c.path); w.Code != c.status || w.Body.String() != c.body {
			t.Errorf("%s: got %d %.40q", c.path, w.Code, w.Body.String())
		}
	}
	w := browse(web, "GET", host, "/")
	if w.Header().Get("Content-Security-Policy") != SitePolicy || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("headers: %v", w.Header())
	}
	if w := browse(web, "GET", host, "/", "If-None-Match", w.Header().Get("ETag")); w.Code != 304 {
		t.Errorf("ETag not honoured: %d", w.Code)
	}
	// A range over a block border.
	if w := browse(web, "GET", host, "/big.txt", "Range", "bytes=262140-262149"); w.Code != 206 || w.Body.String() != big[262140:262150] {
		t.Errorf("range: %d %q", w.Code, w.Body.String())
	}
	if w := browse(web, "GET", host, "/docs"); w.Code != 308 || w.Header().Get("Location") != "/docs/" {
		t.Errorf("redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := browse(web, "POST", host, "/"); w.Code != 405 {
		t.Errorf("POST: %d", w.Code)
	}
	for _, other := range []string{"x.sites.example.org", s.ID + ".evil.example", s.ID} {
		if w := browse(web, "GET", other, "/"); w.Code != 404 {
			t.Errorf("host %s: %d", other, w.Code)
		}
	}
	// Second release, then back to the first.
	if _, err = h.Publish("my-site", siteFolder(t, map[string]string{"index.html": "two"}), PublishOptions{Days: 30}); err != nil {
		t.Fatal(err)
	}
	rs, err = h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
	if w := browse(web, "GET", host, "/"); w.Body.String() != "two" {
		t.Errorf("second release not shown: %q", w.Body.String())
	}
	back, err := h.Rollback("my-site", 1, 30)
	if err != nil || back.Releases[2].Seq != 3 {
		t.Fatalf("rollback: %v %+v", err, back.Releases)
	}
	rs, err = h.Push(ctx, h.Connector(nil))
	allOK(t, rs, err)
	if w := browse(web, "GET", host, "/"); w.Body.String() != "<h1>one</h1>" {
		t.Errorf("rollback not shown: %q", w.Body.String())
	}
	// The provider refuses the old head, also after a restart.
	p2, err := NewProvider(r.opt)
	if err != nil {
		t.Fatal(err)
	}
	r.p = p2
	c := h.Connector(nil).NewClient(r.peer)
	defer c.Close()
	if err := c.Hold(ctx, s.ID, s.Head, nil, nil); code(err) != "older_release" {
		t.Errorf("old release accepted: %v", err)
	}
	if w := browse(p2.WebHandler("localhost", 8), "GET", s.ID+".localhost:7744", "/"); w.Body.String() != "<h1>one</h1>" {
		t.Errorf("site lost after a restart: %d %q", w.Code, w.Body.String())
	}
	// Past its end date a release is not shown any more.
	r.opt.Now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	p3, err := NewProvider(r.opt)
	if err != nil {
		t.Fatal(err)
	}
	if w := browse(p3.WebHandler("localhost", 8), "GET", s.ID+".localhost", "/"); w.Code != 410 {
		t.Errorf("ended release shown: %d", w.Code)
	}
}

func TestOnePageAppFallback(t *testing.T) {
	h := newHome(t)
	s, err := h.Publish("app", siteFolder(t, map[string]string{"index.html": "app", "a.js": "1"}), PublishOptions{Days: 1, Fallback: "index.html"})
	if err != nil {
		t.Fatal(err)
	}
	_, web, err := h.Preview("app", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if w := browse(web, "GET", s.ID+".localhost", "/orders/7"); w.Code != 200 || w.Body.String() != "app" {
		t.Errorf("fallback: %d %q", w.Code, w.Body.String())
	}
	if w := browse(web, "HEAD", s.ID+".localhost", "/a.js"); w.Code != 200 || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d %q", w.Code, w.Body.String())
	}
}

func TestPublishStopsOnSecretsAndLinks(t *testing.T) {
	h := newHome(t)
	key := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("QUJD", 20) + "\n"
	d := siteFolder(t, map[string]string{"index.html": "x", "js/config.js": key})
	var fs *FoundSecrets
	if _, err := h.Publish("s", d, PublishOptions{Days: 1}); !errors.As(err, &fs) || fs.Findings[0].Path != "js/config.js" || strings.Contains(err.Error(), "QUJD") {
		t.Fatalf("secret not stopped, or shown: %v", err)
	}
	if _, err := h.Publish("s", d, PublishOptions{Days: 1, Reviewed: []string{"js/config.js"}}); err != nil {
		t.Fatalf("reviewed file refused: %v", err)
	}
	if err := os.Symlink("/etc/hostname", filepath.Join(d, "link.txt")); err != nil {
		t.Skip("no links on this system")
	}
	if _, err := h.Publish("s", d, PublishOptions{Days: 1, Reviewed: []string{"js/config.js"}}); err == nil {
		t.Fatal("a link was published")
	}
}

func TestPrivateFilesAcrossProviders(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	a, b, c := startRig(t, nil, h), startRig(t, nil, h), startRig(t, nil, h)
	setProviders(t, h, 2, a, b, c)
	plain := bytes.Repeat([]byte("a very private line of text\n"), 200_000) // 5.6 MB, six blocks
	if _, err := h.Put("diary.txt", bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Put("empty", strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	con := h.Connector(nil)
	rs, err := h.Push(ctx, con)
	allOK(t, rs, err)
	rs, err = h.Check(ctx, con, 50)
	allOK(t, rs, err)
	// Each block is on exactly two providers, and no provider can find the text in what it holds.
	v, _ := h.vault()
	cs, _ := parseCIDs(v.Files[0].Blocks)
	for _, cid := range cs {
		n := 0
		for _, r := range []*rig{a, b, c} {
			if blk, ok := r.pool.Read(cid); ok {
				n++
				if bytes.Contains(blk, []byte("private")) {
					t.Fatal("a provider can read the file")
				}
			}
		}
		if n != 2 {
			t.Errorf("block on %d providers, want 2", n)
		}
	}
	// A new computer that has only the secret, with one provider gone.
	_ = b.srv.Close()
	h2 := newHome(t)
	sec, _ := os.ReadFile(filepath.Join(h.dir, secretFile))
	if err := os.WriteFile(filepath.Join(h2.dir, secretFile), sec, 0o600); err != nil {
		t.Fatal(err)
	}
	if h2, err = OpenHome(h2.dir, false); err != nil {
		t.Fatal(err)
	}
	var src []*Client
	for _, r := range []*rig{b, a, c} {
		src = append(src, h2.Connector(nil).NewClient(r.peer))
	}
	if n, err := h2.Recover(ctx, src); err != nil || n != 2 {
		t.Fatalf("recover: %d %v", n, err)
	}
	out := filepath.Join(t.TempDir(), "diary")
	if err := h2.Fetch(ctx, "diary.txt", out, src); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, plain) {
		t.Fatal("the file came back changed")
	}
	if err := h2.Fetch(ctx, "diary.txt", out, src); err == nil {
		t.Fatal("an existing file was overwritten")
	}
	if err := h2.Fetch(ctx, "empty", out+"2", src); err != nil {
		t.Fatal(err)
	}
	// Replace the lost provider: the blocks it had get their second copy again.
	d := startRig(t, nil, h)
	setProviders(t, h, 2, a, c, d)
	rs, err = h.Push(ctx, con)
	allOK(t, rs, err)
	for _, cid := range cs {
		n := 0
		for _, r := range []*rig{a, c, d} {
			if r.pool.Has(cid) {
				n++
			}
		}
		if n < 2 {
			t.Errorf("block on %d providers after the repair", n)
		}
	}
	// Forget: the provider drops the blocks after a push and an hour.
	if err := h.Forget("diary.txt"); err != nil {
		t.Fatal(err)
	}
	if n, err := h.Tidy(); err != nil || n < len(cs) {
		t.Fatalf("tidy removed %d: %v", n, err)
	}
	rs, err = h.Push(ctx, con)
	allOK(t, rs, err)
	a.p.opt.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := a.p.Clean(); err != nil {
		t.Fatal(err)
	}
	for _, cid := range cs {
		if a.pool.Has(cid) {
			t.Error("a forgotten block stayed")
		}
	}
	allOK(t, must(h.Check(ctx, con, 50)), nil)
}

func must(rs []Report, err error) []Report {
	if err != nil {
		panic(err)
	}
	return rs
}

func TestCheckFindsAProviderThatLostOrChangedBlocks(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	r := startRig(t, nil, h)
	setProviders(t, h, 1, r)
	if _, err := h.Put("f", bytes.NewReader(make([]byte, 3<<20))); err != nil {
		t.Fatal(err)
	}
	con := h.Connector(nil)
	allOK(t, must(h.Push(ctx, con)), nil)
	v, _ := h.vault()
	lost, _ := sharestore.ParseCID(v.Files[0].Blocks[1])
	if err := os.WriteFile(filepath.Join(r.dir, "a", blockDir, lost.String()), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := must(h.Check(ctx, con, 1000))
	if rs[0].OK || rs[0].Good != rs[0].Asked-1 {
		t.Fatalf("a changed block was not found: %+v", rs[0])
	}
	allOK(t, must(h.Push(ctx, con)), nil) // pushing again is the repair
	allOK(t, must(h.Check(ctx, con, 1000)), nil)
}

func TestWhoMayDoWhat(t *testing.T) {
	ctx := t.Context()
	h, other, stranger := newHome(t), newHome(t), newHome(t)
	r := startRig(t, nil, h, other)
	setProviders(t, h, 1, r)
	if _, err := h.Put("f", strings.NewReader("text")); err != nil {
		t.Fatal(err)
	}
	s, err := h.Publish("pub", siteFolder(t, map[string]string{"index.html": "hello"}), PublishOptions{Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	v, _ := h.vault()
	vh, _ := OpenHead(v.Head, 0)
	private, _ := sharestore.ParseCID(v.Files[0].Blocks[0])
	block, _ := h.store.Read(private)
	pub := sharestore.CIDOf(sharestore.CodecRaw, []byte("hello"))

	co, cs := other.Connector(nil).NewClient(r.peer), stranger.Connector(nil).NewClient(r.peer)
	for name, c := range map[string]*Client{"other owner": co, "stranger": cs} {
		if b, err := c.Get(ctx, pub); err != nil || string(b) != "hello" {
			t.Errorf("%s: public block refused: %v", name, err)
		}
		if have, err := c.Have(ctx, []sharestore.CID{private, pub}); err != nil || have[0] || !have[1] {
			t.Errorf("%s: learned about a private block: %v %v", name, have, err)
		}
		if _, err := c.Get(ctx, private); !errors.Is(err, errNotHeld) {
			t.Errorf("%s: read a private block: %v", name, err)
		}
		if _, err := c.Head(ctx, vh.ID); code(err) != "not_held" {
			t.Errorf("%s: read a private list's head: %v", name, err)
		}
		if err := c.Drop(ctx, s.ID); code(err) != "not_held" {
			t.Errorf("%s: dropped another person's site: %v", name, err)
		}
	}
	if err := cs.Put(ctx, private, block); code(err) != "not_an_owner" {
		t.Errorf("a stranger stored a block: %v", err)
	}
	if err := cs.Hold(ctx, s.ID, s.Head, nil, nil); code(err) != "not_an_owner" {
		t.Errorf("a stranger made a hold: %v", err)
	}
	if err := co.Hold(ctx, s.ID, s.Head, nil, nil); code(err) != "held_for_another_key" {
		t.Errorf("another owner took over a site: %v", err)
	}
	// An owner who only knows the hash of another person's block gets no claim on it.
	mine, _ := SignHead(other.secret.Vault(), Head{Kind: KindVault, Seq: 1, At: time.Now().Unix(), Until: time.Now().Unix() + 1000, List: []string{private.String()}})
	if err := co.Hold(ctx, SiteID(other.secret.Vault().Public().(ed25519.PublicKey)), mine, nil, nil); code(err) != "blocks_missing" {
		t.Errorf("a hash was enough to claim a block: %v", err)
	}
	if err := co.Put(ctx, private, []byte("something else")); code(err) != "bad_block" {
		t.Errorf("wrong content accepted: %v", err)
	}
	if err := co.Hold(ctx, "../../x", s.Head, nil, nil); err == nil {
		t.Error("a path was accepted as an id")
	}
	// A vault is never shown on the web.
	if w := browse(r.p.WebHandler("localhost", 4), "GET", vh.ID+".localhost", "/"); w.Code != 404 {
		t.Errorf("a private list is on the web: %d", w.Code)
	}
}

func TestSpacePerOwner(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Owners[0].MaxBytes = 2<<20 + 5000 }, h)
	setProviders(t, h, 1, r)
	if _, err := h.Put("two", bytes.NewReader(make([]byte, 2*sealPlain))); err != nil {
		t.Fatal(err)
	}
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	if _, err := h.Put("more", bytes.NewReader(make([]byte, sealPlain))); err != nil {
		t.Fatal(err)
	}
	if rs := must(h.Push(ctx, h.Connector(nil))); rs[0].OK || !strings.Contains(rs[0].Error, "owner_full") {
		t.Fatalf("the cap did not hold: %+v", rs[0])
	}
	c := h.Connector(nil).NewClient(r.peer)
	if st, err := c.Status(ctx); err != nil || st.Used > st.Limit || !st.Open {
		t.Errorf("status %+v %v", st, err)
	}
}

func TestFollowKeepsASiteOnline(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	home := startRig(t, nil, h)
	setProviders(t, h, 1, home)
	s, err := h.Publish("site", siteFolder(t, map[string]string{"index.html": "v1"}), PublishOptions{Days: 9})
	if err != nil {
		t.Fatal(err)
	}
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	edge := startRig(t, func(o *ProviderOptions) {
		o.Follows = []Follow{{Site: s.ID, From: []string{home.peer.String()}, MaxBytes: 1 << 20}}
	})
	edge.p.FollowOnce(ctx)
	web := edge.p.WebHandler("localhost", 4)
	if w := browse(web, "GET", s.ID+".localhost", "/"); w.Body.String() != "v1" {
		t.Fatalf("not copied: %d %q", w.Code, w.Body.String())
	}
	if _, err = h.Publish("site", siteFolder(t, map[string]string{"index.html": "v2"}), PublishOptions{Days: 9}); err != nil {
		t.Fatal(err)
	}
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	edge.p.FollowOnce(ctx)
	_ = home.srv.Close() // the owner and the first provider are gone
	edge.p.FollowOnce(ctx)
	if w := browse(web, "GET", s.ID+".localhost", "/"); w.Body.String() != "v2" {
		t.Fatalf("not kept: %d %q", w.Code, w.Body.String())
	}
	// A site that is too large, or refused, is not copied.
	small := startRig(t, func(o *ProviderOptions) {
		o.Follows = []Follow{{Site: s.ID, From: []string{edge.peer.String()}, MaxBytes: 1}}
	})
	small.p.FollowOnce(ctx)
	refused := startRig(t, func(o *ProviderOptions) {
		o.Follows = []Follow{{Site: s.ID, From: []string{edge.peer.String()}, MaxBytes: 1 << 20}}
		o.Refused = []string{s.ID}
	})
	refused.p.FollowOnce(ctx)
	for r, want := range map[*rig]int{small: 404, refused: 451} {
		if w := browse(r.p.WebHandler("localhost", 4), "GET", s.ID+".localhost", "/"); w.Code != want {
			t.Errorf("shown although not wanted: %d", w.Code)
		}
	}
}

// TestFollowedSiteCannotExposePrivateBlocks: a site whose release names the hash of somebody's private block must not make a
// provider that holds both give that block to everybody.
func TestFollowedSiteCannotExposePrivateBlocks(t *testing.T) {
	ctx, victim, evil := t.Context(), newHome(t), newHome(t)
	far := startRig(t, nil, evil)
	near := startRig(t, func(o *ProviderOptions) {}, victim)
	setProviders(t, victim, 1, near)
	if _, err := victim.Put("f", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	allOK(t, must(victim.Push(ctx, victim.Connector(nil))), nil)
	v, _ := victim.vault()
	private, _ := sharestore.ParseCID(v.Files[0].Blocks[0])
	raw, _ := json.Marshal(Release{Format: siteFormat, Files: []File{{Path: "a", Size: 17, Type: defaultType, Blocks: []string{private.String()}}}})
	list, err := evil.storeList(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	head, err := SignHead(evil.secret.Site("x"), Head{Kind: KindSite, Seq: 1, At: now, Until: now + 9999, List: list, Size: 17})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := OpenHead(head, now)
	// far shows a head whose list is there but whose file block is not, as a hostile provider could.
	cid, _ := sharestore.ParseCID(list[0])
	if err := far.pool.Write(cid, raw); err != nil {
		t.Fatal(err)
	}
	far.p.put(h.ID, &hold{Owner: followed, Head: head, head: h, cids: []sharestore.CID{cid}})
	near.p.opt.Follows = []Follow{{Site: h.ID, From: []string{far.peer.String()}, MaxBytes: 1 << 20}}
	near.p.FollowOnce(ctx)
	if (view{near.p, "somebody"}).Has(private) {
		t.Fatal("a private block became public")
	}
}

func TestHostileProvider(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	key := h.secret.Site("other")
	answer := []byte{sharestore.StatusOK, 'n', 'o'}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dl, err := listenDevices(ln, key, 4)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, "\x1b[31mforeign text\nwith lines")
			return
		}
		_, _ = w.Write(answer)
	})}
	go func() { _ = srv.Serve(dl) }()
	defer srv.Close()
	peer := Peer{key.Public().(ed25519.PublicKey), ln.Addr().String()}
	c := h.Connector(nil).NewClient(peer)
	want := sharestore.CIDOf(sharestore.CodecRaw, []byte("yes"))
	if _, err := c.Get(ctx, want); !errors.Is(err, errForged) {
		t.Errorf("forged block accepted: %v", err)
	}
	if err := c.Put(ctx, want, []byte("yes")); err == nil || strings.Contains(err.Error(), "foreign") {
		t.Errorf("foreign text passed on: %v", err)
	}
	if _, err := c.Have(ctx, []sharestore.CID{want}); err == nil {
		t.Error("wrong answer accepted")
	}
	// A provider with another key than the one the owner wrote down is not talked to.
	peer.Key = h.secret.Site("third").Public().(ed25519.PublicKey)
	if _, err := h.Connector(nil).NewClient(peer).Get(ctx, want); err == nil || errors.Is(err, errForged) {
		t.Errorf("wrong key accepted: %v", err)
	}
	// Ordinary TLS clients, without a key of their own, do not get in.
	raw, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{peerALPN}}) // test: the server must refuse us
	if err == nil {
		_, _ = raw.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _ := raw.Read(make([]byte, 1)); n > 0 {
			t.Error("a client without a key got an answer")
		}
	}
}

// startRelay runs a relay with a self-signed certificate and returns its URL with the pin.
func startRelay(t *testing.T, ctx context.Context) string {
	t.Helper()
	cert, pin, err := reach.LoadOrCreateRelayCert(filepath.Join(t.TempDir(), "relay"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r, err := reach.NewRelay(reach.RelayConfig{Name: "127.0.0.1", TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.Serve(ctx, ln) }()
	return reach.PinnedRelayURL("127.0.0.1", ln.Addr().(*net.TCPAddr).Port, pin)
}

// TestThroughARelayFromSettings is the whole way a person at home goes: two providers started from settings files, reached only
// through a relay; one takes the owner's files, the other follows the site from the first and shows it to browsers.
func TestThroughARelayFromSettings(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, h := startRelay(t, ctx), newHome(t)
	start := func(name string, extra map[string]any) Running {
		dir := t.TempDir()
		set := map[string]any{"state": filepath.Join(dir, "state"), "listen": "127.0.0.1:0", "relays": []string{relay}, "hole_punching": false,
			"folders": []Folder{{filepath.Join(dir, "disk"), 64 << 20}}, "keep_free_bytes": 1 << 20}
		for k, v := range extra {
			set[k] = v
		}
		b, _ := json.Marshal(set)
		file := filepath.Join(dir, "p2phost.json")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := ReadSettings(file)
		if err != nil {
			t.Fatal(err)
		}
		up, end := make(chan Running, 1), make(chan error, 1)
		go func() {
			end <- Serve(ctx, s, func(f string, a ...any) { t.Logf(name+" "+f, a...) }, func(r Running) { up <- r })
		}()
		t.Cleanup(func() { cancel(); <-end }) // before the test's log closes
		select {
		case r := <-up:
			return r
		case err := <-end:
			end <- err
			t.Fatal(err)
		}
		return Running{}
	}
	first := start("first", map[string]any{"owners": []Owner{{h.DeviceKey(), 32 << 20}}})
	if err := h.SetProviders(Providers{Copies: 1, Peers: []string{first.Key + "@relay"}, Relays: []string{relay}}); err != nil {
		t.Fatal(err)
	}
	d, err := RelayDialer([]string{relay}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	con := h.Connector(d)
	s, err := h.Publish("home", siteFolder(t, map[string]string{"index.html": "from home"}), PublishOptions{Days: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Put("photo", bytes.NewReader(make([]byte, 2<<20))); err != nil {
		t.Fatal(err)
	}
	var rs []Report
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) { // the tunnel needs a moment
		if rs, err = h.Push(ctx, con); err != nil || rs[0].OK || time.Now().After(end) {
			break
		}
	}
	allOK(t, rs, err)
	allOK(t, must(h.Check(ctx, con, 20)), nil)
	edge := start("edge", map[string]any{"follow": []Follow{{s.ID, []string{first.Key + "@relay"}, 1 << 20}},
		"web": WebSettings{Listen: "127.0.0.1:0"}})
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+edge.Web+"/", nil)
	req.Host = s.ID + ".localhost"
	var body []byte
	for end := time.Now().Add(20 * time.Second); string(body) != "from home" && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	if string(body) != "from home" {
		t.Fatalf("the site did not arrive: %q", body)
	}
}

func TestHeadReaderIsStrict(t *testing.T) {
	h := newHome(t)
	key := h.secret.Site("a")
	list := []string{sharestore.CIDOf(sharestore.CodecRaw, []byte("x")).String()}
	good, err := SignHead(key, Head{Kind: KindSite, Seq: 5, At: 1000, Until: 2000, List: list})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenHead(good, 1500); err != nil {
		t.Fatal(err)
	}
	for now, want := range map[int64]string{2000: "head_expired", 1000 - clockSkew - 1: "head_from_future"} {
		if _, err := OpenHead(good, now); err == nil || err.Error() != want {
			t.Errorf("now %d: %v", now, err)
		}
	}
	resign := func(text string) []byte {
		b, _ := json.Marshal(signedHead{text, b64(ed25519.Sign(key, []byte(headDomain+text)))})
		return b
	}
	var env signedHead
	_ = json.Unmarshal(good, &env)
	if _, err := OpenHead(resign(env.Head), 1500); err != nil {
		t.Fatalf("the test's own signing is wrong: %v", err)
	}
	noDomain, _ := json.Marshal(signedHead{env.Head, b64(ed25519.Sign(key, []byte(env.Head)))})
	for name, raw := range map[string][]byte{
		"no domain":      noDomain,
		"doubled key":    resign(strings.Replace(env.Head, `"seq":5`, `"seq":9,"seq":5`, 1)),
		"spaces":         resign(strings.Replace(env.Head, `"seq":5`, `"seq": 5`, 1)),
		"unknown field":  resign(strings.Replace(env.Head, `"seq":5`, `"seq":5,"x":1`, 1)),
		"seq zero":       resign(strings.Replace(env.Head, `"seq":5`, `"seq":0`, 1)),
		"too long life":  resign(strings.Replace(env.Head, `"until":2000`, `"until":99999999`, 1)),
		"other kind":     resign(strings.Replace(env.Head, `"kind":"site"`, `"kind":"page"`, 1)),
		"changed":        []byte(strings.Replace(string(good), `\"seq\":5`, `\"seq\":6`, 1)),
		"trailing":       append(bytes.Clone(good), "{}"...),
		"other key":      resign(strings.Replace(env.Head, SiteID(key.Public().(ed25519.PublicKey)), SiteID(h.secret.Vault().Public().(ed25519.PublicKey)), 1)),
		"empty":          nil,
		"too big":        bytes.Repeat([]byte(" "), maxHeadBytes+1),
		"dag-pb in list": resign(strings.Replace(env.Head, list[0], sharestore.CIDOf(sharestore.CodecDagPB, []byte("x")).String(), 1)),
	} {
		if _, err := OpenHead(raw, 1500); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReleaseReaderIsStrict(t *testing.T) {
	c := sharestore.CIDOf(sharestore.CodecRaw, []byte("x")).String()
	f := func(p string) File {
		return File{Path: p, Size: 1, Type: "text/html; charset=utf-8", Blocks: []string{c}}
	}
	try := func(r Release) error {
		r.Format = siteFormat
		b, _ := json.Marshal(r)
		_, err := ParseRelease(b)
		return err
	}
	if err := try(Release{Files: []File{f("a/ü.html"), f("index.html")}, NotFound: "index.html"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "/a", "../a", "a/../b", "a//b", "a/", ".", "a\\b", "c:x", "a\nb", "a\x00", "a\u202eb", strings.Repeat("a", 513)} {
		if try(Release{Files: []File{f(p)}}) == nil {
			t.Errorf("path %q accepted", p)
		}
	}
	if CheckPath("\xff") == nil {
		t.Error("a name that is not UTF-8 was accepted")
	}
	size, typ, few := f("a"), f("a"), f("a")
	size.Size, typ.Type, few.Blocks = -1, "text/html\r\nSet-Cookie: x=1", nil
	for name, r := range map[string]Release{"none": {}, "size": {Files: []File{size}}, "type": {Files: []File{typ}}, "blocks": {Files: []File{few}},
		"order": {Files: []File{f("b"), f("a")}}, "twice": {Files: []File{f("a"), f("a")}}, "missing page": {Files: []File{f("a")}, NotFound: "b"},
		"both pages": {Files: []File{f("a")}, NotFound: "a", Fallback: "a"}} {
		if try(r) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSealedFileRefusesEveryChange(t *testing.T) {
	blocks := map[sharestore.CID][]byte{}
	put := func(c sharestore.CID, b []byte) error { blocks[c] = bytes.Clone(b); return nil }
	get := func(c sharestore.CID) ([]byte, error) { return blocks[c], nil }
	for _, n := range []int{0, 1, sealPlain - 1, sealPlain, sealPlain + 1, 2 * sealPlain} {
		in := bytes.Repeat([]byte{7}, n)
		key, cs, size, err := sealTo(bytes.NewReader(in), put)
		if err != nil || size != int64(n) || int64(len(cs)) != max(1, blocksFor(int64(n), sealPlain)) {
			t.Fatalf("%d bytes: %d blocks, size %d, %v", n, len(cs), size, err)
		}
		var out bytes.Buffer
		if err := openTo(&out, key, cs, get); err != nil || !bytes.Equal(out.Bytes(), in) {
			t.Fatalf("%d bytes did not come back: %v", n, err)
		}
	}
	key, cs, _, _ := sealTo(bytes.NewReader(make([]byte, 2*sealPlain+9)), put)
	other, _, _, _ := sealTo(strings.NewReader("x"), put)
	for name, c := range map[string]struct {
		key []byte
		cs  []sharestore.CID
	}{"swapped": {key, []sharestore.CID{cs[1], cs[0], cs[2]}}, "cut off": {key, cs[:2]}, "one left out": {key, []sharestore.CID{cs[0], cs[2]}},
		"longer": {key, append(append([]sharestore.CID{}, cs...), cs[2])}, "other key": {other, cs}} {
		if openTo(io.Discard, c.key, c.cs, get) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s := Secret{1}
	sealed, err := s.sealList([]byte("list"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := s.openList(sealed); err != nil || string(b) != "list" {
		t.Fatal("list did not come back")
	}
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, err := s.openList(bad); err == nil {
			t.Fatalf("changed byte %d accepted", i)
		}
	}
	if _, err := (Secret{2}).openList(sealed); err == nil {
		t.Error("another secret opened the list")
	}
}

func TestHours(t *testing.T) {
	at := func(s string) time.Time { x, _ := time.Parse("2006-01-02 15:04", s); return x } // 2026-12-25 is a Friday
	for _, c := range []struct {
		w, t string
		open bool
	}{{"mon-fri 18:00-08:00", "2026-12-25 19:00", true}, {"mon-fri 18:00-08:00", "2026-12-26 07:59", true}, {"mon-fri 18:00-08:00", "2026-12-26 08:00", false},
		{"mon-fri 18:00-08:00", "2026-12-27 07:00", false}, {"mon-fri 18:00-08:00", "2026-12-28 07:00", false}, {"sat,sun 09:30-23:00", "2026-12-26 09:30", true},
		{"daily 00:00-24:00", "2026-12-26 23:59", true}, {"fri-mon 10:00-11:00", "2026-12-27 10:30", true}, {"fri-mon 10:00-11:00", "2026-12-29 10:30", false}} {
		w, err := lendlimits.ParseWindow(c.w)
		if err != nil || w.Open(at(c.t)) != c.open {
			t.Errorf("%s at %s: %v", c.w, c.t, err)
		}
	}
	for _, s := range []string{"", "daily", "daily 8:00-9:00", "daily 24:00-08:00", "daily 08:00-08:00", "noday 08:00-09:00", "mon- 08:00-09:00", "daily 08:00-25:00"} {
		if _, err := lendlimits.ParseWindow(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestMeterBudgetSpeedAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	file := filepath.Join(t.TempDir(), "sent.json")
	m := NewMeter(file, 1000, 100, nil, clock)
	if w, ok := m.take(600); !ok || w != 0 {
		t.Fatal("first bytes held back")
	}
	if w, ok := m.take(200); !ok || w != 6*time.Second {
		t.Fatalf("speed: %v %v", w, ok)
	}
	if _, ok := m.take(300); ok {
		t.Fatal("budget passed")
	}
	m.Save()
	if m = NewMeter(file, 1000, 0, nil, clock); m.Left() != 200 {
		t.Fatalf("a restart gave the budget again: %d left", m.Left())
	}
	now = now.Add(24 * time.Hour)
	if m.Left() != 1000 {
		t.Fatal("no new budget on a new day")
	}
}

func TestDailyBudgetClosesTheProvider(t *testing.T) {
	ctx, h := t.Context(), newHome(t)
	r := startRig(t, func(o *ProviderOptions) { o.Meter = NewMeter("", 1500, 0, nil, nil) }, h)
	setProviders(t, h, 1, r)
	s, err := h.Publish("s", siteFolder(t, map[string]string{"index.html": strings.Repeat("a", 1000)}), PublishOptions{Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	allOK(t, must(h.Push(ctx, h.Connector(nil))), nil)
	web := r.p.WebHandler("localhost", 4)
	if w := browse(web, "GET", s.ID+".localhost", "/"); w.Code != 200 || w.Body.Len() != 1000 {
		t.Fatalf("first visit: %d", w.Code)
	}
	browse(web, "GET", s.ID+".localhost", "/") // passes the budget and is cut off
	if left := r.opt.Meter.Left(); left > 500 {
		t.Fatalf("%d left", left)
	}
}

func TestPoolKeepsSpaceFree(t *testing.T) {
	d := t.TempDir()
	p, err := OpenPool([]Folder{{filepath.Join(d, "one"), 1 << 20}, {filepath.Join(d, "two"), 1 << 20}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "one", "mine.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(b byte) (sharestore.CID, error) {
		x := bytes.Repeat([]byte{b}, 700<<10)
		c := sharestore.CIDOf(sharestore.CodecRaw, x)
		return c, p.Write(c, x)
	}
	for i, want := range []bool{true, true, false} { // one per folder, then both are full
		if _, err := write(byte(i)); (err == nil) != want {
			t.Errorf("block %d: %v", i, err)
		}
	}
	for _, free := range []int64{99, -1} { // too little, and unknown
		p, _ := OpenPool([]Folder{{filepath.Join(d, "three"), 1 << 20}}, 100)
		p.free = func(string) int64 { return free }
		if err := p.Write(sharestore.CIDOf(sharestore.CodecRaw, nil), nil); err == nil {
			t.Errorf("written with %d bytes free", free)
		}
	}
	for _, bad := range [][]Folder{nil, {{"relative", 1 << 20}}, {{d, 1}}, {{d, 1 << 20}, {d + "/", 1 << 20}}} {
		if _, err := OpenPool(bad, 0); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestSettingsFailClosed(t *testing.T) {
	d := t.TempDir()
	try := func(s string) error {
		f := filepath.Join(d, "s.json")
		_ = os.WriteFile(f, []byte(s), 0o600)
		_, err := ReadSettings(f)
		return err
	}
	st := `"state":` + string(mustJSON(filepath.Join(d, "state")))
	if err := try(`{` + st + `}`); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`{}`, `{"state":"x"}`, `{` + st + `,"ownrs":[]}`, `{` + st + `,"upload_per_day_bytes":-1}`, `{` + st + `,"upload_bytes_per_second":5}`,
		`{` + st + `,"web":{"listen":"0.0.0.0:80"}}`, `{` + st + `,"web":{"listen":":80"}}`, `{` + st + `,"web":{"cert_file":"x"}}`, `{` + st + `,"web":{"domain":"a b"}}`} {
		if try(s) == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
func b64(b []byte) string   { s, _ := json.Marshal(b); return strings.Trim(string(s), `"`) }

// TestVectors pins the formats, so that a program in another language can be checked against the same file.
func TestVectors(t *testing.T) {
	var sec Secret
	for i := range sec {
		sec[i] = byte(i)
	}
	key := sec.Site("example")
	file := []byte("<!doctype html><title>x</title>")
	rel, _ := json.Marshal(Release{Format: siteFormat, Files: []File{{"index.html", int64(len(file)), "text/html; charset=utf-8",
		[]string{sharestore.CIDOf(sharestore.CodecRaw, file).String()}}}})
	list := sharestore.CIDOf(sharestore.CodecRaw, rel).String()
	head, err := SignHead(key, Head{Kind: KindSite, Seq: 7, At: 1_800_000_000, Until: 1_800_086_400, List: []string{list}, Size: int64(len(file))})
	if err != nil {
		t.Fatal(err)
	}
	g, _ := newGCM(bytes.Repeat([]byte{9}, 32))
	got := map[string]string{
		"secret_hex": hex.EncodeToString(sec[:]), "device_key_hex": hex.EncodeToString(sec.Device().Public().(ed25519.PublicKey)),
		"site_name": "example", "site_id": SiteID(key.Public().(ed25519.PublicKey)),
		"release": string(rel), "release_cid": list, "head": string(head),
		"sealed_key_hex": hex.EncodeToString(bytes.Repeat([]byte{9}, 32)), "sealed_plain": "hello",
		"sealed_block_hex": hex.EncodeToString(g.Seal(nil, blockNonce(0, true), []byte("hello"), []byte(sealAAD))),
	}
	p := filepath.Join("testdata", "vectors.json")
	if *update {
		b, _ := json.MarshalIndent(got, "", "  ")
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]string
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	for k, v := range got {
		if want[k] != v {
			t.Errorf("%s changed:\n got %s\nwant %s", k, v, want[k])
		}
	}
}

func FuzzForeignRecords(f *testing.F) {
	f.Add([]byte(`{"head":"{}","sig":""}`))
	f.Add([]byte(`{"format":"nexus-site-v1","files":[{"path":"a","size":0,"type":"text/csv; charset=utf-8","blocks":[]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = OpenHead(b, 1)
		if r, err := ParseRelease(b); err == nil {
			x := newSiteIndex(Head{}, r)
			x.find("/" + r.Files[0].Path)
		}
		_, _ = ParsePeer(string(b))
		_, _ = lendlimits.ParseWindow(string(b))
	})
}
