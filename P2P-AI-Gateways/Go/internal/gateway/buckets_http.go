package gateway

// buckets_http.go -- DSV-04 and DSV-06: file storage for apps over HTTP (docs/features/file-buckets.md).
//
// Purpose: an app with an API key of this gateway keeps files in named buckets. The gateway encrypts every file, and
// providers chosen by the operator keep the copies. Off unless GATEWAY_BUCKETS=true. The engine is package bucketstore.
//
//	GET, POST          /v1/buckets                        list; make {name, public?}
//	GET, PATCH, DELETE /v1/buckets/{bucket}               one bucket; {public}; delete (?force=true with its files)
//	GET                /v1/buckets/{bucket}/files         list: ?prefix= &folders=true &after= &limit=
//	GET, HEAD, PUT, DELETE  /v1/buckets/{bucket}/files/{name...}
//	POST               /v1/buckets/{bucket}/uploads       start a resumable upload (tus 1.0.0)
//	POST, DELETE       /v1/buckets/{bucket}/links         make a signed link; end all links of the bucket
//	HEAD, PATCH, DELETE, OPTIONS  /v1/bucket-uploads?u=   go on with an upload; the token in the address is the permission
//	GET, HEAD, PUT, POST, OPTIONS /v1/bucket-links?t=     use a signed link
//	GET, HEAD, OPTIONS /v1/bucket-public/{id}/{name...}   a file of a public bucket
//	GET                /v1/admin/buckets                  all buckets, use of storage, state of the providers
//	DELETE             /v1/admin/buckets/{id}             remove any bucket (operator)
//
// Trust boundaries: names, types, content, link and upload tokens are UNTRUSTED.
//
// Security controls:
//   - The owner of a bucket is the id of the API key; a bucket of another key is 404 (CWE-639, OWASP API1). The feature's state
//     is shown only to callers with a key (CWE-200).
//   - Tokens travel in the query, because the access log keeps paths and never queries (logging.go; CWE-532), and answers have
//     Referrer-Policy: no-referrer (CWE-598).
//   - Uploaded content never runs on this gateway's address: only pictures, sound, video and plain text are shown, everything is
//     sandboxed and nosniff, the rest is a download (CWE-79, CWE-434). Other sites may read only the routes that take no key,
//     and no cookie or key is ever sent by the browser for them (CWE-942).
//   - Links of a deleted key stop working, and so does every upload that the key or a link began (CWE-613). Transfers at once, for
//     all and for each owner and link, and stalled connections are bounded (CWE-400).
//   - With a file scanner set (GATEWAY_SCAN_CLAMD_ADDR), a file is stored only after a clean result (NIST SI-3).
//
// Dependencies: package bucketstore of this repository's Go node module.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/uploads"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/bucketstore"
)

const (
	bucketsPerKey   = 100
	bucketKeepFree  = int64(5) << 30
	bucketTransfers = 256 // at once, over all callers
	bucketOwnerMax  = 128 // of these for the buckets of one key
	bucketLinkMax   = 2   // of these sending with one link
	bucketChangeRPS = 50  // changes a second for one key, and at once
	bucketChangeMax = 200
	bucketStall     = 60 * time.Second // longest silence of a sender or reader
	tusVersion      = "1.0.0"
)

var (
	bucketPathRe      = regexp.MustCompile(`^/v1/buckets/([a-z0-9-]{1,63})(?:/(files|uploads|links))?$`)
	bucketFileRe      = regexp.MustCompile(`(?s)^/v1/buckets/([a-z0-9-]{1,63})/files/(.+)$`)
	bucketPublicRe    = regexp.MustCompile(`(?s)^/v1/bucket-public/([0-9a-f]{32})/(.+)$`)
	bucketAdminPathRe = regexp.MustCompile(`^/v1/admin/buckets/([0-9a-f]{32})$`)
)

// bucketService is the store and its background work.
type bucketService struct {
	store    *bucketstore.Store
	ownerKey string
	changes  *RateLimiter
	cancel   context.CancelFunc
	done     chan struct{} // closed when Run ended

	mu  sync.Mutex
	all int            // transfers now
	by  map[string]int // the same for each owner and link
}

// validBucketsConfig checks the GATEWAY_BUCKETS* settings.
func validBucketsConfig(c *Config) error {
	if !c.Buckets {
		return nil
	}
	switch {
	case !filepath.IsAbs(c.BucketsDir):
		return errors.New("GATEWAY_BUCKETS=true needs GATEWAY_BUCKETS_DIR, the full path of a folder of its own")
	case c.RedisURL != "":
		// SECURITY: replicas would each have other files under the same address, so this fails closed (CWE-636).
		return errors.New("GATEWAY_BUCKETS works on one gateway only; it cannot be used with GATEWAY_REDIS_URL")
	case c.BucketsFileMaxMB < 1 || c.BucketsFileMaxMB > 100_000:
		return errors.New("GATEWAY_BUCKETS_FILE_MAX_MB must be 1-100000")
	case c.BucketsKeyMaxGB < 1 || c.BucketsKeyMaxGB > 100_000 || c.BucketsMaxGB < 1 || c.BucketsMaxGB > 100_000:
		return errors.New("GATEWAY_BUCKETS_KEY_MAX_GB and GATEWAY_BUCKETS_MAX_GB must be 1-100000")
	}
	return nil
}

// initBuckets opens the store. An unreadable folder stops the start of the gateway (CWE-636).
func (g *Gateway) initBuckets() error {
	c := &g.Cfg
	st, key, err := bucketstore.Open(c.BucketsDir, bucketstore.Options{
		FileBytes: int64(c.BucketsFileMaxMB) << 20, OwnerBytes: int64(c.BucketsKeyMaxGB) << 30, TotalBytes: int64(c.BucketsMaxGB) << 30,
		OwnerBuckets: bucketsPerKey, KeepFree: bucketKeepFree, Check: g.bucketScan, Logf: log.Printf,
		// SECURITY: the store deletes what an owner that is not OK left open, so this must answer from memory: with a
		// look-up over the network, one outage would read as "no such key" (CWE-636). validBucketsConfig refuses Redis.
		OwnerOK: func(id string) bool { return g.Keys.lookup(id) != nil }})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &bucketService{store: st, ownerKey: key, by: map[string]int{},
		changes: NewRateLimiter(bucketChangeRPS, bucketChangeMax, MonoClock, 50000), cancel: cancel, done: make(chan struct{})}
	go func() { defer close(s.done); st.Run(ctx) }() // brings the providers up to date
	g.buckets = s
	log.Printf("buckets on (owner_key=%s); keep a copy of owner.secret in GATEWAY_BUCKETS_DIR: it opens every file", key)
	return nil
}

// bucketScan is the file check of the store: the gateway's own scanner, when one is set.
func (g *Gateway) bucketScan(ctx context.Context, r io.Reader) error {
	if g.uploads == nil || g.uploads.scanner == nil {
		return nil
	}
	v, sig, err := g.uploads.scanner.Scan(ctx, r)
	switch {
	case v == uploads.VerdictInfected:
		log.Printf("buckets: a file was refused by the scanner: %q", sig)
		return bucketstore.ErrRefused
	case err != nil || v != uploads.VerdictClean:
		return bucketstore.ErrNotChecked // SECURITY: no result is not a clean result (CWE-636)
	}
	return nil
}

// close stops the background work and frees the folder. The gateway's listener is closed by then.
func (s *bucketService) close() {
	s.cancel()
	<-s.done
	s.store.Close()
}

// bucketErr turns an error of the store into an answer. Anything but its own fixed refusals is logged and hidden (CWE-209).
func bucketErr(err error) *apiErr {
	var b *bucketstore.Error
	if errors.As(err, &b) {
		return newErr(b.Status, b.Text, b.Code)
	}
	log.Printf("buckets: request failed: %q", err.Error())
	return newErr(500, "the file store had an error", "storage_error")
}

var (
	errBucketsOff   = newErr(404, "file buckets are off on this gateway (GATEWAY_BUCKETS)", "buckets_off")
	errBucketMethod = newErr(405, "method not allowed", "method_not_allowed")
)

// bucketRoute serves every route of this file.
func (g *Gateway) bucketRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch {
	case p == "/v1/buckets" || strings.HasPrefix(p, "/v1/buckets/"):
		k, e := g.auth(ip, r, false)
		if e != nil {
			return true, e
		}
		if g.buckets == nil {
			return true, errBucketsOff
		}
		return true, g.bucketKeyed(w, r, k)
	case p == "/v1/admin/buckets" || strings.HasPrefix(p, "/v1/admin/buckets/"):
		if _, e := g.auth(ip, r, true); e != nil {
			return true, e
		}
		if g.buckets == nil {
			return true, errBucketsOff
		}
		return true, g.bucketAdmin(w, r)
	case p == "/v1/bucket-uploads" || p == "/v1/bucket-links" || strings.HasPrefix(p, "/v1/bucket-public/"):
		if g.buckets == nil {
			return true, newErr(404, "not found", "not_found")
		}
		return true, g.bucketOpen(w, r)
	}
	return false, nil
}

// mayChange bounds how often a key changes something. The limit for prompts (GATEWAY_KEY_RATE_RPS) and the monthly token cap do
// not fit here: an app sends many small files. A key with a limit of its own keeps that limit.
func (s *bucketService) mayChange(k *APIKey) *apiErr {
	rps, burst := 0.0, 0.0
	if k.RPS != nil && *k.RPS > 0 && *k.RPS < bucketChangeRPS {
		rps, burst = *k.RPS, max(1, *k.RPS*2)
	}
	if ok, wait := s.changes.Allow(k.ID, rps, burst); !ok {
		e := newErr(429, "rate limit exceeded", "rate_limit_exceeded")
		e.retry = wait
		return e
	}
	return nil
}

// slot bounds the transfers at once: all of them, those of one owner's buckets, and those that send with one link. owner is the id
// of the key that owns the bucket; link is Link.ID, or empty.
//
// SECURITY: slow transfers of one customer, or of somebody who has a link of theirs, leave places for all others (CWE-400).
func (s *bucketService) slot(owner, link string) (func(), *apiErr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.all >= bucketTransfers || s.by[owner] >= bucketOwnerMax || (link != "" && s.by["link "+link] >= bucketLinkMax) {
		e := newErr(503, "too many transfers at once", "busy")
		e.retry = 5
		return nil, e
	}
	names := []string{owner}
	if link != "" {
		names = append(names, "link "+link) // a key id has no space, so the two cannot be mixed up
	}
	s.all++
	for _, n := range names {
		s.by[n]++
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.all--
		for _, n := range names {
			if s.by[n]--; s.by[n] == 0 {
				delete(s.by, n)
			}
		}
	}, nil
}

func bucketView(b bucketstore.Bucket) Map {
	return Map{"id": b.ID, "name": b.Name, "public": b.Public, "created_at": b.Created}
}

func fileView(f bucketstore.File) Map {
	return Map{"name": f.Name, "size": f.Size, "type": f.Type, "sha256": f.SHA256, "created_at": f.Added}
}

func (g *Gateway) bucketKeyed(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	s, p, m := g.buckets.store, r.URL.Path, r.Method
	if m != http.MethodGet && m != http.MethodHead {
		if e := g.buckets.mayChange(k); e != nil {
			return e
		}
	}
	if p == "/v1/buckets" {
		switch m {
		case http.MethodGet:
			rows := []Map{}
			for _, b := range s.List(k.ID) {
				v := bucketView(b.Bucket)
				v["files"], v["bytes"] = b.Files, b.Bytes
				rows = append(rows, v)
			}
			return ok(w, Map{"buckets": rows, "used_bytes": s.Used(k.ID), "limit_bytes": int64(g.Cfg.BucketsKeyMaxGB) << 30})
		case http.MethodPost:
			var req struct {
				Name   string `json:"name"`
				Public bool   `json:"public"`
			}
			if e := decodeStrictA10Body(g, w, r, &req); e != nil {
				return e
			}
			if e := g.bucketMayBePublic(req.Public); e != nil {
				return e
			}
			b, err := s.Create(k.ID, req.Name, req.Public)
			if err != nil {
				return bucketErr(err)
			}
			send(w, 201, bucketView(b), nil)
			return nil
		}
		return errBucketMethod
	}
	if x := bucketFileRe.FindStringSubmatch(p); x != nil {
		b, err := s.Find(k.ID, x[1])
		if err != nil {
			return bucketErr(err)
		}
		switch m {
		case http.MethodGet, http.MethodHead:
			return g.bucketServe(w, r, b, x[2], r.URL.Query().Get("download") == "true", "private, no-store")
		case http.MethodPut:
			return g.bucketPut(w, r, b, x[2], bucketstore.Put{NewOnly: r.Header.Get("If-None-Match") == "*"})
		case http.MethodDelete:
			if err := s.Delete(b.ID, x[2]); err != nil {
				return bucketErr(err)
			}
			return ok(w, Map{"deleted": true, "name": x[2]})
		}
		return errBucketMethod
	}
	x := bucketPathRe.FindStringSubmatch(p)
	if x == nil {
		return newErr(404, "not found", "not_found")
	}
	b, err := s.Find(k.ID, x[1])
	if err != nil {
		return bucketErr(err)
	}
	switch x[2] + " " + m {
	case " GET":
		return ok(w, bucketView(b))
	case " PATCH":
		var req struct {
			Public *bool `json:"public"`
		}
		if e := decodeStrictA10Body(g, w, r, &req); e != nil {
			return e
		}
		if req.Public == nil {
			return newErr(400, "public is needed", "invalid_request")
		}
		if e := g.bucketMayBePublic(*req.Public); e != nil {
			return e
		}
		if b, err = s.SetPublic(b.ID, *req.Public); err != nil {
			return bucketErr(err)
		}
		return ok(w, bucketView(b))
	case " DELETE":
		if err := s.Remove(b.ID, r.URL.Query().Get("force") == "true"); err != nil {
			return bucketErr(err)
		}
		return ok(w, Map{"deleted": true, "name": b.Name})
	case "files GET":
		return g.bucketList(w, r, b.ID)
	case "uploads POST":
		return g.tusStart(w, r, b.ID, "", bucketstore.Put{NewOnly: r.Header.Get("If-None-Match") == "*"})
	case "links POST":
		return g.bucketMakeLink(w, r, b.ID, k)
	case "links DELETE":
		if _, err := s.EndLinks(b.ID); err != nil {
			return bucketErr(err)
		}
		return ok(w, Map{"links_ended": true})
	}
	return errBucketMethod
}

func (g *Gateway) bucketMayBePublic(public bool) *apiErr {
	if public && !g.Cfg.BucketsPublic {
		return newErr(403, "public buckets are off on this gateway (GATEWAY_BUCKETS_PUBLIC); use signed links", "public_buckets_off")
	}
	return nil
}

func (g *Gateway) bucketList(w http.ResponseWriter, r *http.Request, id string) *apiErr {
	q, limit := r.URL.Query(), 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return newErr(400, "limit must be 1-1000", "invalid_request")
		}
		limit = n
	}
	pg, err := g.buckets.store.Files(id, q.Get("prefix"), q.Get("after"), q.Get("folders") == "true", limit)
	if err != nil {
		return bucketErr(err)
	}
	rows := make([]Map, len(pg.Files))
	for i, f := range pg.Files {
		rows[i] = fileView(f)
	}
	return ok(w, Map{"files": rows, "folders": pg.Folders, "next": pg.Next})
}

// patientBody gives a sender time as long as bytes keep coming, instead of one time limit for the whole body.
type patientBody struct {
	r io.Reader
	c *http.ResponseController
}

func (b patientBody) Read(p []byte) (int, error) {
	_ = b.c.SetReadDeadline(time.Now().Add(bucketStall)) // writers without deadlines are tests and have the body in memory
	return b.r.Read(p)
}

func (g *Gateway) bucketPut(w http.ResponseWriter, r *http.Request, b bucketstore.Bucket, name string, o bucketstore.Put) *apiErr {
	link := ""
	if o.Link != nil {
		link = o.Link.ID
	}
	free, e := g.buckets.slot(b.Owner, link)
	if e != nil {
		return e
	}
	defer free()
	o.Type, o.Length = r.Header.Get("Content-Type"), r.ContentLength
	f, err := g.buckets.store.Put(r.Context(), b.ID, name, patientBody{r.Body, http.NewResponseController(w)}, o)
	if err != nil {
		return bucketErr(err)
	}
	send(w, 201, fileView(f), nil)
	return nil
}

// shownType says whether a browser may show content of this type. SECURITY: nothing that can run scripts (CWE-79).
func shownType(t string) bool {
	m, _, _ := mime.ParseMediaType(t)
	switch m {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "text/plain":
		return true
	}
	return strings.HasPrefix(m, "audio/") || strings.HasPrefix(m, "video/")
}

// stallWriter ends an answer that its reader stopped taking.
type stallWriter struct {
	http.ResponseWriter
	c *http.ResponseController
}

func (s stallWriter) Write(p []byte) (int, error) {
	_ = s.c.SetWriteDeadline(time.Now().Add(bucketStall))
	return s.ResponseWriter.Write(p)
}

// bucketServe sends a file, with ranges and ETag.
func (g *Gateway) bucketServe(w http.ResponseWriter, r *http.Request, b bucketstore.Bucket, name string, download bool, cache string) *apiErr {
	free, e := g.buckets.slot(b.Owner, "")
	if e != nil {
		return e
	}
	defer free()
	rd, f, err := g.buckets.store.Open(r.Context(), b.ID, name)
	if err != nil {
		return bucketErr(err)
	}
	defer rd.Close()
	how := "attachment"
	if !download && shownType(f.Type) {
		how = "inline"
	}
	h := w.Header()
	h.Set("Content-Type", f.Type)
	h.Set("Content-Disposition", mime.FormatMediaType(how, map[string]string{"filename": path.Base(f.Name)}))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", cache)
	h.Set("ETag", `"`+f.SHA256+`"`)
	h.Set("X-Content-SHA256", f.SHA256)
	c := http.NewResponseController(w)
	defer func() { _ = c.SetWriteDeadline(time.Time{}) }() // the connection may carry other requests next
	http.ServeContent(stallWriter{w, c}, r, "", time.Unix(f.Added, 0), rd)
	return nil
}

func (g *Gateway) bucketMakeLink(w http.ResponseWriter, r *http.Request, id string, k *APIKey) *apiErr {
	var req struct {
		File      string `json:"file"`
		Method    string `json:"method"`
		ExpiresIn int64  `json:"expires_in"`
		MaxBytes  int64  `json:"max_bytes"`
		Replace   bool   `json:"replace"`
		Download  bool   `json:"download"`
	}
	if e := decodeStrictA10Body(g, w, r, &req); e != nil {
		return e
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if (req.Method != http.MethodGet && req.Method != http.MethodPut) || req.MaxBytes < 0 {
		return newErr(400, "method must be GET or PUT, and max_bytes not negative", "invalid_request")
	}
	if req.ExpiresIn == 0 {
		req.ExpiresIn = 3600
	}
	if req.ExpiresIn < 1 || req.ExpiresIn > bucketstore.MaxLinkSeconds {
		return newErr(400, "expires_in must be 1 to 604800 seconds", "invalid_request")
	}
	until := time.Now().Unix() + req.ExpiresIn
	tok, err := g.buckets.store.MakeLink(bucketstore.Link{Bucket: id, Name: req.File, Put: req.Method == http.MethodPut, Until: until, By: k.ID,
		Max: req.MaxBytes, Replace: req.Replace, Download: req.Download})
	if err != nil {
		return bucketErr(err)
	}
	return ok(w, Map{"path": "/v1/bucket-links?t=" + tok, "method": req.Method, "expires_at": until})
}

// bucketOpen serves the routes that need no API key.
func (g *Gateway) bucketOpen(w http.ResponseWriter, r *http.Request) *apiErr {
	h := w.Header()
	// SECURITY: any site may call these routes, because their address is the whole permission. Credentials are not allowed, so
	// a browser adds nothing of its user's (CWE-942).
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", "ETag, Location, Tus-Resumable, Upload-Length, Upload-Offset, Upload-Expires, X-Content-SHA256")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
	if r.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, PUT, POST, PATCH, DELETE")
		h.Set("Access-Control-Allow-Headers", "Content-Type, Range, If-None-Match, Tus-Resumable, Upload-Length, Upload-Metadata, Upload-Offset")
		h.Set("Access-Control-Max-Age", "86400")
		h.Set("Tus-Resumable", tusVersion)
		h.Set("Tus-Version", tusVersion)
		h.Set("Tus-Extension", "creation,expiration,termination")
		h.Set("Tus-Max-Size", strconv.FormatInt(int64(g.Cfg.BucketsFileMaxMB)<<20, 10))
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	s, read := g.buckets.store, r.Method == http.MethodGet || r.Method == http.MethodHead
	if r.URL.Path == "/v1/bucket-uploads" {
		return g.tusContinue(w, r)
	}
	if x := bucketPublicRe.FindStringSubmatch(r.URL.Path); x != nil {
		if !read {
			return errBucketMethod
		}
		b, err := s.ByID(x[1])
		if err != nil || !b.Public || !g.Cfg.BucketsPublic { // SECURITY: the same answer in all cases (CWE-204)
			return bucketErr(bucketstore.ErrNoFile)
		}
		return g.bucketServe(w, r, b, x[2], r.URL.Query().Get("download") == "true", "public, max-age=60")
	}
	if r.URL.Path != "/v1/bucket-links" {
		return newErr(404, "not found", "not_found")
	}
	l, err := s.OpenLink(r.URL.Query().Get("t"))
	if err != nil {
		return bucketErr(err)
	}
	if g.Keys.lookup(l.By) == nil { // SECURITY: the key that gave this permission is gone (CWE-613)
		return bucketErr(bucketstore.ErrLink)
	}
	b, err := s.ByID(l.Bucket)
	if err != nil {
		return bucketErr(bucketstore.ErrLink)
	}
	o := bucketstore.Put{Max: l.Max, NewOnly: !l.Replace, Link: &l}
	switch {
	case !l.Put && read:
		return g.bucketServe(w, r, b, l.Name, l.Download, "private, no-store")
	case l.Put && r.Method == http.MethodPut:
		return g.bucketPut(w, r, b, l.Name, o)
	case l.Put && r.Method == http.MethodPost:
		return g.tusStart(w, r, l.Bucket, l.Name, o)
	}
	return newErr(405, "this link does not allow that", "method_not_allowed")
}

// tusHeaders checks the version of a tus request and sets that of the answer.
func tusHeaders(w http.ResponseWriter, r *http.Request) *apiErr {
	w.Header().Set("Tus-Resumable", tusVersion)
	if r.Header.Get("Tus-Resumable") != tusVersion {
		w.Header().Set("Tus-Version", tusVersion)
		return newErr(412, "this gateway speaks tus "+tusVersion+"; send Tus-Resumable", "tus_version")
	}
	return nil
}

func tusAnswer(w http.ResponseWriter, status int, st bucketstore.Upload) {
	h := w.Header()
	h.Set("Upload-Offset", strconv.FormatInt(st.Offset, 10))
	h.Set("Upload-Expires", time.Unix(st.Until, 0).UTC().Format(http.TimeFormat))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

// tusMetadata reads Upload-Metadata: "name <base64>,name <base64>".
func tusMetadata(v string) (map[string]string, error) {
	out := map[string]string{}
	for part := range strings.SplitSeq(v, ",") {
		k, b, _ := strings.Cut(strings.TrimSpace(part), " ")
		raw, err := base64.StdEncoding.DecodeString(b)
		if err != nil || len(out) >= 16 {
			return nil, errors.New("bad metadata")
		}
		out[k] = string(raw)
	}
	return out, nil
}

// tusStart begins a resumable upload. name is set by a signed link; else it comes from the metadata.
func (g *Gateway) tusStart(w http.ResponseWriter, r *http.Request, id, name string, o bucketstore.Put) *apiErr {
	if e := tusHeaders(w, r); e != nil {
		return e
	}
	n, err := strconv.ParseInt(r.Header.Get("Upload-Length"), 10, 64)
	if err != nil || n < 0 {
		return newErr(400, "Upload-Length is needed", "invalid_request")
	}
	meta, err := tusMetadata(r.Header.Get("Upload-Metadata"))
	if err != nil && r.Header.Get("Upload-Metadata") != "" {
		return newErr(400, "Upload-Metadata cannot be read", "invalid_request")
	}
	first := func(keys ...string) string {
		i := slices.IndexFunc(keys, func(k string) bool { return meta[k] != "" })
		if i < 0 {
			return ""
		}
		return meta[keys[i]]
	}
	if name == "" {
		name = first("name", "objectName", "filename")
	}
	o.Type, o.Length = first("type", "contentType", "filetype"), n
	tok, st, err := g.buckets.store.StartUpload(r.Context(), id, name, o)
	if err != nil {
		return bucketErr(err)
	}
	w.Header().Set("Location", "/v1/bucket-uploads?u="+url.QueryEscape(tok))
	tusAnswer(w, http.StatusCreated, st)
	return nil
}

// tusContinue serves HEAD, PATCH and DELETE of one upload.
func (g *Gateway) tusContinue(w http.ResponseWriter, r *http.Request) *apiErr {
	if e := tusHeaders(w, r); e != nil {
		return e
	}
	s, tok := g.buckets.store, r.URL.Query().Get("u")
	switch r.Method {
	case http.MethodHead:
		st, err := s.Upload(tok)
		if err != nil {
			return bucketErr(err)
		}
		w.Header().Set("Upload-Length", strconv.FormatInt(st.Length, 10))
		tusAnswer(w, http.StatusOK, st)
		return nil
	case http.MethodDelete:
		if err := s.CancelUpload(tok); err != nil {
			return bucketErr(err)
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	case http.MethodPatch:
		if r.Header.Get("Content-Type") != "application/offset+octet-stream" {
			return newErr(415, "the content type must be application/offset+octet-stream", "unsupported_media_type")
		}
		off, err := strconv.ParseInt(r.Header.Get("Upload-Offset"), 10, 64)
		if err != nil || off < 0 {
			return newErr(400, "Upload-Offset is needed", "invalid_request")
		}
		st, err := s.Upload(tok) // whose it is; Append checks again
		if err != nil {
			return bucketErr(err)
		}
		free, e := g.buckets.slot(st.Owner, "")
		if e != nil {
			return e
		}
		defer free()
		st, err = s.Append(r.Context(), tok, off, r.ContentLength, patientBody{r.Body, http.NewResponseController(w)})
		if err != nil {
			return bucketErr(err)
		}
		tusAnswer(w, http.StatusNoContent, st)
		return nil
	}
	return errBucketMethod
}

// bucketAdmin is the operator's view: who uses how much, and whether the providers are up to date. It shows no file names.
func (g *Gateway) bucketAdmin(w http.ResponseWriter, r *http.Request) *apiErr {
	s := g.buckets.store
	if x := bucketAdminPathRe.FindStringSubmatch(r.URL.Path); x != nil {
		if r.Method != http.MethodDelete {
			return errBucketMethod
		}
		if err := s.Remove(x[1], true); err != nil {
			return bucketErr(err)
		}
		return ok(w, Map{"deleted": true, "id": x[1]})
	}
	if r.URL.Path != "/v1/admin/buckets" {
		return newErr(404, "not found", "not_found")
	}
	if r.Method != http.MethodGet {
		return errBucketMethod
	}
	rows, total := []Map{}, int64(0)
	for _, b := range s.List("") {
		v := bucketView(b.Bucket)
		v["owner_key_id"], v["files"], v["bytes"] = b.Owner, b.Files, b.Bytes
		rows, total = append(rows, v), total+b.Bytes
	}
	return ok(w, Map{"buckets": rows, "bytes": total, "limit_bytes": int64(g.Cfg.BucketsMaxGB) << 30, "owner_key": g.buckets.ownerKey,
		"copies": s.State(), "how_to_add_providers": fmt.Sprintf("p2phost provider add PEER --home %q", g.Cfg.BucketsDir)})
}
