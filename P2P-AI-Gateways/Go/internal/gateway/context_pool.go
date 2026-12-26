package gateway

// context_pool.go -- the gateway side of the context pool (docs/DECISIONS.md ADR-020,
// docs/features/context-pool.md): per-project state, background builds, search, outline and
// chunk reading over the storage and BM25 index of internal/contextpool.
//
// How it works: POST /v1/projects/{id}/context/build (editor) indexes the project's current
// files in the background: for each text file whose digest changed it stores chunk ranges, term
// counts and definitions under GATEWAY_WORKSPACE_DIR/context-pool/<project id>/. A search loads
// the index into memory (a few projects are cached), scores chunks with BM25 and reads the
// snippet back from the project's own stored file by byte range. No file text is copied into
// the pool, and no model is called in this version (retrieval is "lexical"; model-built
// summaries and embeddings are the next slice of ADR-020).
//
// Inputs and trust boundaries: file bytes (untrusted content), queries and path prefixes from
// clients and models, project roles from the project store. Everything the pool returns is
// project content, so it is marked untrusted like every tool result.
//
// SECURITY controls:
//   - Roles are checked on every route and tool call: viewers read, editors build and cancel
//     (NIST AC-3, OWASP API1/API5). The pool never reads another project's files: paths come
//     only from the caller's project manifest (CWE-22, CWE-639).
//   - Only attachment records in state "available" are read; quarantined or rejected files are
//     skipped (NIST SI-3, CWE-636). A file's bytes must match the manifest digest before they
//     are indexed or served (CWE-345).
//   - Builds are bounded: one per project, at most poolMaxBuilds at once, a wall-time limit, the
//     per-build caps of the size preset (contextpool/sizes.go), and cancellation (CWE-400, NIST SC-5).
//   - A hit for a file that was deleted since the build is dropped, and a hit for a file that
//     changed is returned without text and marked changed, so derived data never serves old
//     content as current (SI-12).
//   - Control characters and bidirectional overrides are removed from returned text (CWE-150).
//   - The pool folder is deleted with the project and with a key purge (forgetProjectContext),
//     even when the pool is switched off (NIST SI-12, GDPR-style erasure of derived data).
//   - Logs hold key, project, counts and durations only (NIST AU-3, CWE-532).
//
// Dependencies: internal/contextpool and the standard library.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/contextpool"
)

const (
	poolDirName   = "context-pool"
	poolMaxBuilds = 2
	// The cache size, build wall-time limit and build caps come from the size preset
	// (contextpool/sizes.go, GATEWAY_CONTEXT_POOL_SIZE).
	poolSnippetBytes = 400
	poolMaxResults   = 20
	poolMaxEntries   = 200
	poolMaxQuery     = 512
	poolChunkTextCap = 12 << 10
)

// Build states.
const (
	poolBuildRunning   = "running"
	poolBuildCompleted = "completed"
	poolBuildFailed    = "failed"
	poolBuildCancelled = "cancelled"
)

type poolBuild struct {
	State                 string
	StartedAt, FinishedAt int64
	Done, Total           int
	ErrCode               string
	cancel                context.CancelFunc
	done                  chan struct{}
}

type poolCached struct {
	ixf     *contextpool.IndexFile
	ix      *contextpool.Index
	dense   *contextpool.Dense // chunk vectors (context_pool_embed.go); nil without
	missing int
	used    uint64
}

// poolState is the pool of one gateway replica.
type poolState struct {
	st      *contextpool.Store
	mu      sync.Mutex
	builds  map[string]*poolBuild
	running int
	cache   map[string]*poolCached
	clock   uint64
	taskMu  sync.Mutex // serializes task board read-modify-write (task_board_tools.go)
	memMu   sync.Mutex // serializes project memory read-modify-write (project_memory_tools.go)
}

// initContextPool opens the pool folder when GATEWAY_CONTEXT_POOL is on (called by New).
func (g *Gateway) initContextPool() error {
	if !g.Cfg.ContextPool {
		return nil
	}
	// SECURITY: the preset name was validated at start-up (config.go); an unknown name fails
	// here too rather than falling back to the larger preset (CWE-20).
	z, err := contextpool.SizesByName(g.Cfg.ContextPoolSize)
	if err != nil {
		return err
	}
	st, err := contextpool.OpenSized(filepath.Join(g.Cfg.WorkspaceDir, poolDirName), z)
	if err != nil {
		return err
	}
	g.pool = &poolState{st: st, builds: map[string]*poolBuild{}, cache: map[string]*poolCached{}}
	return nil
}

// contextPoolOn reports whether the pool is on for this gateway (the gate of the
// context-pool toolkit, tool_registry.go).
func (g *Gateway) contextPoolOn() bool { return g.pool != nil }

func errPoolOff() *apiErr {
	return newErr(503, "the context pool is not enabled on this gateway", "service_unavailable")
}

// forgetProjectContext removes a deleted project's pool data: it stops a running build, waits
// briefly for it to end (so it cannot recreate the folder), drops the cached index and deletes
// the folder. It runs even when the pool is off now (a folder may remain from earlier).
//
// SECURITY: derived data is deleted with its source (NIST SI-12); the id is validated by
// contextpool.RemoveProject before any path is built (CWE-22).
func (g *Gateway) forgetProjectContext(pid string) {
	if g.pool != nil {
		g.pool.drop(pid, 5*time.Second)
	}
	if err := contextpool.RemoveProject(filepath.Join(g.Cfg.WorkspaceDir, poolDirName), pid); err != nil {
		log.Printf("context pool: the data of deleted project %s could not be removed; an operator purge retries it", pid)
	}
}

// drop cancels the project's build, waits up to wait for it to end and forgets its state.
func (p *poolState) drop(pid string, wait time.Duration) {
	p.mu.Lock()
	b := p.builds[pid]
	delete(p.cache, pid)
	p.mu.Unlock()
	if b != nil && b.cancel != nil {
		b.cancel()
		select {
		case <-b.done:
		case <-time.After(wait):
		}
	}
	p.mu.Lock()
	delete(p.builds, pid)
	delete(p.cache, pid)
	p.mu.Unlock()
}

// ---- routes

// handleContext serves /v1/projects/{id}/context and below (sub is the part after /context).
func (g *Gateway) handleContext(w http.ResponseWriter, r *http.Request, k *APIKey, id, sub string) *apiErr {
	if g.pool == nil {
		return errPoolOff()
	}
	m := r.Method
	switch {
	case sub == "" && m == http.MethodGet:
		return g.contextState(w, k, id)
	case sub == "" && m == http.MethodDelete:
		return g.contextDelete(w, k, id)
	case sub == "/build" && m == http.MethodPost:
		return g.contextBuild(w, r, k, id)
	case sub == "/build" && m == http.MethodDelete:
		return g.contextCancel(w, k, id)
	case sub == "/search" && m == http.MethodPost:
		return g.contextSearchRoute(w, r, k, id)
	case sub == "" || sub == "/build" || sub == "/search":
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	return newErr(404, "not found", "not_found")
}

// poolBody reads an optional JSON object body (an empty body is an empty object).
func (g *Gateway) poolBody(w http.ResponseWriter, r *http.Request) (Map, *apiErr) {
	if r.ContentLength == 0 {
		return Map{}, nil
	}
	return g.readBody(w, r)
}

func (g *Gateway) contextState(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	out := Map{"object": "context.pool", "project_id": pr.ID, "enabled": true, "retrieval": "lexical",
		"project_version": pr.Version, "index": nil, "build": nil, "embeddings": nil}
	if vf, verr := g.pool.st.LoadVectors(pr.ID); verr == nil {
		out["embeddings"] = Map{"model": vf.Model, "dims": vf.Dims, "chunks": len(vf.Entries), "trust": vf.Trust, "at": vf.At}
	}
	if ixf, err := g.pool.st.LoadIndex(pr.ID); err == nil {
		reasons := map[string]int{}
		for _, f := range ixf.Files {
			if f.State == contextpool.StateSkipped {
				reasons[f.Reason]++
			}
		}
		out["index"] = Map{"project_version": ixf.ProjectVersion, "built_at": ixf.BuiltAt, "stale": ixf.ProjectVersion != pr.Version,
			"files": ixf.Totals.Files, "indexed": ixf.Totals.Indexed, "skipped": ixf.Totals.Skipped, "chunks": ixf.Totals.Chunks,
			"bytes": ixf.Totals.Bytes, "skipped_reasons": reasons}
	}
	g.pool.mu.Lock()
	if b := g.pool.builds[pr.ID]; b != nil {
		out["build"] = buildView(b)
	}
	g.pool.mu.Unlock()
	return ok(w, out)
}

// buildView is the client's view of a build. Caller holds p.mu.
func buildView(b *poolBuild) Map {
	m := Map{"state": b.State, "started_at": b.StartedAt, "files_done": b.Done, "files_total": b.Total}
	if b.FinishedAt != 0 {
		m["finished_at"] = b.FinishedAt
	}
	if b.ErrCode != "" {
		m["error_code"] = b.ErrCode
	}
	return m
}

func (g *Gateway) contextDelete(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	if !roleAtLeast(role, roleEditor) {
		return projectErr(errForbiddenRole)
	}
	g.forgetProjectContext(pr.ID)
	log.Printf("context pool: key %s deleted the pool of project %s", k.ID, pr.ID)
	return ok(w, Map{"object": "context.pool.deleted", "project_id": pr.ID, "deleted": true})
}

func (g *Gateway) contextCancel(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	if !roleAtLeast(role, roleEditor) {
		return projectErr(errForbiddenRole)
	}
	g.pool.mu.Lock()
	b := g.pool.builds[pr.ID]
	if b == nil || b.State != poolBuildRunning {
		g.pool.mu.Unlock()
		return newErr(409, "no build is running for this project", "no_build")
	}
	b.cancel()
	g.pool.mu.Unlock()
	return ok(w, Map{"object": "context.build", "project_id": pr.ID, "cancelling": true})
}

func (g *Gateway) contextBuild(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	// SECURITY: a build costs CPU and disk, so it needs the editor role (NIST AC-3, CWE-400).
	if !roleAtLeast(role, roleEditor) {
		return projectErr(errForbiddenRole)
	}
	body, e := g.poolBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		if key != "summaries" && key != "model" && key != "embeddings" && key != "embed_model" {
			return newErr(400, "unknown field "+safeField(key), "invalid_request")
		}
	}
	var sum *poolSummaryOpts
	if v, present := body["summaries"]; present {
		on, isBool := v.(bool)
		if !isBool {
			return newErr(400, "summaries must be true or false", "invalid_request")
		}
		if on {
			var e *apiErr
			if sum, e = g.poolSummaryOptions(r, k, body); e != nil {
				return e
			}
		}
	} else if _, has := body["model"]; has {
		return newErr(400, "model is only used with summaries: true", "invalid_request")
	}
	var emb *poolEmbedOpts
	if v, present := body["embeddings"]; present {
		on, isBool := v.(bool)
		if !isBool {
			return newErr(400, "embeddings must be true or false", "invalid_request")
		}
		if on {
			var e *apiErr
			if emb, e = g.poolEmbedOptions(r, k, body); e != nil {
				return e
			}
		}
	}
	if _, has := body["embed_model"]; has && emb == nil {
		return newErr(400, "embed_model is only used with embeddings: true", "invalid_request")
	}
	b, e := g.startContextBuild(k, pr, sum, emb)
	if e != nil {
		return e
	}
	g.pool.mu.Lock()
	view := buildView(b)
	g.pool.mu.Unlock()
	view["object"], view["project_id"] = "context.build", pr.ID
	send(w, 202, view, nil)
	return nil
}

func (g *Gateway) contextSearchRoute(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for key := range body {
		if key != "query" && key != "max_results" && key != "path_prefix" {
			return newErr(400, "unknown field "+safeField(key), "invalid_request")
		}
	}
	args, msg := poolSearchArgs(body)
	if msg != "" {
		return newErr(400, msg, "invalid_request")
	}
	need, e := g.requiredTrust(r, k)
	if e != nil {
		return e
	}
	res, e := g.poolSearch(r.Context(), k, need, pr, args.query, args.max, args.prefix)
	if e != nil {
		return e
	}
	return ok(w, res)
}

type poolSearchRequest struct {
	query, prefix string
	max           int
}

// poolSearchArgs validates the arguments of a search (route body or tool arguments).
//
// SECURITY: allow-list of types, ranges and lengths (CWE-20); the path prefix must be a
// canonical workspace path (CWE-22).
func poolSearchArgs(a Map) (poolSearchRequest, string) {
	out := poolSearchRequest{max: 8}
	q, isStr := a["query"].(string)
	if !isStr || strings.TrimSpace(q) == "" || len(q) > poolMaxQuery || !utf8.ValidString(q) {
		return out, "query must be a non-empty string of at most 512 bytes"
	}
	out.query = q
	if v, present := a["max_results"]; present && v != nil {
		f, isNum := v.(float64)
		if !isNum || f < 1 || f > poolMaxResults || f != math.Trunc(f) {
			return out, "max_results must be a whole number from 1 to 20"
		}
		out.max = int(f)
	}
	if v, present := a["path_prefix"]; present && v != nil {
		p, isStr := v.(string)
		if !isStr || !validToolPath(p, true) {
			return out, "path_prefix must be a workspace path"
		}
		out.prefix = p
	}
	return out, ""
}

// ---- builds

func (g *Gateway) startContextBuild(k *APIKey, pr *Project, sum *poolSummaryOpts, emb *poolEmbedOpts) (*poolBuild, *apiErr) {
	p := g.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if b := p.builds[pr.ID]; b != nil && b.State == poolBuildRunning {
		return nil, newErr(409, "a build is already running for this project", "build_running")
	}
	if p.running >= poolMaxBuilds {
		// SECURITY: the number of builds at once is capped for the whole gateway (CWE-400).
		return nil, newErr(429, "too many context builds are running; retry later", "busy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.st.Sizes().BuildTimeout) // SECURITY: bounded wall time (CWE-400)
	b := &poolBuild{State: poolBuildRunning, StartedAt: time.Now().Unix(), Total: len(pr.Files), cancel: cancel, done: make(chan struct{})}
	p.builds[pr.ID] = b
	p.running++
	go func() {
		select {
		case <-g.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	go g.runContextBuild(ctx, k.ID, pr, b, sum, emb)
	return b, nil
}

func (g *Gateway) runContextBuild(ctx context.Context, keyID string, pr *Project, b *poolBuild, sum *poolSummaryOpts, emb *poolEmbedOpts) {
	p := g.pool
	start := time.Now()
	defer close(b.done)
	defer b.cancel()
	files := make([]contextpool.SourceFile, 0, len(pr.Files))
	for path, e := range pr.Files {
		files = append(files, contextpool.SourceFile{Path: path, SHA256: e.SHA256, Size: e.Size})
	}
	prev, _ := p.st.LoadIndex(pr.ID)
	ixf, err := contextpool.Build(ctx, p.st, pr.ID, pr.Version, files, g.poolReader(pr), prev, p.st.Sizes().Build,
		func(done, total int) {
			p.mu.Lock()
			b.Done, b.Total = done, total
			p.mu.Unlock()
		})
	if err == nil && sum != nil {
		err = g.summarizePool(ctx, pr, ixf, sum, func(done, total int) {
			p.mu.Lock()
			b.Done, b.Total = done, total
			p.mu.Unlock()
		})
	}
	if err == nil && emb != nil {
		err = g.embedPool(ctx, pr, ixf, emb, func(done, total int) {
			p.mu.Lock()
			b.Done, b.Total = done, total
			p.mu.Unlock()
		})
	}
	// SECURITY: if the project was deleted while the build ran, nothing of it may stay.
	if _, _, gerr := g.projects.Get(keyID, pr.ID); gerr != nil && errors.Is(gerr, errProjectNotFound) {
		g.forgetProjectContext(pr.ID)
	}
	p.mu.Lock()
	b.FinishedAt = time.Now().Unix()
	switch {
	case err == nil:
		b.State = poolBuildCompleted
	case errors.Is(err, context.Canceled):
		b.State, b.ErrCode = poolBuildCancelled, "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		b.State, b.ErrCode = poolBuildFailed, "deadline_exceeded"
	default:
		b.State, b.ErrCode = poolBuildFailed, "internal"
	}
	delete(p.cache, pr.ID) // the next search loads the new index
	p.running--
	state := b.State
	p.mu.Unlock()
	if err == nil {
		log.Printf("context pool: key %s built project %s (version %d): %d file(s) indexed, %d skipped, %d chunk(s) in %d ms",
			keyID, pr.ID, pr.Version, ixf.Totals.Indexed, ixf.Totals.Skipped, ixf.Totals.Chunks, time.Since(start).Milliseconds())
	} else {
		log.Printf("context pool: build of project %s for key %s ended %s (%s)", pr.ID, keyID, state, b.ErrCode)
	}
}

// poolReader returns the build's file reader: the project's own stored blob of the manifest
// entry, only when the record is available (not quarantined or rejected).
func (g *Gateway) poolReader(pr *Project) contextpool.ReadFunc {
	return func(f contextpool.SourceFile, max int64) ([]byte, error) {
		e := pr.Files[f.Path]
		if e == nil || e.SHA256 != f.SHA256 {
			return nil, os.ErrNotExist
		}
		path, _, err := g.AttachmentStore.ContentPath(pr.recordOwner(), e.FileID)
		if errors.Is(err, ErrAttachmentNotReady) {
			return nil, contextpool.ErrSourceUnavailable
		}
		if err != nil {
			return nil, err
		}
		return readUpTo(path, max)
	}
}

// readUpTo reads at most max+1 bytes of a file (one more than max tells the caller it is
// larger).
func readUpTo(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max+1))
}

// ---- index, search, outline, chunk

// index returns the project's loaded index, from the cache or from disk.
func (p *poolState) index(pid string) (*poolCached, *apiErr) {
	p.mu.Lock()
	if c := p.cache[pid]; c != nil {
		p.clock++
		c.used = p.clock
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	ixf, err := p.st.LoadIndex(pid)
	switch {
	case errors.Is(err, contextpool.ErrNotFound):
		return nil, newErr(409, "this project has no context index yet; start one with POST /v1/projects/{id}/context/build", "index_missing")
	case err != nil:
		return nil, newErr(409, "the context index is damaged; start a new build", "index_damaged")
	}
	ix, missing := contextpool.LoadSearchIndex(p.st, pid, ixf)
	c := &poolCached{ixf: ixf, ix: ix, missing: missing}
	switch vf, verr := p.st.LoadVectors(pid); {
	case verr == nil:
		c.dense = ix.BuildDense(vf)
	case errors.Is(verr, contextpool.ErrNotFound), errors.Is(verr, contextpool.ErrCorrupt):
		// No vectors, or a damaged file: lexical search only, until the next build writes a new one.
	default:
		// The file is there but could not be read just now (on Windows another program may hold it). This search is
		// lexical and the next one tries again: a kept answer would switch meaning-based search off until a new build.
		// SECURITY: the log has the project id only, no path and no content (CWE-532).
		log.Printf("context pool: the vectors of project %s could not be read now; this search uses words only", pid)
		return c, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clock++
	c.used = p.clock
	p.cache[pid] = c
	for len(p.cache) > p.st.Sizes().MaxCached { // SECURITY: bounded memory (CWE-400)
		var oldest string
		least := ^uint64(0)
		for id, x := range p.cache {
			if x.used < least {
				oldest, least = id, x.used
			}
		}
		delete(p.cache, oldest)
	}
	return c, nil
}

// poolBlob returns the bytes of the project's current file at path when they hash to sha;
// nil otherwise (the file was deleted, changed or is not readable now).
func (g *Gateway) poolBlob(pr *Project, path, sha string) []byte {
	e := pr.Files[path]
	// The repo map (missions_repo_map.go) also reads blobs when the pool is off: standard caps then.
	maxFile := contextpool.Standard.Build.MaxFileBytes
	if g.pool != nil {
		maxFile = g.pool.st.Sizes().Build.MaxFileBytes
	}
	if e == nil || e.SHA256 != sha || e.Size > maxFile {
		return nil
	}
	p, _, err := g.AttachmentStore.ContentPath(pr.recordOwner(), e.FileID)
	if err != nil {
		return nil
	}
	b, err := readUpTo(p, maxFile)
	if err != nil || int64(len(b)) > maxFile {
		return nil
	}
	sum := sha256.Sum256(b)
	// SECURITY: serve only bytes that match the digest the index describes (CWE-345).
	if hex.EncodeToString(sum[:]) != sha {
		return nil
	}
	return b
}

// poolSearch runs a lexical search and returns the answer as the route and the tool give it.
func (g *Gateway) poolSearch(ctx context.Context, key *APIKey, need Trust, pr *Project, query string, max int, prefix string) (Map, *apiErr) {
	c, e := g.pool.index(pr.ID)
	if e != nil {
		return nil, e
	}
	hits, terms := c.ix.Search(query, max, prefix)
	retrieval, scale := "lexical", 1000.0
	if c.dense.Chunks() > 0 {
		// Hybrid: fuse BM25 with the cosine ranking (context_pool_embed.go); any reason the dense
		// side does not apply leaves the lexical answer unchanged.
		wide, _ := c.ix.Search(query, max*3, prefix)
		if dense := g.poolDenseHits(ctx, key, need, c, query, max*3, prefix); len(dense) > 0 {
			hits, retrieval, scale = contextpool.Fuse(wide, dense, max), "hybrid", 10000.0
		}
	}
	blobs := map[string][]byte{}
	out := make([]Map, 0, len(hits))
	for _, h := range hits {
		entry := pr.Files[h.Path]
		if entry == nil {
			continue // deleted since the build: derived data does not outlive its file
		}
		hit := Map{"chunk_id": h.SHA + ":" + strconv.Itoa(h.N), "path": h.Path, "start_line": h.Start, "end_line": h.End,
			"score": float64(int(h.Score*scale)) / scale}
		if entry.SHA256 != h.SHA {
			hit["changed"] = true // the file changed since the build; search again after a new build
		} else {
			b, seen := blobs[h.Path]
			if !seen {
				b = g.poolBlob(pr, h.Path, h.SHA)
				blobs[h.Path] = b
			}
			if b != nil && h.Off+h.Len <= len(b) {
				snippet, line := poolSnippet(b[h.Off:h.Off+h.Len], h.Start, terms)
				hit["snippet"], hit["snippet_line"] = snippet, line
			}
		}
		out = append(out, hit)
	}
	return Map{"object": "context.search", "project_id": pr.ID, "retrieval": retrieval, "index_version": c.ixf.ProjectVersion,
		"project_version": pr.Version, "stale": c.ixf.ProjectVersion != pr.Version, "hits": out, "untrusted": true}, nil
}

// poolSnippet picks up to three lines of a chunk, from the first line that holds a query
// term (else the first non-blank line), cut to poolSnippetBytes, cleaned of control characters.
func poolSnippet(chunk []byte, startLine int, terms []string) (string, int) {
	lines := strings.Split(string(chunk), "\n")
	at := -1
	for i, l := range lines {
		lower := strings.ToLower(l)
		for _, t := range terms {
			if strings.Contains(lower, t) {
				at = i
				break
			}
		}
		if at >= 0 {
			break
		}
	}
	if at < 0 {
		at = 0
		for i, l := range lines {
			if strings.TrimSpace(l) != "" {
				at = i
				break
			}
		}
	}
	var b strings.Builder
	for i := at; i < len(lines) && i < at+3; i++ {
		l, _ := capUTF8(strings.TrimRight(lines[i], "\r \t"), 160)
		if b.Len()+len(l)+1 > poolSnippetBytes {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(l)
	}
	return poolClean(b.String()), startLine + at
}

// poolClean removes control characters (except newline and tab) and bidirectional overrides
// from text taken from files before it is shown to a client or a model.
//
// SECURITY: terminal escape sequences and "Trojan source" overrides in project content are not
// passed on (CWE-150, CWE-117).
func poolClean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return -1
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0xfeff:
			return -1
		}
		return r
	}, s)
}

// poolOutline builds the outline answer (tier 0: no model) for a project, a folder or a file.
// defs reads a file's definitions. The second result is false when the path is unknown.
func poolOutline(c *poolCached, pr *Project, path string, max int, defs func(sha string) []contextpool.Def) (Map, bool) {
	ixf := c.ixf
	base := Map{"object": "context.outline", "project_id": pr.ID, "index_version": ixf.ProjectVersion,
		"project_version": pr.Version, "stale": ixf.ProjectVersion != pr.Version, "untrusted": true}
	if fs, isFile := ixf.Files[path]; isFile && path != "" {
		base["kind"], base["path"] = "file", path
		base["bytes"], base["state"] = fs.Bytes, fs.State
		if fs.State == contextpool.StateSkipped {
			base["reason"] = fs.Reason
		} else {
			base["lines"], base["chunks"] = fs.Lines, fs.Chunks
			list := []Map{}
			for _, d := range defs(fs.SHA256) {
				list = append(list, Map{"line": d.Line, "kind": d.Kind, "name": poolClean(d.Name)})
			}
			base["definitions"] = list
		}
		if cur := pr.Files[path]; cur == nil || cur.SHA256 != fs.SHA256 {
			base["changed"] = true
		}
		return base, true
	}
	prefix := ""
	if path != "" {
		prefix = strings.TrimSuffix(path, "/") + "/"
	}
	type dirAgg struct {
		files, indexed int
		bytes          int64
	}
	dirs, names := map[string]*dirAgg{}, []string{}
	var fileEntries []Map
	var total int
	var bytes int64
	exts := map[string]int{}
	for p, fs := range ixf.Files {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		total++
		if fs.State == contextpool.StateIndexed {
			bytes += fs.Bytes
			exts[contextpool.Ext(p)]++
		}
		rest := p[len(prefix):]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			d := dirs[rest[:i]]
			if d == nil {
				d = &dirAgg{}
				dirs[rest[:i]] = d
				names = append(names, rest[:i])
			}
			d.files++
			if fs.State == contextpool.StateIndexed {
				d.indexed++
				d.bytes += fs.Bytes
			}
			continue
		}
		e := Map{"name": poolClean(rest), "kind": "file", "bytes": fs.Bytes, "state": fs.State}
		if fs.State == contextpool.StateIndexed {
			e["lines"], e["chunks"] = fs.Lines, fs.Chunks
		} else {
			e["reason"] = fs.Reason
		}
		fileEntries = append(fileEntries, e)
	}
	if total == 0 && path != "" {
		return nil, false
	}
	sort.Strings(names)
	sort.Slice(fileEntries, func(i, j int) bool { return fileEntries[i]["name"].(string) < fileEntries[j]["name"].(string) })
	entries := make([]Map, 0, len(names)+len(fileEntries))
	for _, n := range names {
		d := dirs[n]
		entries = append(entries, Map{"name": poolClean(n), "kind": "dir", "files": d.files, "indexed": d.indexed, "bytes": d.bytes})
	}
	entries = append(entries, fileEntries...)
	base["kind"] = map[bool]string{true: "project", false: "folder"}[path == ""]
	base["path"], base["files"], base["bytes"] = path, total, bytes
	base["total_entries"] = len(entries)
	if len(entries) > max {
		entries, base["truncated"] = entries[:max], true
	}
	base["entries"] = entries
	if path == "" {
		type extCount struct {
			ext string
			n   int
		}
		var list []extCount
		for e, n := range exts {
			list = append(list, extCount{e, n})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].n != list[j].n {
				return list[i].n > list[j].n
			}
			return list[i].ext < list[j].ext
		})
		langs := []Map{}
		for i, x := range list {
			if i >= 12 {
				break
			}
			name := x.ext
			if name == "" {
				name = "(none)"
			}
			langs = append(langs, Map{"extension": name, "files": x.n})
		}
		base["extensions"], base["chunks"], base["skipped"] = langs, ixf.Totals.Chunks, ixf.Totals.Skipped
	}
	return base, true
}
