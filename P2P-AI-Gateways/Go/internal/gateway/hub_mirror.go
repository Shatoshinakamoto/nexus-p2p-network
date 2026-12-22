package gateway

// hub_mirror.go -- operator mirrors of community package bytes on the gateway hub (plan row CSH-14, storage tier
// T4 "NEXUS gateways / federation hubs mirror popular or requested items"; feature page docs/features/community-hub.md
// section 14). Off unless GATEWAY_HUB_MIRROR=on (needs GATEWAY_HUB=on and GATEWAY_HUB_DIR).
//
//	PUT    /v1/hub/listings/{cid}/car   (admin key)  body: the package's CAR v1; verified, then mirrored
//	GET    /v1/hub/listings/{cid}/car   (any key)    the mirrored CAR (application/vnd.ipld.car, DFS order)
//	DELETE /v1/hub/listings/{cid}/car   (admin key)  stop mirroring; blocks no other mirror uses are removed
//
// Inputs / trust boundaries: CAR bytes from an admin (still UNTRUSTED content: they could be wrong or tampered),
// the listing's signed manifest (verified when it was listed). Readers never trust the gateway either: nexus-share
// installs a CAR only after checking every block, the signed root and every file.
//
// Security controls:
//   - Integrity (CWE-345, NIST SI-7): every block is hashed against its CID on import (sharestore.ImportCAR, then
//     Write); the CAR root must equal the listing's signed root and the DAG must be complete before anything enters
//     the mirror store; the import goes to a temporary store first, so a bad upload leaves nothing behind.
//   - Access (NIST AC-3, CWE-285): uploading and removing need an admin key; reading needs any key (like every hub
//     route). Revoked items and publishers (CSH-18) are refused and their mirrors dropped with the listing.
//   - Licence (CSH-22): pointer-only listings are never mirrored; for models and datasets the licence must be in the
//     gateway's licence registry without the unknown or no-host flags (internal/licence).
//   - Resource limits (CWE-400, CWE-409, CWE-770): the upload is capped by the listing's signed size plus block
//     framing; the mirror store has a byte cap (GATEWAY_HUB_MIRROR_MAX_GB); one upload at a time.
//   - Storage (CWE-22, CWE-732, CWE-367): blocks are files named by CID text in the owner-only hub folder
//     (sharestore), mirrors.json is written atomically.
//   - Logging (CWE-117, NIST AU-3): API key id, CID and fixed words only.
//
// Dependencies: Go standard library; sharestore (the Go block store / CAR reader shared with p2pshare), sharepkg,
// internal/licence.

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/licence"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	hubMirrorsFile     = "mirrors.json"
	hubMirrorMaxBlocks = 4_000_000
)

// hubMirror holds mirrored package blocks.
type hubMirror struct {
	mu     sync.Mutex
	dir    string
	store  *sharestore.Store
	roots  map[string]string // manifest CID -> root CID
	upload atomic.Bool
}

// newHubMirror opens the mirror store under hubDir and drops mirrors that are no longer complete.
func newHubMirror(hubDir string, maxGB int) (*hubMirror, error) {
	dir := filepath.Join(hubDir, "mirror")
	st, err := sharestore.Open(filepath.Join(dir, "blocks"), int64(maxGB)<<30)
	if err != nil {
		return nil, err
	}
	m := &hubMirror{dir: dir, store: st, roots: map[string]string{}}
	// An upload cut off by a crash leaves its temporary store; nothing in it was accepted (CWE-459).
	if left, err := filepath.Glob(filepath.Join(dir, "upload-*")); err == nil {
		for _, d := range left {
			_ = os.RemoveAll(d)
		}
	}
	b, err := commonsReadCapped(filepath.Join(dir, hubMirrorsFile), 16<<20)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		var in map[string]string
		if json.Unmarshal(b, &in) != nil {
			// SECURITY: an unreadable mirror index stops start-up (fail closed, CWE-636).
			return nil, errors.New("mirrors.json is not valid")
		}
		for mc, rc := range in {
			root, err := sharestore.ParseCID(rc)
			if err != nil {
				continue
			}
			if miss, err := sharestore.Missing(st, root, hubMirrorMaxBlocks); err == nil && len(miss) == 0 {
				m.roots[mc] = rc
			}
		}
	}
	return m, nil
}

func (m *hubMirror) saveLocked() error {
	b, err := json.Marshal(m.roots)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(m.dir, hubMirrorsFile), b)
}

// has reports whether manifest CID mc is mirrored.
func (m *hubMirror) has(mc string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.roots[mc]
	return ok
}

// dagOf lists the blocks of a complete DAG.
func dagOf(s *sharestore.Store, root sharestore.CID) map[sharestore.CID]bool {
	out := map[sharestore.CID]bool{}
	stack := []sharestore.CID{root}
	for len(stack) > 0 && len(out) <= hubMirrorMaxBlocks {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if out[c] {
			continue
		}
		out[c] = true
		b, ok := s.Read(c)
		if ok && c.Codec == sharestore.CodecDagPB {
			if links, err := sharestore.NodeLinks(b); err == nil {
				stack = append(stack, links...)
			}
		}
	}
	return out
}

// drop stops mirroring mc and removes blocks no other mirror uses. Safe to call with the hub lock held (the mirror
// never takes the hub lock).
func (m *hubMirror) drop(mc string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rc, ok := m.roots[mc]
	if !ok {
		return
	}
	delete(m.roots, mc)
	root, err := sharestore.ParseCID(rc)
	if err == nil {
		keep := map[sharestore.CID]bool{}
		for _, other := range m.roots {
			if r, err := sharestore.ParseCID(other); err == nil {
				for c := range dagOf(m.store, r) {
					keep[c] = true
				}
			}
		}
		for c := range dagOf(m.store, root) {
			if !keep[c] {
				m.store.Remove(c)
			}
		}
	}
	if err := m.saveLocked(); err != nil {
		log.Printf("community hub mirror: index write failed")
	}
}

// mirrorLicenceOK applies the CSH-22 redistribution rule to a listing.
func mirrorLicenceOK(kind, spdx string, pointerOnly bool) error {
	if pointerOnly {
		return errors.New("pointer_only")
	}
	if kind != "model" && kind != "dataset" {
		return nil
	}
	for _, id := range licence.LicenceIds() {
		if strings.EqualFold(licence.SPDXOf(id), strings.TrimSpace(spdx)) {
			// SECURITY: unknown and no-host licences are never copied (fail closed, CWE-636).
			if licence.HasFlag(id, licence.FlagUnknown) {
				return errors.New("licence_unknown")
			}
			if licence.HasFlag(id, licence.FlagNoHost) {
				return errors.New("licence_no_host")
			}
			return nil
		}
	}
	return errors.New("licence_unknown")
}

// importCAR verifies a CAR for root in a temporary store and copies the blocks into the mirror store.
func (m *hubMirror) importCAR(r io.Reader, mc, rootText string, maxBytes int64) (int, error) {
	tmp, err := os.MkdirTemp(m.dir, "upload-")
	if err != nil {
		return 0, errors.New("write_failed")
	}
	defer os.RemoveAll(tmp)
	ts, err := sharestore.Open(filepath.Join(tmp, "b"), maxBytes)
	if err != nil {
		return 0, errors.New("write_failed")
	}
	root, n, err := sharestore.ImportCAR(ts, r, sharestore.ReadLimits{MaxTotalBytes: maxBytes, MaxBlocks: hubMirrorMaxBlocks})
	if err != nil {
		return 0, err
	}
	// SECURITY: the CAR must be exactly the signed content and complete (CWE-345).
	if root.String() != rootText {
		return 0, errors.New("root_mismatch")
	}
	if miss, err := sharestore.Missing(ts, root, hubMirrorMaxBlocks); err != nil || len(miss) > 0 {
		return 0, errors.New("incomplete")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var added []sharestore.CID
	for c := range dagOf(ts, root) {
		b, ok := ts.Read(c)
		if !ok {
			return 0, errors.New("incomplete")
		}
		if m.store.Has(c) {
			continue // shared with another mirror
		}
		if err := m.store.Write(c, b); err != nil {
			// SECURITY: the store cap holds (CWE-400); what this upload added is removed again.
			for _, x := range added {
				m.store.Remove(x)
			}
			return 0, errors.New("mirror_full")
		}
		added = append(added, c)
	}
	m.roots[mc] = rootText
	if err := m.saveLocked(); err != nil {
		// Not recorded on disk means not mirrored: undo, so the answer and the state agree.
		delete(m.roots, mc)
		for _, x := range added {
			m.store.Remove(x)
		}
		return 0, errors.New("write_failed")
	}
	return n, nil
}

// handleHubMirror serves PUT/GET/DELETE /v1/hub/listings/{cid}/car. The hub lock is NOT held by the caller.
func (g *Gateway) handleHubMirror(w http.ResponseWriter, r *http.Request, k *APIKey, cid string) *apiErr {
	m := g.share.mirror
	if m == nil {
		return newErr(404, "package mirrors are not enabled on this gateway", "not_found")
	}
	h := g.share
	h.mu.Lock()
	l := h.listings[cid]
	var kind, spdx, rootText string
	var pointerOnly bool
	var size int64
	var publisher string
	if l != nil {
		kind, spdx, rootText, pointerOnly, size, publisher = l.Kind, l.Licence, l.RootCID, l.PointerOnly, l.Bytes, l.Publisher
	}
	h.mu.Unlock()
	if l == nil {
		return newErr(404, "not listed on this hub", "not_found")
	}
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		rc, ok := m.roots[cid]
		m.mu.Unlock()
		if !ok {
			return newErr(404, "this listing is not mirrored here", "not_found")
		}
		root, err := sharestore.ParseCID(rc)
		if err != nil {
			return newErr(500, "mirror index damaged", "internal_error")
		}
		// SECURITY: a stalled reader cannot hold the connection forever; the time grows with the size (CWE-400).
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(mirrorTransferTime(size)))
		w.Header().Set("Content-Type", "application/vnd.ipld.car;version=1;order=dfs;dups=n")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		// Blocks are re-hashed by Read; a reader verifies again on install.
		if _, err := sharestore.WriteCAR(m.store, root, w, hubMirrorMaxBlocks); err != nil {
			log.Printf("community hub mirror: send failed cid=%s", cid)
		}
		return nil
	case http.MethodPut, http.MethodDelete:
		// SECURITY: only an admin decides what this gateway hosts (NIST AC-3, CWE-285).
		if k == nil || k.Role != "admin" {
			return newErr(403, "only an admin key may change mirrors", "forbidden")
		}
		if r.Method == http.MethodDelete {
			m.drop(cid)
			log.Printf("community hub mirror: removed key=%s cid=%s", k.ID, cid)
			return ok(w, Map{"mirrored": false})
		}
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	if g.hubRev.revoked(cid, publisher) {
		return newErr(403, "this item or its publisher was revoked by the hub authority", "revoked")
	}
	if err := mirrorLicenceOK(kind, spdx, pointerOnly); err != nil {
		return newErr(409, "this listing may not be mirrored ("+err.Error()+")", "not_allowed")
	}
	if m.has(cid) {
		return ok(w, Map{"mirrored": true, "root_cid": rootText})
	}
	// SECURITY: one upload at a time (CWE-770).
	if !m.upload.CompareAndSwap(false, true) {
		return newErr(429, "another mirror upload is running", "rate_limit_exceeded")
	}
	defer m.upload.Store(false)
	// SECURITY: the body cannot exceed the signed size plus CAR framing (CWE-400, CWE-409).
	maxBytes := size + size/50 + (64 << 20)
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+(16<<20))
	// The server's 30 s read timeout suits API calls, not packages of many GB; the longer limit is still bounded by
	// the signed size, and only an admin reaches this line (CWE-400).
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(mirrorTransferTime(maxBytes)))
	start := time.Now()
	n, err := m.importCAR(r.Body, cid, rootText, maxBytes)
	if err != nil {
		log.Printf("community hub mirror: refused key=%s cid=%s why=%s", k.ID, cid, sanitizeWord(err.Error()))
		code := 400
		if err.Error() == "mirror_full" {
			code = 507
		}
		return newErr(code, "the CAR was refused ("+sanitizeWord(err.Error())+")", "bad_car")
	}
	// SECURITY: the listing may have been deleted or revoked while the upload ran; its bytes must not stay (CWE-367).
	h.mu.Lock()
	still := h.listings[cid] != nil
	h.mu.Unlock()
	if !still || g.hubRev.revoked(cid, publisher) {
		m.drop(cid)
		return newErr(409, "the listing was removed during the upload", "conflict")
	}
	log.Printf("community hub mirror: added key=%s cid=%s blocks=%d", k.ID, cid, n)
	return ok(w, Map{"mirrored": true, "root_cid": rootText, "blocks": n, "took_ms": time.Since(start).Milliseconds()})
}

// mirrorTransferTime is the longest one package transfer of n bytes may take: a minute plus n at minFetchRate.
func mirrorTransferTime(n int64) time.Duration {
	return 60*time.Second + time.Duration(n/minFetchRate)*time.Second
}

// sanitizeWord keeps an error code to [a-z0-9_:] for logs and answers (CWE-117).
func sanitizeWord(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == ':' {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

// mirroredList returns the mirrored manifest CIDs, sorted (status and tests).
func (m *hubMirror) mirroredList() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.roots))
	for k := range m.roots {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
