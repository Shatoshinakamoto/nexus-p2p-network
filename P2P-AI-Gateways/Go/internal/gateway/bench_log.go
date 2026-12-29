package gateway

// bench_log.go -- NBS-19 (replica side): GET /v1/bench/log hands the signed benchmark queue log out, page by page,
// so an off-site replica (the master registry's bench replica in the private master repository, bench_replica.ts) can keep a
// verified copy and witness its head. docs/features/benchmark-queue.md section "Queue log replica".
//
// Security summary: full admin key only (NIST AC-3, AC-6; the log names job ids, model CIDs and provider key ids);
// CWE-400 bounded pages (limit <= 1,000 lines, <= 8 MiB a page) and only the bytes already written when the call
// started are read (complete, fsynced lines; no lock held while reading); CWE-367 the file is opened under the queue
// lock together with its line numbers, so a compaction cannot come between them; the lines are handed out exactly as
// signed (NIST AU-9, AU-10: a replica checks every line's chain and Ed25519 signature itself, it never trusts this
// route).
//
// Inputs / trust boundaries: `from` and `limit` are untrusted query values (allow-listed integers, CWE-20).

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const (
	benchLogPageLines = 1000
	benchLogPageBytes = 8 << 20
)

// benchLogPage serves GET /v1/bench/log?from=N[&limit=M] for a full admin key.
// It returns the queue's public key, its domain, the current head (n) and up to `limit` lines with n >= from.
func (g *Gateway) benchLogPage(w http.ResponseWriter, r *http.Request, b *benchBook, k *APIKey) *apiErr {
	if k.Role != "admin" {
		return newErr(403, "a full admin key is required", "forbidden") // SECURITY: AC-6
	}
	q := r.URL.Query()
	from, limit := int64(1), int64(benchLogPageLines)
	// SECURITY: allow-listed integers only (CWE-20).
	if v := q.Get("from"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return newErr(400, "from must be a positive integer", "bad_request")
		}
		from = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 || n > benchLogPageLines {
			return newErr(400, "limit must be 1..1000", "bad_request")
		}
		limit = n
	}
	b.mu.Lock()
	head, size, pub, base := b.n, b.fileSize, hex.EncodeToString(b.pub), b.logBase
	durable, closed := b.file != nil, b.closed
	var fh *os.File
	var err error
	if durable && !closed && from > base && from <= head {
		// SECURITY: opened before the lock is given back. A compaction right after it would put another file under
		// this name, and its lines would be handed out with the numbers of the old one (CWE-367).
		fh, err = os.Open(b.file.Name())
	}
	b.mu.Unlock()
	if fh != nil {
		defer fh.Close()
	}
	if closed {
		return newErr(503, "the gateway is stopping; try again shortly", "unavailable")
	}
	if !durable {
		return newErr(409, "the queue has no log file (GATEWAY_BENCH_QUEUE_FILE is not set)", "not_durable")
	}
	if from <= base {
		// The lines before base were compacted away; they are in the archived file the compaction left beside the
		// queue file (bench_compact.go). A replica that is this far behind fetches that file instead.
		return newErr(410, fmt.Sprintf("lines before %d were compacted; read the archived queue file", base+1), "compacted")
	}
	lines := []string{}
	if from <= head {
		if err != nil {
			return newErr(500, "cannot read the queue log", "log_unreadable")
		}
		// SECURITY: only the bytes that were complete when the call started (no torn last line), no lock held.
		sc := bufio.NewScanner(io.LimitReader(fh, size))
		sc.Buffer(make([]byte, 0, 4096), benchLineLimit)
		n, bytes := base, int64(0)
		for sc.Scan() {
			n++
			if n < from {
				continue
			}
			line := sc.Text()
			if int64(len(lines)) >= limit || bytes+int64(len(line)) > benchLogPageBytes {
				break
			}
			bytes += int64(len(line))
			lines = append(lines, line)
		}
		if sc.Err() != nil {
			return newErr(500, "cannot read the queue log", "log_unreadable")
		}
	}
	return ok(w, Map{"object": "bench.log", "public_key": pub, "domain": strings.TrimSuffix(benchLogDomain, "\x00"),
		"head": head, "from": from, "lines": lines})
}
