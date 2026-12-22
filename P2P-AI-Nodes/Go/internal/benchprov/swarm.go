// =============================================================================
// File: internal/benchprov/swarm.go
// Purpose: NBS-36 (first part): hand signed benchmark result records to the benchmark peer network through a
//
//	nexus-runtime on this machine that has `share_bench` on (nexus-engine
//	docs/features/benchmark-record-swarm.md). From there the records pass from peer to peer, so a provider's
//	results do not depend on one gateway. Used by `p2pbench swarm-publish`.
//
// Inputs / trust boundaries: record files from this provider's own folders (still verified before they leave); the
//
//	runtime's answer is read as a status code only.
//
// Outputs: HTTP POSTs to the loopback runtime.
// Security controls (CWE-918, CWE-347, CWE-522, CWE-400, CWE-59; NIST SC-7, SI-7):
//   - CWE-918 / NIST SC-7: the runtime address must be a literal loopback address without credentials, path or
//     query; no proxy and no redirects, so the token never leaves the machine.
//   - CWE-347 / NIST SI-7: a file is sent only when sharepkg.VerifyBenchResult accepts it.
//   - CWE-522: the token comes from an owner-only file and is never printed.
//   - CWE-400 / CWE-59: at most 1,000 regular files of at most 256 KiB; symlinks are not followed.
//
// Dependencies: standard library and the repository's own sharepkg verifier.
// =============================================================================
package benchprov

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	swarmMaxRecord = 256 << 10
	swarmMaxFiles  = 1000
	swarmCallTime  = 20 * time.Second
	swarmPath      = "/v1/nexus/swarm/bench/records"
)

// SwarmReport counts what one publish call did.
type SwarmReport struct {
	Sent    int // the runtime accepted the record (new or already held)
	Skipped int // not a verified result record, too long, or refused by the runtime
}

// SwarmRuntimeOK reports whether raw is http(s) on a literal loopback address with nothing else in it.
//
// SECURITY: stops the token and the records from going to another host (CWE-918).
func SwarmRuntimeOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// swarmToken reads the runtime's management token: owner-only regular file, 16 to 512 printable ASCII characters
// (CWE-522, CWE-732, CWE-113).
func swarmToken(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return "", errors.New("the token file must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the token file must not be readable by group or others (chmod 600)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("cannot read the token file")
	}
	tok := strings.TrimSpace(string(raw))
	if len(tok) < 16 || len(tok) > 512 {
		return "", errors.New("the token must be 16 to 512 characters")
	}
	for _, c := range []byte(tok) {
		if c < 0x21 || c > 0x7e {
			return "", errors.New("the token must be printable ASCII without spaces")
		}
	}
	return tok, nil
}

// swarmFiles lists the record files behind paths: a file itself, or the *.json files directly in a folder.
func swarmFiles(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Lstat(p) // SECURITY: Lstat, a symlink is neither followed nor sent (CWE-59)
		if err != nil {
			return nil, errors.New("cannot read " + filepath.Base(p))
		}
		switch {
		case st.Mode().IsRegular():
			out = append(out, p)
		case st.IsDir():
			es, err := os.ReadDir(p)
			if err != nil {
				return nil, errors.New("cannot read the folder " + filepath.Base(p))
			}
			for _, e := range es {
				if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
					out = append(out, filepath.Join(p, e.Name()))
				}
			}
		default:
			return nil, errors.New(filepath.Base(p) + " is not a file or folder")
		}
		if len(out) > swarmMaxFiles {
			return nil, errors.New("more than 1000 files")
		}
	}
	sort.Strings(out)
	return out, nil
}

// SwarmPublish sends every verified result record behind paths to the runtime at base.
//
// Parameters: base = the runtime's loopback address; tokenFile = owner-only file with its management token; paths =
// record files or folders of them. Returns the counts, or an error for bad settings, an unreachable runtime, a
// refused token (401/403) or a runtime that does not share benchmark records (409).
//
// SECURITY: see the file header; a record is verified here before it leaves (CWE-347), and the runtime verifies it
// again before it stores it.
func SwarmPublish(ctx context.Context, base, tokenFile string, paths []string) (SwarmReport, error) {
	var rep SwarmReport
	if !SwarmRuntimeOK(base) {
		return rep, errors.New("the runtime address must be http(s)://127.0.0.1:<port>")
	}
	tok, err := swarmToken(tokenFile)
	if err != nil {
		return rep, err
	}
	files, err := swarmFiles(paths)
	if err != nil {
		return rep, err
	}
	client := &http.Client{Timeout: swarmCallTime, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	pol := sharepkg.PolicyFromEnv()
	target := strings.TrimRight(base, "/") + swarmPath
	for _, f := range files {
		st, err := os.Lstat(f)
		if err != nil || !st.Mode().IsRegular() || st.Size() > swarmMaxRecord {
			rep.Skipped++
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil || len(raw) > swarmMaxRecord {
			rep.Skipped++
			continue
		}
		if _, err := sharepkg.VerifyBenchResult(raw, pol); err != nil {
			rep.Skipped++ // other JSON in the folder (bundles, notes) is simply not a record
			continue
		}
		code, err := swarmPost(ctx, client, target, tok, raw)
		if err != nil {
			return rep, err
		}
		switch code {
		case http.StatusOK:
			rep.Sent++
		case http.StatusUnauthorized, http.StatusForbidden:
			return rep, errors.New("the runtime refused the token")
		case http.StatusConflict:
			return rep, errors.New("the runtime does not share benchmark records (nexus-runtime swarm set share_bench on)")
		default:
			rep.Skipped++
		}
	}
	return rep, nil
}

func swarmPost(ctx context.Context, c *http.Client, target, tok string, raw []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, swarmCallTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return 0, errors.New("cannot build the request")
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := c.Do(req)
	if err != nil {
		return 0, errors.New("cannot reach the runtime") // SECURITY: no URL or token in the text (CWE-209)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	return res.StatusCode, nil
}
