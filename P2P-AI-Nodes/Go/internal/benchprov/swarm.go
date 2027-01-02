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
//	runtime's answer is read as a status code only (package benchnet).
//
// Outputs: HTTP POSTs to the loopback runtime.
// Security controls (CWE-918, CWE-347, CWE-522, CWE-400, CWE-59; NIST SC-7, SI-7):
//   - CWE-918 / NIST SC-7: the runtime address must be a literal loopback address without credentials, path or
//     query; no proxy and no redirects, so the token never leaves the machine.
//   - CWE-347 / NIST SI-7: a file is sent only when sharepkg.VerifyBenchResult accepts it.
//   - CWE-522: the token comes from an owner-only file and is never printed.
//   - CWE-400 / CWE-59: at most 1,000 regular files of at most 256 KiB; symlinks are not followed.
//
// Dependencies: the repository's own sharepkg verifier and benchnet client; standard library otherwise.
// =============================================================================
package benchprov

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	swarmMaxRecord = 256 << 10
	swarmMaxFiles  = 1000
)

// SwarmReport counts what one publish call did.
type SwarmReport struct {
	Sent    int // the runtime accepted the record (new or already held)
	Skipped int // not a verified result record, too long, or refused by the runtime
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
	tok, err := swarmToken(tokenFile)
	if err != nil {
		return rep, err
	}
	files, err := swarmFiles(paths)
	if err != nil {
		return rep, err
	}
	c, err := benchnet.New(base, tok)
	if err != nil {
		return rep, err
	}
	defer c.Close()
	pol := sharepkg.PolicyFromEnv()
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
		switch _, err := c.Send(ctx, raw); {
		case err == nil:
			rep.Sent++
		case errors.Is(err, benchnet.ErrUnreachable) || errors.Is(err, benchnet.ErrToken) || errors.Is(err, benchnet.ErrOff):
			return rep, err // the other files would fare no better
		default:
			rep.Skipped++
		}
	}
	return rep, nil
}
