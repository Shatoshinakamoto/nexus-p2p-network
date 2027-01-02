// Command p2pwitness gives the signed training ledger a public time stamp, and checks it (row DST-11 of
// docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md; docs/commands/p2pwitness.md). Subcommands:
//
//	p2pwitness post  --ledger DIR --witness DIR --log URL --log-key HEX [--signer HEX] [--allow-http]
//	                                  put the newest record of each chain into the receipt log, keep the proof
//	p2pwitness check --ledger DIR --witness DIR --log-key HEX [--log URL] [--allow-http]
//	                                  do the kept proofs still fit the ledger, and (with --log) the log?
//
// Purpose: every signer of the ledger has its own hash chain, so a changed record breaks the chain and two versions
// seen together prove a fork (nexus-engine crates/nexus-distil/src/ledger.rs). Neither helps a peer that only ever saw
// the second version. A record that was put into an independent append-only log existed at the time the log signed, and
// a chain that was written anew afterwards no longer holds it. The ledger needs no log to work: this is an extra proof.
//
// Inputs / trust boundaries: ledger records, proof files and the log's answers (all UNTRUSTED); the pinned log keys are
// the caller's choice. Outputs: one proof file per witnessed head, a JSON report.
//
// Security controls:
//   - CWE-345, CWE-347, NIST AU-10: records are verified by sharepkg, tree heads and proofs by receiptlog; only a pinned
//     log key counts. A proof is written only after it was verified.
//   - CWE-200, NIST AC-4: only a SHA-256 leaves the machine, never a record, a name or a key. The log does see the
//     address of the caller, and whoever holds the ledger can recompute the digest.
//   - CWE-319, CWE-601: https only (http with --allow-http, INSECURE, DEV ONLY), no redirects.
//   - CWE-22, CWE-59, CWE-732: file names are built from verified hex and numbers, links are refused, files are 0600.
//   - CWE-400: caps on files, bytes, answers and time. CWE-636: anything that cannot be checked makes `check` fail.
//
// Exit codes: 0 done and all proofs hold; 1 failure or a proof that does not hold; 2 bad usage.
//
// Dependencies: Go standard library, receiptlog and sharepkg (this module).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/receiptlog"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	// digestPrefix separates these digests from every other use of the log (CWE-347).
	digestPrefix = "NEXUS-DISTIL-HEAD-V1\n"
	maxFiles     = 100_000 // records of a ledger, as nexus-distil MAX_ENTRIES
	maxProofFile = 32 << 10
	maxAnswer    = 32 << 10
)

var hexKey = regexp.MustCompile(`^[0-9a-f]{64}$`)

// proof is one witnessed head: the content of a proof file. Everything in it can be given to other people.
type proof struct {
	V         int             `json:"v"`
	Signer    string          `json:"signer"`
	Seq       int64           `json:"seq"`
	CID       string          `json:"cid"`
	Index     uint64          `json:"index"`
	STH       json.RawMessage `json:"sth"`
	Inclusion []string        `json:"inclusion"`
}

// digest is what the log holds for a head.
func (p *proof) digest() [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%s%s\n%d\n%s", digestPrefix, p.Signer, p.Seq, p.CID)))
}

// verify checks the proof by itself, without ledger or log.
//
// Returns the signed tree head, whose Timestamp is the latest moment the record can have been written.
func (p *proof) verify(logKeys []string) (*receiptlog.STH, error) {
	if p.V != 1 || !hexKey.MatchString(p.Signer) || p.Seq < 0 || p.CID == "" {
		return nil, errors.New("bad_proof")
	}
	sth, err := receiptlog.VerifySTH(p.STH, logKeys)
	if err != nil {
		return nil, err
	}
	d := p.digest()
	if !receiptlog.VerifyInclusion(d[:], p.Index, sth.Size, p.Inclusion, sth.Root) {
		return nil, errors.New("not_in_log")
	}
	return sth, nil
}

// chain is what the ledger folder holds of one signer.
type chain struct {
	at     map[int64]*sharepkg.DistilRecord
	forked bool
}

// head returns the last record of the unbroken start of the chain, or nil. Only that part counts in the ledger.
func (c *chain) head() *sharepkg.DistilRecord {
	var last *sharepkg.DistilRecord
	for seq := int64(0); ; seq++ {
		r := c.at[seq]
		if r == nil || (last != nil && r.Prev != last.CID) {
			return last
		}
		last = r
	}
}

// readSmall reads a regular file of at most max bytes; a link is refused (CWE-59, CWE-400).
func readSmall(path string, max int64) ([]byte, error) {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("not a small regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unreadable")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("unreadable")
	}
	return b, nil
}

// jsonFiles lists the *.json files of a folder.
func jsonFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("folder cannot be read")
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	if len(out) > maxFiles {
		return nil, errors.New("too many files in the folder")
	}
	return out, nil
}

// readLedger verifies the records of a ledger folder and sorts them by signer. Files that are no valid record are
// counted, not used: the folder also holds settings of nexus-distil.
func readLedger(dir string) (map[string]*chain, int, error) {
	files, err := jsonFiles(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("ledger: %w", err)
	}
	chains, skipped := map[string]*chain{}, 0
	pol := sharepkg.PolicyFromEnv()
	for _, f := range files {
		b, err := readSmall(f, sharepkg.MaxDistilRecord)
		if err != nil {
			skipped++
			continue
		}
		// SECURITY: a record counts only with its signer's valid signature (CWE-347).
		r, err := sharepkg.VerifyDistilRecord(b, pol)
		if err != nil {
			skipped++
			continue
		}
		c := chains[r.Signer]
		if c == nil {
			c = &chain{at: map[int64]*sharepkg.DistilRecord{}}
			chains[r.Signer] = c
		}
		if o := c.at[r.Seq]; o != nil && o.CID != r.CID {
			c.forked = true
			continue
		}
		c.at[r.Seq] = r
	}
	return chains, skipped, nil
}

// readProofs reads and verifies all proof files. A file that does not verify is an error: these files are this
// program's own, so one that fails was damaged or changed.
func readProofs(dir string, logKeys []string) ([]*proof, []*receiptlog.STH, error) {
	files, err := jsonFiles(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("witness: %w", err)
	}
	var ps []*proof
	var sths []*receiptlog.STH
	for _, f := range files {
		b, err := readSmall(f, maxProofFile)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		p := &proof{}
		if err := strict(b, p); err != nil {
			return nil, nil, fmt.Errorf("%s: not a proof file", filepath.Base(f))
		}
		sth, err := p.verify(logKeys)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		ps, sths = append(ps, p), append(sths, sth)
	}
	return ps, sths, nil
}

// strict decodes exactly one JSON value without unknown fields (CWE-20).
func strict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// logClient talks to a receipt log.
type logClient struct {
	base string
	keys []string
	http *http.Client
}

func newLogClient(raw string, allowHTTP bool, keys []string) (*logClient, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("--log must be a plain base URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP) {
		return nil, errors.New("--log must be https (http only with --allow-http, INSECURE, DEV ONLY)")
	}
	return &logClient{base: u.String(), keys: keys, http: &http.Client{Timeout: 30 * time.Second,
		// SECURITY: an answer from another host is not the log's answer (CWE-601).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// do sends one request and returns the answer's bytes. The log's error text is not repeated (CWE-150).
func (c *logClient) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("the log cannot be reached")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(b) > maxAnswer {
		return nil, errors.New("the log's answer is unreadable")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("the log answered with status %d", resp.StatusCode)
	}
	return b, nil
}

// extends asks the log for the proof that the tree of `to` only added to the tree of `from`, and checks it.
func (c *logClient) extends(ctx context.Context, from, to *receiptlog.STH) error {
	if from.Size > to.Size {
		return errors.New("the log is shorter than before")
	}
	var a struct {
		First  uint64   `json:"first"`
		Second uint64   `json:"second"`
		Proof  []string `json:"proof"`
	}
	if from.Size < to.Size {
		b, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/receipts/consistency?first=%d&second=%d", from.Size, to.Size), nil)
		if err != nil {
			return err
		}
		if strict(b, &a) != nil {
			return errors.New("the log's answer is unreadable")
		}
	}
	// SECURITY: this is what catches a log that rewrote its own history (NIST AU-9).
	if !receiptlog.VerifyConsistency(from.Size, to.Size, a.Proof, from.Root, to.Root) {
		return errors.New("the log rewrote its history")
	}
	return nil
}

// witness puts one head into the log and returns the verified proof.
func (c *logClient) witness(ctx context.Context, r *sharepkg.DistilRecord) (*proof, *receiptlog.STH, error) {
	p := &proof{V: 1, Signer: r.Signer, Seq: r.Seq, CID: r.CID}
	d := p.digest()
	body, _ := json.Marshal(map[string]string{"digest": hex.EncodeToString(d[:])})
	b, err := c.do(ctx, http.MethodPost, "/v1/receipts", body)
	if err != nil {
		return nil, nil, err
	}
	var a struct {
		Index     uint64          `json:"index"`
		Size      uint64          `json:"size"`
		STH       json.RawMessage `json:"sth"`
		Inclusion []string        `json:"inclusion"`
	}
	if strict(b, &a) != nil {
		return nil, nil, errors.New("the log's answer is unreadable")
	}
	p.Index, p.STH, p.Inclusion = a.Index, a.STH, a.Inclusion
	sth, err := p.verify(c.keys)
	if err != nil {
		return nil, nil, fmt.Errorf("the log's proof does not hold: %w", err)
	}
	return p, sth, nil
}

// save writes a proof file, whole or not at all. A file that is there already is kept: it is the older proof.
func save(dir string, p *proof) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".proof-*") // 0600 (CWE-732)
	if err != nil {
		return errors.New("witness: folder cannot be written")
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(append(b, '\n'))
	serr := tmp.Sync()
	if cerr := tmp.Close(); werr != nil || serr != nil || cerr != nil {
		return errors.New("witness: proof not written")
	}
	// SECURITY: the name is made of verified hex and a number, never of text from the log (CWE-22).
	path := filepath.Join(dir, fmt.Sprintf("%s-%d.json", p.Signer, p.Seq))
	if _, err := os.Lstat(path); err == nil {
		return errors.New("witness: there is another proof for this place")
	}
	return os.Rename(tmp.Name(), path)
}

// report is what both subcommands print.
type report struct {
	Chains    int      `json:"chains"`
	Skipped   int      `json:"skipped_files"`
	Posted    int      `json:"posted"`
	Proofs    int      `json:"proofs"`
	Holding   int      `json:"holding"`
	Problems  []string `json:"problems"`
	OldestUTC string   `json:"oldest,omitempty"`
	NewestUTC string   `json:"newest,omitempty"`
}

// compare holds the proofs against the ledger: the record of each proof must still stand at its place.
func compare(rep *report, chains map[string]*chain, ps []*proof, sths []*receiptlog.STH) {
	var lo, hi int64
	for i, p := range ps {
		if t := sths[i].Timestamp; lo == 0 || t < lo {
			lo = t
		}
		hi = max(hi, sths[i].Timestamp)
		var r *sharepkg.DistilRecord
		if c := chains[p.Signer]; c != nil {
			r = c.at[p.Seq]
		}
		switch {
		case r == nil:
			rep.Problems = append(rep.Problems, fmt.Sprintf("missing: record %d of %s", p.Seq, p.Signer))
		case r.CID != p.CID:
			rep.Problems = append(rep.Problems, fmt.Sprintf("rewritten: record %d of %s", p.Seq, p.Signer))
		default:
			rep.Holding++
		}
	}
	rep.Proofs = len(ps)
	if len(ps) > 0 {
		rep.OldestUTC, rep.NewestUTC = time.Unix(lo, 0).UTC().Format(time.RFC3339), time.Unix(hi, 0).UTC().Format(time.RFC3339)
	}
}

// newest returns the tree head of the largest tree, or nil.
func newest(sths []*receiptlog.STH) *receiptlog.STH {
	var n *receiptlog.STH
	for _, s := range sths {
		if n == nil || s.Size > n.Size {
			n = s
		}
	}
	return n
}

// post witnesses the head of each chain that has no proof yet. It stops before posting when an older proof does not
// hold: a witness of a rewritten chain would make the rewriting look fine.
func post(ctx context.Context, ledger, dir, signer string, c *logClient) (*report, error) {
	chains, skipped, err := readLedger(ledger)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("witness: folder cannot be made")
	}
	ps, sths, err := readProofs(dir, c.keys)
	if err != nil {
		return nil, err
	}
	rep := &report{Chains: len(chains), Skipped: skipped, Problems: []string{}}
	compare(rep, chains, ps, sths)
	if len(rep.Problems) > 0 {
		return rep, nil
	}
	have := map[string]bool{}
	for _, p := range ps {
		have[fmt.Sprintf("%s-%d", p.Signer, p.Seq)] = true
	}
	signers := make([]string, 0, len(chains))
	for s := range chains {
		if signer == "" || s == signer {
			signers = append(signers, s)
		}
	}
	if signer != "" && len(signers) == 0 {
		return nil, errors.New("the ledger holds no record of this signer")
	}
	sort.Strings(signers)
	last := newest(sths)
	for _, s := range signers {
		if chains[s].forked {
			rep.Problems = append(rep.Problems, "forked: "+s)
			continue
		}
		h := chains[s].head()
		if h == nil || have[fmt.Sprintf("%s-%d", s, h.Seq)] {
			continue
		}
		p, sth, err := c.witness(ctx, h)
		if err != nil {
			return nil, err
		}
		if last != nil {
			if err := c.extends(ctx, last, sth); err != nil {
				return nil, err
			}
		}
		if err := save(dir, p); err != nil {
			return nil, err
		}
		last = sth
		rep.Posted++
	}
	return rep, nil
}

// check holds the proofs against the ledger and, with a log client, the log's present tree against every proof.
func check(ctx context.Context, ledger, dir string, keys []string, c *logClient) (*report, error) {
	chains, skipped, err := readLedger(ledger)
	if err != nil {
		return nil, err
	}
	ps, sths, err := readProofs(dir, keys)
	if err != nil {
		return nil, err
	}
	rep := &report{Chains: len(chains), Skipped: skipped, Problems: []string{}}
	compare(rep, chains, ps, sths)
	for s, ch := range chains {
		if ch.forked {
			rep.Problems = append(rep.Problems, "forked: "+s)
		}
	}
	sort.Strings(rep.Problems)
	if c == nil || len(sths) == 0 {
		return rep, nil
	}
	b, err := c.do(ctx, http.MethodGet, "/v1/receipts/sth", nil)
	if err != nil {
		return nil, err
	}
	now, err := receiptlog.VerifySTH(b, keys)
	if err != nil {
		return nil, err
	}
	seen := map[uint64][32]byte{}
	for _, s := range sths {
		if root, ok := seen[s.Size]; ok && root == s.Root {
			continue
		}
		seen[s.Size] = s.Root
		if err := c.extends(ctx, s, now); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

const usage = "usage: p2pwitness post|check --ledger DIR --witness DIR --log-key HEX [--log URL] [--signer HEX] [--allow-http] (docs/commands/p2pwitness.md)"

// run is main without the process: it returns the exit code.
func run(ctx context.Context, args []string, out, errw io.Writer) int {
	bad := func(msg string) int {
		fmt.Fprintln(errw, "error:", msg)
		return 2
	}
	if len(args) == 0 || (args[0] != "post" && args[0] != "check") {
		return bad(usage)
	}
	fs := flag.NewFlagSet("p2pwitness "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	ledger := fs.String("ledger", "", "ledger folder of nexus-distil")
	dir := fs.String("witness", "", "folder of the proofs")
	logURL := fs.String("log", "", "base URL of the receipt log")
	keyList := fs.String("log-key", "", "public key of the log, 64 hex; several with commas")
	signer := fs.String("signer", "", "only the chain of this key (post)")
	allowHTTP := fs.Bool("allow-http", false, "INSECURE, DEV ONLY: plain http")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	if fs.NArg() != 0 || *ledger == "" || *dir == "" || *keyList == "" || (args[0] == "post" && *logURL == "") {
		return bad(usage)
	}
	if args[0] == "check" && *signer != "" {
		return bad("--signer is for post")
	}
	keys := strings.Split(*keyList, ",")
	for _, k := range keys {
		if !hexKey.MatchString(k) {
			return bad("--log-key must be 64 lowercase hex characters")
		}
	}
	if *signer != "" && !hexKey.MatchString(*signer) {
		return bad("--signer must be 64 lowercase hex characters")
	}
	var c *logClient
	if *logURL != "" {
		var err error
		if c, err = newLogClient(*logURL, *allowHTTP, keys); err != nil {
			return bad(err.Error())
		}
	}
	var rep *report
	var err error
	if args[0] == "post" {
		rep, err = post(ctx, *ledger, *dir, *signer, c)
	} else {
		rep, err = check(ctx, *ledger, *dir, keys, c)
	}
	if err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 1
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if enc.Encode(rep) != nil || len(rep.Problems) > 0 {
		return 1
	}
	return 0
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
