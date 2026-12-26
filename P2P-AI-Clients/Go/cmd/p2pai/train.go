package main

// train.go: `p2pai train`, the training board of a gateway from a terminal (docs/commands/p2pai-train.md; feature page
// docs/features/training-board.md; plan rows DST-10b, DST-10c and LTS-6).
//
// Purpose: moves signed files between a gateway and the folders of the nexus-engine programs that make and check them:
// `nexus-distil` (jobs, choice of a provider, sealed data, ledger) and `nexus-runtime lora-provider` / `lora-accept`.
// Nothing is signed, decrypted or judged here. The loops are in train_provide.go (provider) and train_carry.go (requester).
//
// Inputs / trust boundaries: folders and files the person names; answers and files from the gateway (UNTRUSTED). The
// engine programs verify every signature before they use a file.
//
// Security controls:
//   - CWE-22, CWE-73: names from the gateway become file names only as well-formed content ids.
//   - CWE-59, CWE-732, CWE-459: new files only (O_EXCL, 0600), written as .part and renamed when complete.
//   - CWE-345: a fetched record, adapter or receipt must have the content id it was asked by.
//   - CWE-200, NIST AC-4: `send` refuses a file that is not a sealed package, so plain training data is never uploaded
//     by mistake.
//   - CWE-150: text from the gateway is printed without control characters.
//
// Dependencies: Go standard library and ../../p2pai.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-clients/go/p2pai"
)

const trainUsage = `train: status, demand, list, post, get, withdraw, fetch, send, push, pull, provide, carry
  train status                              board id, your account id, limits (both ids go into the provider file)
  train demand                              which kinds of tasks fail most on this gateway
  train list [--kind K] [--job CID] [--signer HEX]    K: offer job claim result verdict repeat plan
                                            lesson check effect
  train post FILE...                        post signed records (a job, a verdict, a repeat, an offer)
  train get CID -o FILE                     the exact bytes of one record
  train withdraw CID                        take back an offer, or a job or claim whose data was not sent
  train fetch JOB --out DIR                 claims of a job, and results with their adapters: one folder per claim
  train send CLAIM PACKAGE                  send the sealed data (nexus-distil release) to the chosen provider
  train push --ledger DIR                   post plans, results, checks and effects of a distillation ledger
  train pull --out DIR                      fetch those of everybody, for nexus-distil import
  train provide --inbox DIR --outbox DIR [--every 30s] [--once]
                                            work for the board with nexus-runtime lora-provider
  train carry --folder DIR [--every 30s] [--once]
                                            carry the jobs of NEXUS Desktop: post, fetch, send released data`

// The kinds of records a person names on the command line.
var trainKinds = map[string]string{
	"offer": "nexus-lora-offer-v1", "job": "nexus-lora-job-v1", "claim": "nexus-lora-claim-v1",
	"result": "nexus-lora-result-v1", "verdict": "nexus-lora-verdict-v1", "plan": "nexus-distil-plan-v1",
	"lesson": "nexus-distil-result-v1", "check": "nexus-distil-check-v1", "effect": "nexus-distil-effect-v1",
	"repeat": "nexus-lora-replay-v1",
}

// trainLedgerKinds are the kinds of the public distillation ledger.
var trainLedgerKinds = []string{"plan", "lesson", "check", "effect"}

// sealedMagic starts every sealed data package (nexus-engine, handover.rs).
const sealedMagic = "NXLORADATA1\n"

// Files of a claim folder, as the engine programs name them.
const (
	fileClaim   = "claim.json"
	fileDataKey = "data-key.json"
	fileResult  = "result.json"
	fileAdapter = "adapter.nxu"
	fileReceipt = "adapter.nxr"
)

func (c *cli) train(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("%s", trainUsage)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "status":
		b, err := c.client.Training(ctx)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(b)
		}
		fmt.Fprintf(c.out, "board %s\naccount %s\nrecords %d, largest file %d MiB, credits %t\nyours: %d open job(s), %d claim(s), %d credits held\n",
			sanitize(b.Board), sanitize(b.Account), b.Records, b.MaxFileBytes>>20, b.Credits, b.Mine.Jobs, b.Mine.Claims,
			b.Mine.CreditsHeld)
		return nil
	case "demand":
		d, err := c.client.TrainingDemand(ctx)
		if err != nil {
			return err
		}
		return c.printJSON(d)
	case "list":
		return c.trainList(ctx, rest)
	case "post":
		if len(rest) == 0 {
			return usagef("train post: name at least one signed record file")
		}
		for _, f := range rest {
			raw, err := readRecordFile(f)
			if err != nil {
				return err
			}
			r, err := c.client.PostTrainingRecord(ctx, raw, "")
			if err != nil {
				return fmt.Errorf("%s: %w", filepath.Base(f), err)
			}
			fmt.Fprintln(c.out, sanitize(r.CID))
		}
		return nil
	case "get":
		id, fs := splitID(rest), newFlags("train get")
		out := fs.String("o", "", "")
		if id == "" || fs.Parse(rest[1:]) != nil || fs.NArg() != 0 || *out == "" {
			return usagef("train get: usage: p2pai train get CID -o FILE")
		}
		raw, err := c.client.TrainingRecordBytes(ctx, id)
		if err != nil {
			return err
		}
		return writeNew(*out, raw)
	case "withdraw":
		id := splitID(rest)
		if id == "" || len(rest) != 1 {
			return usagef("train withdraw: usage: p2pai train withdraw CID")
		}
		return c.client.DeleteTrainingRecord(ctx, id)
	case "fetch":
		id, fs := splitID(rest), newFlags("train fetch")
		out := fs.String("out", "", "")
		if id == "" || fs.Parse(rest[1:]) != nil || fs.NArg() != 0 || *out == "" {
			return usagef("train fetch: usage: p2pai train fetch JOB --out DIR")
		}
		return c.trainFetch(ctx, id, *out)
	case "send":
		id := splitID(rest)
		if id == "" || len(rest) != 2 {
			return usagef("train send: usage: p2pai train send CLAIM PACKAGE")
		}
		return c.trainSend(ctx, id, rest[1])
	case "push":
		fs := newFlags("train push")
		dir := fs.String("ledger", "", "")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *dir == "" {
			return usagef("train push: usage: p2pai train push --ledger DIR")
		}
		return c.trainPush(ctx, *dir)
	case "pull":
		fs := newFlags("train pull")
		dir := fs.String("out", "", "")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *dir == "" {
			return usagef("train pull: usage: p2pai train pull --out DIR")
		}
		return c.trainPull(ctx, *dir)
	case "provide":
		return c.trainProvide(ctx, rest)
	case "carry":
		return c.trainCarry(ctx, rest)
	}
	return usagef("train: unknown subcommand %q\n%s", sanitize(sub), trainUsage)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// splitID returns the content id that must come first, or "".
func splitID(args []string) string {
	if len(args) == 0 || !p2pai.ValidContentID(args[0]) {
		return ""
	}
	return args[0]
}

func (c *cli) trainList(ctx context.Context, args []string) error {
	fs := newFlags("train list")
	kind, job, signer := fs.String("kind", "", ""), fs.String("job", "", ""), fs.String("signer", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || (*kind != "" && trainKinds[*kind] == "") {
		return usagef("train list: usage: p2pai train list [--kind offer|job|claim|result|verdict|repeat|plan|lesson|check|effect] [--job CID] [--signer HEX]")
	}
	list, err := c.client.TrainingRecords(ctx, p2pai.TrainingFilter{Kind: trainKinds[*kind], Job: *job, Signer: *signer})
	if err != nil {
		return err
	}
	if c.json {
		return c.printJSON(list)
	}
	for _, r := range list {
		note := ""
		switch r.Kind {
		case trainKinds["offer"]:
			note = fmt.Sprintf("price %d, up to %d h, %d MiB, open %t", r.Price, r.MaxHours, r.RAMMB, r.Open)
		case trainKinds["job"]:
			note = fmt.Sprintf("%s, %s, up to %d credits, until %s", r.State, r.Placement, r.PriceCap, r.ExpiresAt)
		case trainKinds["claim"]:
			note = fmt.Sprintf("price %d, data sent %t, until %s", r.Price, r.DataSent, r.ExpiresAt)
		case trainKinds["result"], trainKinds["lesson"], trainKinds["check"]:
			note = fmt.Sprintf("kept %t %s", r.Kept, r.Reason)
		case trainKinds["verdict"]:
			note = fmt.Sprintf("accepted %t %s", r.Accepted, r.Reason)
		case trainKinds["repeat"]:
			note = fmt.Sprintf("agrees %t, %.2f %% apart, second result %s", r.Agrees, float64(r.DistanceMicro)/10_000, r.Second)
		case trainKinds["effect"]:
			note = fmt.Sprintf("improved %t on %s", r.Improved, r.Axis)
		}
		fmt.Fprintln(c.out, sanitize(fmt.Sprintf("%s\t%s\t%.16s\t%s", r.CID, r.Kind, r.Signer, note)))
	}
	return nil
}

func (c *cli) trainFetch(ctx context.Context, job, dir string) error {
	out, err := c.fetchJob(ctx, job, dir)
	if err != nil {
		return err
	}
	if c.json {
		return c.printJSON(out)
	}
	if len(out) == 0 {
		fmt.Fprintln(c.errw, "nobody has claimed this job yet")
	}
	for _, f := range out {
		fmt.Fprintln(c.out, f)
	}
	return nil
}

// fetchJob writes what the board has about a job into dir/<claim cid>/, in the layout `nexus-distil claims` and
// `nexus-runtime lora-accept --from` read, and returns these folders, sorted. Files that are already there stay, so it can
// be called again.
func (c *cli) fetchJob(ctx context.Context, job, dir string) ([]string, error) {
	list, err := c.client.TrainingRecords(ctx, p2pai.TrainingFilter{Job: job})
	if err != nil {
		return nil, err
	}
	folders := map[string]bool{}
	for _, r := range list {
		claim, name := r.Claim, r.CID+".json"
		switch {
		case r.Kind == trainKinds["claim"]:
			claim, name = r.CID, fileClaim
		case r.Kind == trainKinds["result"]:
			claim, name = resultClaim(ctx, c.client, r)
		case r.Kind == "nexus-lora-datakey-v1":
			name = fileDataKey
		case r.Claim == "":
			continue // the job itself and the requester's own verdicts
		}
		// SECURITY: only a content id becomes a folder or file name (CWE-22).
		if !p2pai.ValidContentID(claim) || !p2pai.ValidContentID(r.CID) {
			return nil, errors.New("the gateway sent a record with a bad id")
		}
		to := filepath.Join(dir, claim)
		folders[to] = true
		if err := c.fetchRecord(ctx, r.CID, filepath.Join(to, name)); err != nil {
			return nil, err
		}
		if r.Kind == trainKinds["result"] && r.Kept {
			for file, cid := range map[string]string{fileAdapter: r.Adapter, fileReceipt: r.Receipt} {
				if err := c.fetchFile(ctx, cid, filepath.Join(to, file), true); err != nil {
					return nil, fmt.Errorf("%s of claim %s: %w", file, claim, err)
				}
			}
		}
	}
	out := make([]string, 0, len(folders))
	for f := range folders {
		out = append(out, f)
	}
	sort.Strings(out)
	return out, nil
}

// resultClaim reads the claim that a result belongs to out of the signed result.
func resultClaim(ctx context.Context, cl *p2pai.Client, r p2pai.TrainingRecord) (claim, name string) {
	raw, err := cl.TrainingRecordBytes(ctx, r.CID)
	if err != nil {
		return "", ""
	}
	var rec struct {
		Body struct {
			Claim string `json:"claim_cid"`
		} `json:"body"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return "", ""
	}
	return rec.Body.Claim, fileResult
}

func (c *cli) fetchRecord(ctx context.Context, cid, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return nil
	}
	raw, err := c.client.TrainingRecordBytes(ctx, cid)
	if err != nil {
		return err
	}
	return writeNew(path, raw)
}

// fetchFile downloads a file under a .part name and renames it when it is complete, so a program that waits for the
// file never sees half of it.
func (c *cli) fetchFile(ctx context.Context, cid, path string, named bool) error {
	if _, err := os.Lstat(path); err == nil {
		return nil
	}
	return writeWhole(path, func(w io.Writer) error {
		_, err := c.client.DownloadTrainingFile(ctx, cid, w, named)
		return err
	})
}

func (c *cli) trainSend(ctx context.Context, claim, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return usagef("the package cannot be opened")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return usagef("the package is not a regular file")
	}
	// SECURITY: only sealed data leaves through this command; a training file named by mistake stops here (NIST AC-4,
	// CWE-200). The gateway checks the signed header, the provider's program everything.
	head := make([]byte, len(sealedMagic))
	if _, err := io.ReadFull(f, head); err != nil || string(head) != sealedMagic {
		return usagef("this is not a sealed package; make one with nexus-distil release")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return c.client.UploadTrainingFile(ctx, claim, f, st.Size())
}

// trainPush posts the ledger records of the public kinds that the board does not hold yet. LoRA jobs, claims, results
// and verdicts in the same folder concern two people and are left alone.
func (c *cli) trainPush(ctx context.Context, dir string) error {
	held, err := c.ledgerOnBoard(ctx)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(globEscape(dir), "*.json"))
	if err != nil {
		return err
	}
	public := map[string]bool{}
	for _, k := range trainLedgerKinds {
		public[trainKinds[k]] = true
	}
	posted, refused, there := 0, 0, 0
	for _, f := range files {
		cid := strings.TrimSuffix(filepath.Base(f), ".json")
		if !p2pai.ValidContentID(cid) {
			continue
		}
		if held[cid] {
			there++
			continue
		}
		raw, err := readRecordFile(f)
		if err != nil {
			return err
		}
		var head struct {
			Format string `json:"format"`
		}
		if json.Unmarshal(raw, &head) != nil || !public[head.Format] {
			continue
		}
		if _, err := c.client.PostTrainingRecord(ctx, raw, ""); err != nil {
			var api *p2pai.APIError
			if !errors.As(err, &api) || api.Status == 401 || api.Status == 429 || api.Status >= 500 {
				return err
			}
			refused++
			fmt.Fprintln(c.errw, "p2pai:", cid, sanitize(err.Error()))
			continue
		}
		posted++
	}
	fmt.Fprintf(c.out, "posted %d, refused %d, already there %d\n", posted, refused, there)
	return nil
}

func (c *cli) trainPull(ctx context.Context, dir string) error {
	held, err := c.ledgerOnBoard(ctx)
	if err != nil {
		return err
	}
	n := 0
	for cid := range held {
		path := filepath.Join(dir, cid+".json")
		if _, err := os.Lstat(path); err == nil {
			continue
		}
		if err := c.fetchRecord(ctx, cid, path); err != nil {
			return err
		}
		n++
	}
	fmt.Fprintf(c.out, "fetched %d of %d\n", n, len(held))
	return nil
}

// ledgerOnBoard returns the content ids of the public ledger records the board holds.
func (c *cli) ledgerOnBoard(ctx context.Context) (map[string]bool, error) {
	held := map[string]bool{}
	for _, k := range trainLedgerKinds {
		list, err := c.client.TrainingRecords(ctx, p2pai.TrainingFilter{Kind: trainKinds[k]})
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			if !p2pai.ValidContentID(r.CID) {
				return nil, errors.New("the gateway sent a record with a bad id")
			}
			held[r.CID] = true
		}
	}
	return held, nil
}

// globEscape makes a folder name match itself only.
func globEscape(dir string) string {
	return strings.NewReplacer(`[`, `[[]`, `*`, `[*]`, `?`, `[?]`).Replace(dir)
}

// readRecordFile reads a signed record: a small regular file.
func readRecordFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, usagef("%s cannot be opened", filepath.Base(path))
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, usagef("%s is not a regular file", filepath.Base(path))
	}
	raw, err := io.ReadAll(io.LimitReader(f, p2pai.MaxTrainingRecord+1))
	if err != nil || len(raw) > p2pai.MaxTrainingRecord {
		return nil, usagef("%s is larger than a signed record can be", filepath.Base(path))
	}
	return raw, nil
}

// writeNew writes a new file and never replaces one.
func writeNew(path string, raw []byte) error {
	return writeWhole(path, func(w io.Writer) error {
		_, err := io.Copy(w, bytes.NewReader(raw))
		return err
	})
}

// writePart lets fill write the unfinished file part and brings it to the disk. A part left by a killed run is replaced;
// on an error the caller removes what is there.
//
// SECURITY: O_EXCL and mode 0600 never write through an existing file or link (CWE-59, CWE-732).
func writePart(part string, fill func(io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(part), 0o700); err != nil {
		return errors.New("the output folder cannot be made")
	}
	_ = os.Remove(part)
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("the output file cannot be made")
	}
	err = fill(f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// writeWhole lets fill write <path>.part and gives it its name when it is complete.
//
// SECURITY: the final name is linked, not renamed over, where the file system can do it, so nothing is replaced (CWE-367).
// To replace a file use saveState: Windows can refuse to rename a file that was just made by a link.
func writeWhole(path string, fill func(io.Writer) error) error {
	part := path + ".part"
	defer os.Remove(part)
	if err := writePart(part, fill); err != nil {
		return err
	}
	if err := os.Link(part, path); err == nil {
		return nil
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", filepath.Base(path))
	}
	return os.Rename(part, path)
}

func contentIDOf(raw []byte) string { return p2pai.ContentID(sha256.Sum256(raw)) }

// past reports whether a time of a record is over; text that is no time counts as over.
func past(at string) bool {
	t, err := time.Parse(time.RFC3339, at)
	return err != nil || !time.Now().Before(t)
}
