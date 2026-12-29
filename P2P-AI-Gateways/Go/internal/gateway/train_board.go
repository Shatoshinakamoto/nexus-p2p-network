package gateway

// train_board.go -- the training board (rows DST-10b and LTS-6 of
// docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE.md; feature page docs/features/training-board.md). Opt-in:
// GATEWAY_TRAIN_BOARD=on with GATEWAY_TRAIN_BOARD_DIR (off by default; off = every route answers 404).
//
// Purpose: LoRA training jobs and the signed distillation ledger move between machines without a common server program.
// A requester posts a signed job, providers that offered their machine post signed claims, the requester uploads the
// data sealed to the one provider it chose, and the provider returns the adapter with its replay receipt. The board
// carries the records and the files; it decides nothing. Who may train, who is chosen and whether an adapter is any good
// is decided on the machines of the people involved (nexus-engine, `nexus-distil`, `nexus-runtime lora-provider` and
// `lora-accept`), which check every signature again.
//
//	GET    /v1/training                           this board's id, limits, and what the key has on it
//	POST   /v1/training/records[?claim=CID]       one signed record, exact bytes (201; 200 when already held)
//	GET    /v1/training/records?kind=&job=&signer=&after=&limit=     summaries in order of arrival
//	GET    /v1/training/records/{cid}             the exact bytes
//	DELETE /v1/training/records/{cid}             take back an offer, a job or claim that got no data, or a ledger record
//	PUT    /v1/training/files/{cid}               sealed data (cid = claim), adapter or receipt (cid = its content id)
//	GET    /v1/training/files/{cid}               the same, for the two parties only
//	GET    /v1/training/demand                    which task classes fail most (train_demand.go, DST-10c)
//
// Inputs / trust boundaries: every byte comes from a key holder (untrusted). A signature proves who signed, and the
// provider's signed offer proves which API key works for that signer.
//
// Security controls:
//   - Opt-in, deny by default (NIST CM-7); every route needs a key, writes also pass the key's rate limit.
//   - Authenticity (CWE-345, CWE-347, NIST SI-7): every record passes the node module's reader (the same rules as the
//     Rust writer) before it is stored and again when the board starts; files are stored only when their content id is
//     the one a signed result names, or when the package header is signed by the requester for exactly this claim.
//   - Data stays with its two parties (CWE-200, CWE-639, NIST AC-3, AC-4): the board only ever holds data sealed to the
//     provider's key and cannot open it; package, adapter and receipt are served to the requester's key and the
//     provider's key alone, and everyone else gets 404. Jobs for named machines are shown to those machines only.
//     A job with private data is refused by the reader, so it never gets here.
//   - No stolen credits (CWE-294, CWE-863): an offer names this board's id and the API key it is posted with, so an
//     offer copied from elsewhere is refused; a claim or result counts only from the key of the offer.
//   - Limits (CWE-400, CWE-770): size caps before parsing, records per key and in total, posts per hour, open jobs and
//     claims per key, a size cap per file and a quota for all files; sealed data is removed when the job has a result.
//   - Storage (CWE-22, CWE-732, CWE-367, CWE-636): file names are content ids only, owner-only folder, atomic writes;
//     a changed or unreadable file stops start-up instead of starting empty.
//   - Logs and answers (CWE-117, CWE-209, CWE-359): key id, content id and fixed words only; a key id is never shown to
//     another key.
//
// Dependencies: Go standard library; the node module's sharepkg (record readers shared with nodes and clients).

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	trainMaxRecords   = 8192 // records on the board
	trainMaxPerKey    = 1024 // records one key posted
	trainMaxEvidence  = 64   // benchmark records and keys that belong to one claim
	trainMaxClaims    = 64   // claims on one job
	trainMaxOpenJobs  = 16   // unfinished jobs of one key
	trainMaxOpenWork  = 16   // claims of one key whose job is not finished
	trainPostsPerHour = 600  // records one key may post in an hour
	trainMaxRecord    = 256 << 10
	trainListMax      = 200
	trainMaxIndex     = 64 << 20
	trainUploads      = 4 // file uploads at the same time
	trainIndexFile    = "index.json"
	trainClockSkew    = 5 * time.Minute
	trainMaxJobAge    = 31 * 24 * time.Hour // the last moment to start, seen from the day the job arrives
	trainWorkWait     = 72 * time.Hour      // how long a provider may keep sent data without a result (a job may take 24 h)
)

var (
	trainRecordPathRe = regexp.MustCompile(`^/v1/training/records/(b[a-z2-7]{58})$`)
	trainFilePathRe   = regexp.MustCompile(`^/v1/training/files/(b[a-z2-7]{58})$`)
	trainBoardIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Kinds of records that are no ledger records but belong to a claim.
const (
	trainKindCard   = "nexus-bench-host-v1"
	trainKindResult = "nexus-bench-result-v1"
)

// trainBoardOn reports whether the board is switched on.
func (f FabricConfig) trainBoardOn() bool { return f.TrainBoard == "on" }

// validateTrainBoard checks the switches at start (fail closed on unknown words and numbers, CWE-20).
func (f FabricConfig) validateTrainBoard() error {
	switch f.TrainBoard {
	case "", "off":
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_TRAIN_BOARD must be off or on")
	}
	if f.TrainBoardDir == "" {
		return errors.New("GATEWAY_TRAIN_BOARD=on needs GATEWAY_TRAIN_BOARD_DIR (jobs and adapters must survive a restart)")
	}
	if f.TrainBoardFileMB < 1 || f.TrainBoardFileMB > 65536 {
		return errors.New("GATEWAY_TRAIN_BOARD_FILE_MB must be 1-65536")
	}
	if f.TrainBoardQuotaMB < f.TrainBoardFileMB || f.TrainBoardQuotaMB > 100_000_000 {
		return errors.New("GATEWAY_TRAIN_BOARD_QUOTA_MB must be at least GATEWAY_TRAIN_BOARD_FILE_MB and at most 100000000")
	}
	return nil
}

// isTrainRoute reports whether path p belongs to the training board.
func isTrainRoute(p string) bool {
	return p == "/v1/training" || (len(p) > len("/v1/training/") && p[:len("/v1/training/")] == "/v1/training/")
}

// trainRecord is one stored record. By is a key id: it is never shown to another key.
type trainRecord struct {
	CID   string `json:"cid"`
	By    string `json:"by"`
	At    int64  `json:"at"`              // Unix ms of arrival
	Seq   int64  `json:"seq"`             // place in the order of arrival; the cursor of a listing
	Claim string `json:"claim,omitempty"` // the claim that key statements and benchmark records belong to
	Price int64  `json:"price,omitempty"` // claim: what the provider's offer asked at that moment
	Sent  int64  `json:"sent,omitempty"`  // claim: when the sealed data arrived, Unix ms
	Taken int64  `json:"taken,omitempty"` // claim: when the requester first fetched the adapter, Unix ms
	End   string `json:"end,omitempty"`   // claim: paid or unpaid, once that is settled (train_credits.go)

	kind   string
	signer string
	job    string // the job this record belongs to, "" for the distillation ledger and offers
	dist   *sharepkg.DistilRecord
	offer  *sharepkg.LoraOffer
	card   *sharepkg.HostCard
	bench  *sharepkg.BenchResult
}

// trainFile is one stored file; its name on disk is the content id it was uploaded under.
type trainFile struct {
	CID   string `json:"cid"`   // the claim for a package, else the file's own content id
	Kind  string `json:"kind"`  // package | adapter | receipt
	Claim string `json:"claim"` // the claim it belongs to
	Bytes int64  `json:"bytes"`
	At    int64  `json:"at"`
}

// trainIndex is index.json: what cannot be read out of the records themselves.
type trainIndex struct {
	Version int                   `json:"version"`
	Board   string                `json:"board"`
	Next    int64                 `json:"next"`
	Records []*trainRecord        `json:"records"`
	Files   []*trainFile          `json:"files"`
	Money   map[string]*trainHold `json:"money"` // per job (train_credits.go)
}

// trainBoard is the store. All fields are guarded by mu, except the fixed ones above it.
type trainBoard struct {
	dir     string
	id      string // this board's own id: an offer names it, so it is worth nothing on another board
	maxFile int64
	quota   int64
	ledger  *creditLedger // nil: jobs may not name a price
	slots   chan struct{}
	now     func() time.Time // clock; tests replace it

	mu       sync.Mutex
	recs     map[string]*trainRecord            // by trainRecord.key
	shared   map[string]map[string]*trainRecord // content id -> its entries by claim, for records that go with a claim
	threads  map[string][]*trainRecord          // job -> its claims, results, verdicts and evidence, in order of arrival
	offers   map[string]*trainRecord            // signer -> its newest offer
	files    map[string]*trainFile
	money    map[string]*trainHold
	next     int64
	stored   int64 // bytes of files on disk
	incoming int64 // bytes reserved by running uploads
	posts    map[string][]time.Time
}

// newTrainBoard opens the board in dir. ledger may be nil (credits off). Errors stop start-up (CWE-636).
func newTrainBoard(dir string, fileMB, quotaMB int, ledger *creditLedger) (*trainBoard, error) {
	b := &trainBoard{dir: dir, maxFile: int64(fileMB) << 20, quota: int64(quotaMB) << 20, ledger: ledger,
		slots: make(chan struct{}, trainUploads), now: time.Now, recs: map[string]*trainRecord{},
		shared:  map[string]map[string]*trainRecord{},
		threads: map[string][]*trainRecord{}, offers: map[string]*trainRecord{}, files: map[string]*trainFile{},
		money: map[string]*trainHold{}, next: 1, posts: map[string][]time.Time{}}
	// SECURITY: owner-only folders, re-applied at every start (CWE-732; accounts.RestrictDir sets the DACL on Windows).
	for _, d := range []string{dir, b.path("records"), b.path("files")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := accounts.RestrictDir(d); err != nil {
			return nil, fmt.Errorf("make %s owner-only: %w", filepath.Base(d), err)
		}
	}
	if err := b.load(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *trainBoard) path(parts ...string) string {
	return filepath.Join(append([]string{b.dir}, parts...)...)
}

// load reads the index, verifies every record again and drops uploads that a crash left behind.
func (b *trainBoard) load() error {
	raw, err := commonsReadCapped(b.path(trainIndexFile), trainMaxIndex)
	if errors.Is(err, os.ErrNotExist) {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil { // SECURITY: from the system's random source (CWE-338)
			return err
		}
		b.id = hex.EncodeToString(id)
		return b.saveLocked()
	}
	if err != nil {
		return err
	}
	var ix trainIndex
	if err := json.Unmarshal(raw, &ix); err != nil || ix.Version != 1 || !trainBoardIDRe.MatchString(ix.Board) ||
		len(ix.Records) > trainMaxRecords || ix.Next < 1 {
		return errors.New("the index is not a valid version 1 index")
	}
	b.id, b.next = ix.Board, ix.Next
	sort.Slice(ix.Records, func(i, j int) bool { return ix.Records[i].Seq < ix.Records[j].Seq })
	for _, r := range ix.Records {
		// SECURITY: a name that is no content id never becomes a path (CWE-22).
		if r == nil || !sharepkg.ValidCID(r.CID) || r.Price < 0 || (r.End != "" && r.End != trainPaid && r.End != trainUnpaid) {
			return errors.New("the index holds a bad record")
		}
		raw, err := b.read(r.CID)
		if err != nil {
			return fmt.Errorf("record %s is missing or changed", r.CID)
		}
		if err := r.parse(raw); err != nil { // SECURITY: verified again on every start (NIST SI-7)
			return fmt.Errorf("record %s failed verification", r.CID)
		}
		if r.job = b.jobOf(r); r.job == "" && r.kind != sharepkg.LoraOfferFormat && !isDistilKind(r.kind) {
			return fmt.Errorf("record %s belongs to no job", r.CID)
		}
		b.addLocked(r)
	}
	for _, f := range ix.Files {
		if f == nil || !sharepkg.ValidCID(f.CID) || b.recs[f.Claim] == nil {
			return errors.New("the index holds a bad file")
		}
		st, err := os.Lstat(b.path("files", f.CID))
		if err != nil || !st.Mode().IsRegular() || st.Size() != f.Bytes {
			return fmt.Errorf("file %s is missing or changed", f.CID)
		}
		b.files[f.CID], b.stored = f, b.stored+f.Bytes
	}
	for job, m := range ix.Money {
		if m == nil || m.Held < 0 || b.recs[job] == nil {
			return errors.New("the index holds a bad credit entry")
		}
		b.money[job] = m
	}
	return b.dropStrays()
}

// dropStrays removes files that no entry names: uploads and deletions that a crash cut short.
func (b *trainBoard) dropStrays() error {
	for _, sub := range []string{"records", "files"} {
		list, err := os.ReadDir(b.path(sub))
		if err != nil {
			return err
		}
		for _, e := range list {
			known := b.files[e.Name()] != nil
			if sub == "records" {
				cid, _ := cutSuffix(e.Name(), ".json")
				known = b.recs[cid] != nil || b.shared[cid] != nil
			}
			if !known && !e.IsDir() {
				if err := os.Remove(b.path(sub, e.Name())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)], true
	}
	return s, false
}

// read returns the bytes of a stored record and checks that they still have its content id.
func (b *trainBoard) read(cid string) ([]byte, error) {
	raw, err := commonsReadCapped(b.path("records", cid+".json"), trainMaxRecord)
	if err != nil {
		return nil, err
	}
	if sharepkg.CIDOf(raw) != cid {
		return nil, errors.New("changed")
	}
	return raw, nil
}

// saveLocked writes the index atomically and owner-only (CWE-367, CWE-732).
func (b *trainBoard) saveLocked() error {
	ix := trainIndex{Version: 1, Board: b.id, Next: b.next, Money: b.money, Records: make([]*trainRecord, 0, len(b.recs)),
		Files: make([]*trainFile, 0, len(b.files))}
	for _, r := range b.recs {
		ix.Records = append(ix.Records, r)
	}
	for _, f := range b.files {
		ix.Files = append(ix.Files, f)
	}
	sort.Slice(ix.Records, func(i, j int) bool { return ix.Records[i].Seq < ix.Records[j].Seq })
	sort.Slice(ix.Files, func(i, j int) bool { return ix.Files[i].CID < ix.Files[j].CID })
	raw, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	return writeFileAtomic(b.path(trainIndexFile), raw)
}

// isDistilKind reports whether k is a record of the public ledger, which everybody may read and which belongs to no job.
func isDistilKind(k string) bool {
	switch k {
	case sharepkg.DistilPlanFormat, sharepkg.DistilResultFormat, sharepkg.DistilCheckFormat, sharepkg.DistilEffectFormat:
		return true
	}
	return false
}

// parse verifies record bytes of any kind the board carries and fills in what they say.
//
// Security: each kind goes through its own reader, which checks the size, the exact form, the ranges and the signature
// with the format as its domain (CWE-20, CWE-347). A kind that the board does not know is refused.
func (r *trainRecord) parse(raw []byte) error {
	pol := sharepkg.PolicyFromEnv()
	var head struct {
		Format string `json:"format"`
	}
	if len(raw) > trainMaxRecord {
		return errors.New("too_big")
	}
	if json.Unmarshal(raw, &head) != nil {
		return errors.New("bad_json")
	}
	r.kind = head.Format
	var err error
	switch r.kind {
	case sharepkg.LoraOfferFormat:
		if r.offer, err = sharepkg.VerifyLoraOffer(raw, pol); err == nil {
			r.signer = r.offer.Signer
		}
	case sharepkg.LoraDataKeyFormat:
		var k *sharepkg.LoraDataKey
		if k, err = sharepkg.VerifyLoraDataKey(raw, pol); err == nil {
			r.signer = k.Signer
		}
	case trainKindCard:
		if r.card, err = sharepkg.VerifyHostCard(raw, pol); err == nil {
			r.signer = r.card.NodeKey
		}
	case trainKindResult:
		if r.bench, err = sharepkg.VerifyBenchResult(raw, pol); err == nil {
			r.signer = r.bench.ProducerKey
		}
	default:
		if r.dist, err = sharepkg.VerifyDistilRecord(raw, pol); err == nil {
			r.signer = r.dist.Signer
		}
	}
	return err
}

// goesWithClaim reports whether a record of kind k is posted for a claim: a data key, a host card or a benchmark result.
func goesWithClaim(k string) bool {
	return k == sharepkg.LoraDataKeyFormat || k == trainKindCard || k == trainKindResult
}

// key is the name of the entry in recs. A provider signs one data key and one card for many jobs, so such a record has
// one entry for each claim it was posted for. A content id has no slash, so the two forms never meet.
func (r *trainRecord) key() string {
	if goesWithClaim(r.kind) {
		return r.Claim + "/" + r.CID
	}
	return r.CID
}

// jobOf returns the job a verified record belongs to, or "" when the board does not hold what it refers to.
func (b *trainBoard) jobOf(r *trainRecord) string {
	of := func(cid, kind string) string {
		if x := b.recs[cid]; x != nil && x.kind == kind {
			return x.job
		}
		return ""
	}
	switch r.kind {
	case sharepkg.LoraJobFormat:
		return r.CID
	case sharepkg.LoraClaimFormat:
		return of(r.dist.JobCID, sharepkg.LoraJobFormat)
	case sharepkg.LoraResultFormat:
		if of(r.dist.JobCID, sharepkg.LoraJobFormat) != of(r.dist.ClaimCID, sharepkg.LoraClaimFormat) {
			return ""
		}
		return of(r.dist.ClaimCID, sharepkg.LoraClaimFormat)
	case sharepkg.LoraVerdictFormat, sharepkg.LoraReplayFormat:
		return of(r.dist.ResultCID, sharepkg.LoraResultFormat)
	}
	if goesWithClaim(r.kind) {
		return of(r.Claim, sharepkg.LoraClaimFormat)
	}
	return ""
}

func (b *trainBoard) addLocked(r *trainRecord) {
	b.recs[r.key()] = r
	if goesWithClaim(r.kind) {
		if b.shared[r.CID] == nil {
			b.shared[r.CID] = map[string]*trainRecord{}
		}
		b.shared[r.CID][r.Claim] = r
	}
	if r.job != "" && r.job != r.CID {
		b.threads[r.job] = append(b.threads[r.job], r)
	}
	if r.offer != nil {
		b.offers[r.signer] = r
	}
}

// forget removes the entry of a record, and its file when no other claim uses the same record.
func (b *trainBoard) forget(r *trainRecord) {
	delete(b.recs, r.key())
	if uses := b.shared[r.CID]; uses != nil {
		if delete(uses, r.Claim); len(uses) > 0 {
			return
		}
		delete(b.shared, r.CID)
	}
	if err := os.Remove(b.path("records", r.CID+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("training board: a record file could not be removed") // a later start removes it (dropStrays)
	}
}

// dropRecord forgets a record and takes it out of its job.
func (b *trainBoard) dropRecord(r *trainRecord) {
	if t := b.threads[r.job]; len(t) > 0 {
		keep := make([]*trainRecord, 0, len(t))
		for _, x := range t {
			if x != r {
				keep = append(keep, x)
			}
		}
		b.threads[r.job] = keep
	}
	if b.offers[r.signer] == r {
		delete(b.offers, r.signer)
	}
	b.forget(r)
}

// dropFile forgets a file and removes it.
func (b *trainBoard) dropFile(cid string) {
	f := b.files[cid]
	if f == nil {
		return
	}
	delete(b.files, cid)
	b.stored -= f.Bytes
	if err := os.Remove(b.path("files", cid)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("training board: a file could not be removed")
	}
}

// dropJob forgets a job with everything that belongs to it.
func (b *trainBoard) dropJob(job *trainRecord) {
	for _, r := range b.threads[job.CID] {
		for cid, f := range b.files {
			if f.Claim == r.CID {
				b.dropFile(cid)
			}
		}
		b.forget(r)
	}
	delete(b.threads, job.CID)
	delete(b.money, job.CID)
	b.dropRecord(job)
}

// partyLocked reports whether key id is a party of the job: who posted it, or whose offer or claim it concerns.
func (b *trainBoard) partyLocked(job *trainRecord, id string) bool {
	if job.By == id {
		return true
	}
	for _, signer := range job.dist.Providers {
		if o := b.offers[signer]; o != nil && o.By == id {
			return true
		}
	}
	for _, r := range b.threads[job.CID] {
		if r.By == id {
			return true
		}
	}
	return false
}

// visibleLocked reports whether key k may see record r.
//
// SECURITY: a job for named machines is nobody else's business (NIST AC-3); an admin sees summaries, for moderation.
func (b *trainBoard) visibleLocked(r *trainRecord, k *APIKey) bool {
	if k.Role == "admin" || r.By == k.ID || isDistilKind(r.kind) {
		return true
	}
	if r.offer != nil {
		return r.offer.Open
	}
	job := b.recs[r.job]
	return job != nil && (job.dist.Placement == "open" || b.partyLocked(job, k.ID))
}

// viewLocked is the summary of a record. It never holds a key id of another key.
func (b *trainBoard) viewLocked(r *trainRecord, k *APIKey) Map {
	m := Map{"cid": r.CID, "kind": r.kind, "signer": r.signer, "seq": r.Seq, "arrived_at": r.At / 1000, "mine": r.By == k.ID}
	set := func(key, v string) {
		if v != "" {
			m[key] = v
		}
	}
	set("job", r.job)
	set("claim", r.Claim)
	switch {
	case r.offer != nil:
		o := r.offer
		m["open"], m["price"], m["max_hours"], m["ram_mb"] = o.Open, o.Price, o.MaxHours, o.RAMMB
		m["vram_mb"], m["disk_mb"], m["bases"] = o.VRAMMB, o.DiskMB, o.Bases
		set("host_card", o.HostCard)
		set("expires_at", o.ExpiresAt)
	case r.dist != nil:
		d := r.dist
		set("created_at", d.CreatedAt)
		set("expires_at", d.ExpiresAt)
		set("teacher", d.TeacherCID)
		set("student", d.StudentCID)
		set("axis", d.Axis)
		set("plan", d.PlanCID)
		set("result", d.ResultCID)
		set("base", d.BaseCID)
		set("placement", d.Placement)
		set("adapter", d.AdapterCID)
		set("receipt", d.ReceiptCID)
		set("reason", d.Reason)
		set("data_key", d.DataKeyCID)
		set("host_card", d.HostCard)
		switch r.kind {
		case sharepkg.DistilResultFormat, sharepkg.DistilCheckFormat, sharepkg.LoraResultFormat:
			m["kept"] = d.Kept
		case sharepkg.LoraVerdictFormat:
			m["accepted"], m["rows"] = d.Kept, d.Rows
		case sharepkg.LoraReplayFormat:
			m["second"], m["agrees"], m["distance_micro"] = d.SecondCID, d.Agrees, d.DistanceMicro
		case sharepkg.DistilEffectFormat:
			m["improved"] = d.Improved
		case sharepkg.LoraJobFormat:
			m["price_cap"], m["state"] = d.PriceCap, b.stateLocked(r)
		case sharepkg.LoraClaimFormat:
			m["price"], m["data_sent"], m["data_here"] = r.Price, r.Sent != 0, b.files[r.CID] != nil
		}
	}
	return m
}

// resultLocked returns the result of a claim and the verdict on that result, either of which may be nil.
func (b *trainBoard) resultLocked(claim *trainRecord) (result, verdict *trainRecord) {
	for _, r := range b.threads[claim.job] {
		if r.kind == sharepkg.LoraResultFormat && r.dist.ClaimCID == claim.CID {
			result = r
		}
		if result != nil && r.kind == sharepkg.LoraVerdictFormat && r.dist.ResultCID == result.CID {
			verdict = r
		}
	}
	return result, verdict
}

// stateLocked says where a job stands: open, claimed, sent, trained, done or expired. A failed training or a rejected
// adapter puts the job back to open, so another provider may still take it before it expires.
func (b *trainBoard) stateLocked(job *trainRecord) string {
	order := []string{"open", "claimed", "sent", "trained", "done"}
	best := 0
	for _, c := range b.threads[job.CID] {
		if c.kind != sharepkg.LoraClaimFormat {
			continue
		}
		result, verdict := b.resultLocked(c)
		switch {
		case verdict != nil && verdict.dist.Kept:
			best = 4
		case result != nil && result.dist.Kept && verdict == nil:
			best = max(best, 3)
		case result == nil && b.workingLocked(c) && c.Sent != 0:
			best = max(best, 2)
		case result == nil && b.workingLocked(c):
			best = max(best, 1)
		}
	}
	if m := b.money[job.CID]; m != nil && m.Closed && best < 4 && best != 0 {
		best = 4
	}
	if best == 0 && b.pastLocked(job.dist.ExpiresAt) {
		return "expired"
	}
	return order[best]
}

// pastLocked reports whether the time text lies in the past; text that is no time counts as past.
func (b *trainBoard) pastLocked(at string) bool {
	t, err := time.Parse(time.RFC3339, at)
	return err != nil || !b.now().Before(t)
}

// handleTraining serves /v1/training and everything below it.
func (g *Gateway) handleTraining(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	b := g.train
	if !g.Cfg.Fabric.trainBoardOn() || b == nil {
		return newErr(404, "the training board is not enabled on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p, m := r.URL.Path, r.Method
	if m != http.MethodGet {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	switch {
	case p == "/v1/training" && m == http.MethodGet:
		return ok200(w, b.status(k))
	case p == "/v1/training/demand" && m == http.MethodGet:
		return ok200(w, trainDemand())
	case p == "/v1/training/records" && m == http.MethodPost:
		return b.post(w, r, k)
	case p == "/v1/training/records" && m == http.MethodGet:
		return b.list(w, r, k)
	}
	if sm := trainRecordPathRe.FindStringSubmatch(p); sm != nil {
		switch m {
		case http.MethodGet:
			return b.get(w, k, sm[1])
		case http.MethodDelete:
			return b.takeBack(w, k, sm[1])
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	if sm := trainFilePathRe.FindStringSubmatch(p); sm != nil {
		switch m {
		case http.MethodGet:
			return b.download(w, k, sm[1])
		case http.MethodPut:
			return b.upload(w, r, k, sm[1])
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	return newErr(404, "not found", "not_found")
}

// status is GET /v1/training.
func (b *trainBoard) status(k *APIKey) Map {
	b.mu.Lock()
	defer b.mu.Unlock()
	jobs, work, held := 0, 0, int64(0)
	for _, r := range b.recs {
		if r.By != k.ID {
			continue
		}
		switch r.kind {
		case sharepkg.LoraJobFormat:
			if st := b.stateLocked(r); st != "done" && st != "expired" {
				jobs++
			}
			if m := b.money[r.CID]; m != nil {
				held += m.Held
			}
		case sharepkg.LoraClaimFormat:
			if b.workingLocked(r) {
				work++
			}
		}
	}
	return Map{"board": b.id, "account": k.ID, "records": len(b.recs), "max_file_bytes": b.maxFile, "credits": b.ledger != nil,
		"mine": Map{"jobs": jobs, "claims": work, "credits_held": held}}
}

// workingLocked reports whether a claim still keeps its provider busy: no result yet, and the data either arrived not
// longer than trainWorkWait ago or may still arrive.
func (b *trainBoard) workingLocked(claim *trainRecord) bool {
	if result, _ := b.resultLocked(claim); result != nil {
		return false
	}
	if claim.Sent != 0 {
		return b.now().Sub(time.UnixMilli(claim.Sent)) < trainWorkWait
	}
	if b.pastLocked(claim.dist.ExpiresAt) {
		return false
	}
	// An accepted adapter ends the job, so claims that got no data are over and what is left of the credits goes back.
	for _, r := range b.threads[claim.job] {
		if r.kind == sharepkg.LoraVerdictFormat && r.dist.Kept {
			return false
		}
	}
	return true
}

// post handles POST /v1/training/records: one signed record as the request body, byte for byte.
func (b *trainBoard) post(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	r.Body = http.MaxBytesReader(w, r.Body, trainMaxRecord) // SECURITY: size cap while reading (CWE-400)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return newErr(413, "the record is too large", "too_large")
	}
	rec := &trainRecord{CID: sharepkg.CIDOf(raw), By: k.ID, Claim: r.URL.Query().Get("claim")}
	if rec.Claim != "" && !sharepkg.ValidCID(rec.Claim) {
		return newErr(400, "claim must be a content id", "invalid_request")
	}
	// SECURITY: form, ranges and signature before anything is compared or stored (CWE-347, NIST SI-7).
	if err := rec.parse(raw); err != nil {
		return newErr(400, "the record was refused ("+sanitizeWord(err.Error())+")", "bad_record")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if held := b.recs[rec.key()]; held != nil {
		if !b.visibleLocked(held, k) {
			return newErr(409, "this record cannot be posted by this key", "conflict")
		}
		return ok200(w, b.viewLocked(held, k))
	}
	now := b.now()
	if e := b.roomLocked(k, now); e != nil {
		return e
	}
	if rec.job = b.jobOf(rec); rec.job == "" && rec.offer == nil && !isDistilKind(rec.kind) {
		return newErr(409, "the board does not hold the record this one refers to", "unknown_reference")
	}
	if e := b.admitLocked(rec, k, now); e != nil {
		return e
	}
	if err := writeFileAtomic(b.path("records", rec.CID+".json"), raw); err != nil {
		return newErr(500, "could not store the record", "internal_error")
	}
	rec.At, rec.Seq = now.UnixMilli(), b.next
	b.next++
	old := b.offers[rec.signer]
	if e := b.holdLocked(rec, k); e != nil { // a job that names a price takes it from the poster's credits
		_ = os.Remove(b.path("records", rec.CID+".json"))
		return e
	}
	b.addLocked(rec)
	if rec.offer != nil && old != nil {
		b.dropRecord(old) // one offer per provider: the newest
		b.offers[rec.signer] = rec
	}
	if rec.kind == sharepkg.LoraResultFormat {
		b.dropFile(rec.dist.ClaimCID) // SECURITY: the training is over, so the sealed data goes now (NIST SI-12)
	}
	b.settleLocked(b.recs[rec.job], now)
	if err := b.saveLocked(); err != nil {
		log.Printf("training board: index write failed")
		return newErr(500, "could not store the record", "internal_error")
	}
	b.posts[k.ID] = append(b.posts[k.ID], now)
	log.Printf("training board: record key=%s kind=%s cid=%s", k.ID, rec.kind, rec.CID) // NIST AU-3, no content
	send(w, 201, b.viewLocked(rec, k), nil)
	return nil
}

// roomLocked applies the limits on posts and records (CWE-400, CWE-770).
func (b *trainBoard) roomLocked(k *APIKey, now time.Time) *apiErr {
	recent := b.posts[k.ID][:0]
	for _, t := range b.posts[k.ID] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	b.posts[k.ID] = recent
	if len(recent) >= trainPostsPerHour {
		return newErr(429, "at most 600 records per key per hour", "rate_limit_exceeded")
	}
	mine := 0
	for _, r := range b.recs {
		if r.By == k.ID {
			mine++
		}
	}
	if mine >= trainMaxPerKey {
		return newErr(409, "this key already has the most records allowed on this board (1024)", "limit_reached")
	}
	if len(b.recs) >= trainMaxRecords {
		return newErr(507, "the training board is full", "storage_full")
	}
	return nil
}

// admitLocked decides whether a verified record may join the board: the right key, at the right moment, once.
//
// SECURITY: this is the board's authorisation (CWE-862, CWE-863, NIST AC-3). A signature alone is not enough, because
// signed records can be copied: a provider's API key is the one its own signed offer names.
func (b *trainBoard) admitLocked(rec *trainRecord, k *APIKey, now time.Time) *apiErr {
	refuse := func(status int, msg, code string) *apiErr { return newErr(status, msg, code) }
	switch rec.kind {
	case sharepkg.LoraOfferFormat:
		o := rec.offer
		made, _ := time.Parse(time.RFC3339, o.CreatedAt)
		switch {
		case o.Board != b.id:
			return refuse(409, "the offer is meant for another board", "other_board")
		case o.Account != k.ID:
			return refuse(403, "the offer names another key", "other_account")
		case made.After(now.Add(trainClockSkew)) || b.pastLocked(o.ExpiresAt):
			return refuse(409, "the offer is not valid now", "not_valid_now")
		}
		// SECURITY: an older offer never replaces a newer one, so an old price cannot be brought back (CWE-294).
		if old := b.offers[rec.signer]; old != nil && old.offer.CreatedAt >= o.CreatedAt {
			return refuse(409, "the board holds a newer offer of this provider", "conflict")
		}
	case sharepkg.LoraJobFormat:
		until, err := time.Parse(time.RFC3339, rec.dist.ExpiresAt)
		if err != nil || !now.Before(until) || until.Sub(now) > trainMaxJobAge {
			return refuse(409, "the job must expire in the next 31 days", "not_valid_now")
		}
		open := 0
		for _, r := range b.recs {
			if r.By == k.ID && r.kind == sharepkg.LoraJobFormat {
				if st := b.stateLocked(r); st != "done" && st != "expired" {
					open++
				}
			}
		}
		if open >= trainMaxOpenJobs {
			return refuse(409, "this key already has the most open jobs allowed (16)", "limit_reached")
		}
	case sharepkg.LoraClaimFormat:
		return b.admitClaimLocked(rec, k, now)
	case sharepkg.LoraResultFormat:
		claim := b.recs[rec.dist.ClaimCID]
		if claim.By != k.ID || claim.signer != rec.signer {
			return refuse(403, "a result comes from the machine that claimed the job", "forbidden")
		}
		for _, r := range b.threads[rec.job] {
			if r.kind == sharepkg.LoraResultFormat && r.dist.ClaimCID == claim.CID {
				return refuse(409, "this claim already has a result", "conflict")
			}
		}
	case sharepkg.LoraVerdictFormat:
		job := b.recs[rec.job]
		if job.By != k.ID || job.signer != rec.signer {
			return refuse(403, "a verdict comes from the one who asked for the training", "forbidden")
		}
		for _, r := range b.threads[rec.job] {
			if r.kind == sharepkg.LoraVerdictFormat && r.dist.ResultCID == rec.dist.ResultCID {
				return refuse(409, "this result already has a verdict", "conflict")
			}
		}
	case sharepkg.LoraReplayFormat:
		// SECURITY: a disputed result costs a provider its standing, so only the one who ordered both trainings, and
		// holds both adapters, may compare them (CWE-863, NIST AC-3). An unknown and a foreign second result get the
		// same answer (CWE-204).
		first, two := b.recs[rec.job], b.recs[rec.dist.SecondCID]
		if first.By != k.ID || first.signer != rec.signer {
			return refuse(403, "a comparison comes from the one who asked for both trainings", "forbidden")
		}
		if two == nil || two.kind != sharepkg.LoraResultFormat || two.job == rec.job || b.recs[two.job].By != k.ID ||
			b.recs[two.job].signer != rec.signer {
			return refuse(409, "the board does not hold the second result this record refers to", "unknown_reference")
		}
		// An adapter exists on both sides only when both trainings were kept.
		if !b.recs[rec.dist.ResultCID].dist.Kept || !two.dist.Kept {
			return refuse(409, "one of the two trainings has no adapter", "conflict")
		}
		for _, r := range b.threads[rec.job] {
			if r.kind == sharepkg.LoraReplayFormat && r.dist.ResultCID == rec.dist.ResultCID &&
				r.dist.SecondCID == rec.dist.SecondCID {
				return refuse(409, "these two results were already compared", "conflict")
			}
		}
	case sharepkg.LoraDataKeyFormat, trainKindCard, trainKindResult: // goesWithClaim
		claim := b.recs[rec.Claim]
		if claim.By != k.ID {
			return refuse(403, "only the claim's own key may add to it", "forbidden")
		}
		// SECURITY: a claim names its key statement and its card, so nothing else can be put in their place (CWE-345).
		if (rec.kind == sharepkg.LoraDataKeyFormat && (rec.CID != claim.dist.DataKeyCID || rec.signer != claim.signer)) ||
			(rec.kind == trainKindCard && (rec.CID != claim.dist.HostCard || rec.signer != claim.signer)) {
			return refuse(409, "the claim names another record", "unknown_reference")
		}
		n := 0
		for _, r := range b.threads[rec.job] {
			if r.Claim == claim.CID {
				n++
			}
		}
		if n >= trainMaxEvidence {
			return refuse(409, "this claim already has the most records allowed (64)", "limit_reached")
		}
	}
	return nil
}

// admitClaimLocked checks a provider's claim against its offer and the job.
func (b *trainBoard) admitClaimLocked(rec *trainRecord, k *APIKey, now time.Time) *apiErr {
	job, offer := b.recs[rec.job], b.offers[rec.signer]
	// SECURITY: the signed offer ties this API key to the claim's signer; without it anyone could post a copied claim
	// and collect the data, the adapter and the credits (CWE-863).
	if offer == nil || offer.By != k.ID || b.pastLocked(offer.offer.ExpiresAt) {
		return newErr(403, "a provider posts a valid offer before it claims", "no_offer")
	}
	named := containsString(job.dist.Providers, rec.signer)
	switch {
	case b.pastLocked(job.dist.ExpiresAt) || b.pastLocked(rec.dist.ExpiresAt):
		return newErr(409, "the job or the claim has expired", "not_valid_now")
	case job.dist.Placement == "trusted" && !named:
		// The same answer as for a job that is not there, so nobody learns of it (CWE-204).
		return newErr(409, "the board does not hold the record this one refers to", "unknown_reference")
	case job.dist.Placement == "open" && !offer.offer.Open:
		return newErr(409, "the offer is for named requesters only", "offer_not_open")
	case offer.offer.Price > job.dist.PriceCap:
		return newErr(409, "the provider asks for more than the job allows", "price_above_cap")
	}
	claims, busy := 0, 0
	for _, r := range b.threads[rec.job] {
		if r.kind != sharepkg.LoraClaimFormat {
			continue
		}
		claims++
		if r.signer == rec.signer && b.workingLocked(r) {
			return newErr(409, "this provider already claimed the job", "conflict")
		}
	}
	for _, r := range b.recs {
		if r.By == k.ID && r.kind == sharepkg.LoraClaimFormat && b.workingLocked(r) {
			busy++
		}
	}
	if claims >= trainMaxClaims || busy >= trainMaxOpenWork {
		return newErr(409, "too many claims on this job or by this key", "limit_reached")
	}
	rec.Price = offer.offer.Price
	return nil
}

// list handles GET /v1/training/records. A reader asks again with after=<next> to continue.
func (b *trainBoard) list(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	q := r.URL.Query()
	kind, job, signer := q.Get("kind"), q.Get("job"), q.Get("signer")
	// SECURITY: allow-listed filters (CWE-20).
	if (job != "" && !sharepkg.ValidCID(job)) || (signer != "" && !commonsHex64Re.MatchString(signer)) || len(kind) > 40 {
		return newErr(400, "bad filter", "invalid_request")
	}
	num := func(key string, low, top, or int64) (int64, bool) {
		if q.Get(key) == "" {
			return or, true
		}
		n, err := strconv.ParseInt(q.Get(key), 10, 64)
		return n, err == nil && n >= low && n <= top
	}
	after, ok1 := num("after", 0, 1<<53, 0)
	limit, ok2 := num("limit", 1, trainListMax, trainListMax)
	if !ok1 || !ok2 {
		return newErr(400, "after must be a number and limit 1-200", "invalid_request")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	found := []*trainRecord{}
	for _, x := range b.recs {
		if x.Seq > after && (kind == "" || x.kind == kind) && (job == "" || x.job == job) &&
			(signer == "" || x.signer == signer) && b.visibleLocked(x, k) &&
			(x.offer == nil || !b.pastLocked(x.offer.ExpiresAt)) {
			found = append(found, x)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Seq < found[j].Seq })
	more := int64(len(found)) > limit
	if more {
		found = found[:limit]
	}
	data, next := make([]Map, 0, len(found)), after
	for _, x := range found {
		data, next = append(data, b.viewLocked(x, k)), x.Seq
	}
	return ok200(w, Map{"object": "list", "data": data, "next": next, "more": more})
}

// get handles GET /v1/training/records/{cid}: the exact signed bytes, so the reader can verify them itself.
func (b *trainBoard) get(w http.ResponseWriter, k *APIKey, cid string) *apiErr {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.recs[cid]
	for _, x := range b.shared[cid] {
		if r = x; b.visibleLocked(x, k) { // the same bytes for every claim; one that the key may see is enough
			break
		}
	}
	// SECURITY: an offer's bytes name the provider's API key id, so they go to that key only (CWE-359).
	if r == nil || !b.visibleLocked(r, k) || (r.offer != nil && r.By != k.ID) {
		return newErr(404, "no such record", "not_found")
	}
	raw, err := b.read(r.CID)
	if err != nil {
		return newErr(500, "the stored record is damaged", "internal_error")
	}
	send(w, 200, raw, map[string]string{"Content-Disposition": `attachment; filename="` + cid + `.json"`})
	return nil
}

// takeBack handles DELETE /v1/training/records/{cid}.
//
// SECURITY: only the key that posted a record, or an admin, and never a result, a verdict or anything of a job whose
// data is already on its way: those are the other party's proof (NIST AU-10).
func (b *trainBoard) takeBack(w http.ResponseWriter, k *APIKey, cid string) *apiErr {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.recs[cid]
	for _, x := range b.shared[cid] { // stays as long as its claims; the answer below says so to the one who posted it
		if r = x; x.By == k.ID {
			break
		}
	}
	if r == nil || (r.By != k.ID && k.Role != "admin") {
		return newErr(404, "no such record", "not_found")
	}
	now := b.now()
	switch {
	case r.offer != nil || isDistilKind(r.kind):
		b.dropRecord(r)
	case r.kind == sharepkg.LoraJobFormat:
		for _, c := range b.threads[r.CID] {
			if c.Sent != 0 && k.Role != "admin" {
				return newErr(409, "the data of this job was already sent", "conflict")
			}
		}
		if m := b.money[r.CID]; m != nil && !b.refundLocked(m) {
			return newErr(503, "the credits cannot be given back now; try again", "credits_unavailable")
		}
		b.saveLedger(true)
		b.dropJob(r)
	case r.kind == sharepkg.LoraClaimFormat && r.Sent == 0:
		for _, x := range append([]*trainRecord{}, b.threads[r.job]...) {
			if x.Claim == r.CID {
				b.dropRecord(x)
			}
		}
		job := b.recs[r.job]
		b.dropRecord(r)
		b.settleLocked(job, now)
	default:
		return newErr(409, "this record is the other party's proof and stays", "conflict")
	}
	if err := b.saveLocked(); err != nil {
		log.Printf("training board: index write failed")
	}
	log.Printf("training board: removed key=%s kind=%s cid=%s", k.ID, r.kind, cid)
	return ok200(w, Map{"cid": cid, "deleted": true})
}
