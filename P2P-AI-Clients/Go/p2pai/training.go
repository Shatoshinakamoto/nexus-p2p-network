package p2pai

// training.go: the training board of a gateway (/v1/training; docs/features/training-board.md, plan rows DST-10b,
// DST-10c and LTS-6): signed records of LoRA training jobs and of the distillation ledger, sealed training data,
// adapters.
//
// Inputs / trust boundaries: records and files from the calling program; every answer comes from the network and is
// untrusted.
//
// Security controls:
//   - CWE-345: a fetched record, adapter or receipt must have the content id it was asked by. This client does not check
//     signatures: `nexus-distil` and `nexus-runtime` do, on the exact bytes, before they use anything.
//   - CWE-22, CWE-74: only well-formed content ids go into a path; filters go through url.Values.
//   - CWE-400: records are read up to 256 KiB, listings up to Options.MaxResponseBytes, files up to
//     Options.MaxDownloadBytes.
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// MaxTrainingRecord is the largest signed record a board takes.
const MaxTrainingRecord = 256 << 10

// cidRe is the only form of content id the board uses: CIDv1, raw bytes, SHA-256, base32 in lower case.
var cidRe = regexp.MustCompile(`^b[a-z2-7]{58}$`)

// ValidContentID reports whether s has the form of a content id, so it is also safe as a file name.
func ValidContentID(s string) bool { return cidRe.MatchString(s) }

// ContentID returns the content id of data with the given SHA-256.
func ContentID(sum [sha256.Size]byte) string {
	b := append([]byte{0x01, 0x55, 0x12, 0x20}, sum[:]...) // CIDv1, raw, sha2-256, 32 bytes
	return "b" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

// TrainingBoard is GET /v1/training.
type TrainingBoard struct {
	Board        string `json:"board"`   // id of the board; an offer names it
	Account      string `json:"account"` // id of this API key; an offer names it
	Records      int    `json:"records"`
	MaxFileBytes int64  `json:"max_file_bytes"`
	Credits      bool   `json:"credits"` // jobs may name a price
	Mine         struct {
		Jobs        int   `json:"jobs"`
		Claims      int   `json:"claims"`
		CreditsHeld int64 `json:"credits_held"`
	} `json:"mine"`
}

// TrainingRecord is the board's summary of one signed record. Fields that do not apply to its kind are empty.
type TrainingRecord struct {
	CID       string   `json:"cid"`
	Kind      string   `json:"kind"`
	Signer    string   `json:"signer"`
	Seq       int64    `json:"seq"`
	ArrivedAt int64    `json:"arrived_at"`
	Mine      bool     `json:"mine"` // posted with this API key
	Job       string   `json:"job,omitempty"`
	Claim     string   `json:"claim,omitempty"`
	Base      string   `json:"base,omitempty"`
	Bases     []string `json:"bases,omitempty"`
	Placement string   `json:"placement,omitempty"`
	PriceCap  int64    `json:"price_cap,omitempty"`
	Price     int64    `json:"price,omitempty"`
	State     string   `json:"state,omitempty"` // of a job: open, claimed, sent, trained, done or expired
	DataKey   string   `json:"data_key,omitempty"`
	HostCard  string   `json:"host_card,omitempty"`
	DataSent  bool     `json:"data_sent,omitempty"` // of a claim: the sealed data arrived once
	DataHere  bool     `json:"data_here,omitempty"` // and can still be fetched
	Adapter   string   `json:"adapter,omitempty"`
	Receipt   string   `json:"receipt,omitempty"`
	Result    string   `json:"result,omitempty"`
	Kept      bool     `json:"kept,omitempty"`
	Accepted  bool     `json:"accepted,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Second    string   `json:"second,omitempty"`   // of a repeat: the other machine's result
	Agrees    bool     `json:"agrees,omitempty"`   // the two adapters are the same but for rounding
	Axis      string   `json:"axis,omitempty"`     // of a plan or an effect: the skill
	Improved  bool     `json:"improved,omitempty"` // of an effect: better there and nowhere worse

	// DistanceMicro of a repeat says how far the two adapters are apart, in millionths of their size.
	DistanceMicro int64  `json:"distance_micro,omitempty"`
	Open          bool   `json:"open,omitempty"` // of an offer: takes jobs of strangers
	MaxHours      int64  `json:"max_hours,omitempty"`
	RAMMB         int64  `json:"ram_mb,omitempty"`
	CreatedAt     string `json:"created_at,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
}

// TrainingFilter narrows TrainingRecords; empty fields match everything.
type TrainingFilter struct {
	Kind   string // a format id, for example "nexus-lora-job-v1"
	Job    string // content id of a job
	Signer string // Ed25519 key, 64 hex characters
	After  int64  // continue after this Seq
}

// Training returns the board of the gateway. A gateway without one answers an *APIError with status 404.
func (c *Client) Training(ctx context.Context) (*TrainingBoard, error) {
	var out TrainingBoard
	if err := c.doJSON(ctx, http.MethodGet, "/v1/training", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PostTrainingRecord posts the exact bytes of a signed record. claim is the content id of the claim that a data key
// statement or a benchmark record belongs to, else empty. Posting a record again is no error.
func (c *Client) PostTrainingRecord(ctx context.Context, raw []byte, claim string) (*TrainingRecord, error) {
	if len(raw) == 0 || len(raw) > MaxTrainingRecord {
		return nil, errors.New("p2pai: a training record has 1 byte to 256 KiB")
	}
	q := url.Values{}
	if claim != "" {
		if !ValidContentID(claim) {
			return nil, ErrInvalidID
		}
		q.Set("claim", claim)
	}
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/training/records", q, bytes.NewReader(raw), "application/json")
	if err != nil {
		return nil, err
	}
	var out TrainingRecord
	if err := c.decode(req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TrainingRecords returns every matching record in order of arrival. It asks for page after page.
func (c *Client) TrainingRecords(ctx context.Context, f TrainingFilter) ([]TrainingRecord, error) {
	q := url.Values{}
	for k, v := range map[string]string{"kind": f.Kind, "job": f.Job, "signer": f.Signer} {
		if v != "" {
			q.Set(k, v)
		}
	}
	all, after := []TrainingRecord{}, f.After
	for {
		q.Set("after", strconv.FormatInt(after, 10))
		var page struct {
			Data []TrainingRecord `json:"data"`
			Next int64            `json:"next"`
			More bool             `json:"more"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/v1/training/records", q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if !page.More {
			return all, nil
		}
		// SECURITY: a gateway that does not move on cannot keep this client busy forever (CWE-835).
		if page.Next <= after {
			return nil, errors.New("p2pai: the gateway repeats a page of training records")
		}
		after = page.Next
	}
}

// TrainingRecordBytes returns the exact signed bytes of a record.
func (c *Client) TrainingRecordBytes(ctx context.Context, cid string) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := c.fetchByContent(ctx, "/v1/training/records/", cid, &buf, MaxTrainingRecord, true); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DeleteTrainingRecord takes back an offer, a ledger record, or a job or claim whose data was not sent yet.
func (c *Client) DeleteTrainingRecord(ctx context.Context, cid string) error {
	if !ValidContentID(cid) {
		return ErrInvalidID
	}
	return c.doJSON(ctx, http.MethodDelete, "/v1/training/records/"+cid, nil, nil, nil)
}

// UploadTrainingFile sends sealed data (cid is the claim) or an adapter or receipt (cid is its own content id). size is
// the exact number of bytes in r. A file the board already has is no error.
func (c *Client) UploadTrainingFile(ctx context.Context, cid string, r io.Reader, size int64) error {
	if !ValidContentID(cid) {
		return ErrInvalidID
	}
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodPut, "/v1/training/files/"+cid, nil, r, "application/octet-stream")
	if err != nil {
		return err
	}
	req.ContentLength = size // the board refuses a file that is too large before its bytes travel
	return c.decode(req, nil)
}

// DownloadTrainingFile copies a file to w. With named (adapter and receipt) its bytes must have the content id cid;
// sealed data is stored under the id of its claim, and the provider's program verifies the package itself.
func (c *Client) DownloadTrainingFile(ctx context.Context, cid string, w io.Writer, named bool) (int64, error) {
	return c.fetchByContent(ctx, "/v1/training/files/", cid, w, c.maxDownload, named)
}

// TrainingDemand returns which kinds of tasks fail most on this gateway (GET /v1/training/demand).
func (c *Client) TrainingDemand(ctx context.Context) (map[string]any, error) {
	return c.Raw(ctx, http.MethodGet, "/v1/training/demand", nil, nil)
}

// fetchByContent copies at most limit bytes of prefix+cid to w and, with check, compares the content id.
func (c *Client) fetchByContent(ctx context.Context, prefix, cid string, w io.Writer, limit int64, check bool) (int64, error) {
	if !ValidContentID(cid) {
		return 0, ErrInvalidID
	}
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodGet, prefix+cid, nil, nil, "")
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "*/*")
	res, err := c.send(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	h := sha256.New()
	// SECURITY: at most limit+1 bytes are read, whatever the gateway announces (CWE-400).
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(res.Body, limit+1))
	switch {
	case err != nil:
		return n, fmt.Errorf("p2pai: download: %w", err)
	case n > limit:
		return n, ErrDownloadTooLarge
	case res.ContentLength >= 0 && n != res.ContentLength:
		return n, io.ErrUnexpectedEOF
	case check && ContentID([sha256.Size]byte(h.Sum(nil))) != cid:
		return n, ErrDigestMismatch // SECURITY: other bytes under this name are refused (CWE-345)
	}
	return n, nil
}
