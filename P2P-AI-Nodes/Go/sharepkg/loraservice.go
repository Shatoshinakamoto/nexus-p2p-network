// File: P2P-AI-Nodes/Go/sharepkg/loraservice.go
// Purpose: the Go reader of the signed statements around a LoRA job that are not ledger records (nexus-engine,
// crates/nexus-distil/src/handover.rs and advert.rs; plan row LTS-6): what a provider offers (`nexus-lora-offer-v1`),
// its data key (`nexus-lora-datakey-v1`) and the header of a sealed data package (`nexus-lora-data-v1`). A gateway uses
// it to pass on only what the right key signed for the right job.
//
// Inputs / trust boundary: bytes from peers (UNTRUSTED).
// Outputs: short summaries, or a fixed refusal code. Nothing here can open a package: only the provider's private data
// key can (docs of nexus-engine, docs/files/distil-record-formats.md).
//
// Security controls: CWE-347 / NIST SI-7 (Ed25519, or Ed25519 AND ML-DSA-65, over the canonical statement without
// `sig`, the format id as the domain), CWE-757 (NEXUS_REQUIRE_PQ honoured; an unknown suite is refused), CWE-20 /
// CWE-400 (exact keys, ranges and size caps before parsing), CWE-613 (an offer lives 30 days at most, a data key 366),
// CWE-294 (an offer names one board and one account, so it is worth nothing anywhere else).
// Dependencies: Go standard library only (through sharepkg.go).
package sharepkg

import (
	"encoding/binary"
	"errors"
	"regexp"
	"time"
)

// Formats and limits of the statements.
const (
	LoraOfferFormat   = "nexus-lora-offer-v1"
	LoraDataKeyFormat = "nexus-lora-datakey-v1"
	LoraDataFormat    = "nexus-lora-data-v1"
	// LoraSuite is the only way data is sealed today (handover.rs SUITE).
	LoraSuite = "mlkem768-x25519-hkdfsha256-aes256gcm-64k-v1"

	// MaxLoraStatement is the largest statement or package header accepted (handover.rs MAX_SIGNED).
	MaxLoraStatement = 32 * 1024
	// MaxOfferAge and MaxDataKeyAge are the longest validity periods.
	MaxOfferAge   = 30 * 24 * time.Hour
	MaxDataKeyAge = 366 * 24 * time.Hour

	loraMagic    = "NXLORADATA1\n"
	loraChunk    = int64(64 * 1024)
	loraTag      = int64(16)
	loraMaxMB    = int64(64 * 1024 * 1024)
	loraMaxHours = int64(24)
	loraMaxBases = 64
)

// loraAccountRe is a gateway key id (gateway credits.go contributorKeyRe).
var loraAccountRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// LoraOffer is a provider's verified advert.
type LoraOffer struct {
	CID       string
	Signer    string // the key that claims jobs and signs results
	Hybrid    bool
	Board     string // the training board it is meant for, 32 hex
	Account   string // the key id at that board that posts for the provider and gets its credits
	DataKey   string // CID of its data key statement
	HostCard  string // CID of its benchmark card, or empty
	Open      bool   // takes jobs of requesters it does not know
	Price     int64  // credits it asks for an accepted adapter
	MaxHours  int64
	RAMMB     int64
	VRAMMB    int64
	DiskMB    int64
	Bases     []string // CIDs of the base models it holds, sorted; empty = not said
	CreatedAt string
	ExpiresAt string
}

// LoraDataKey is a provider's verified data key statement.
type LoraDataKey struct {
	CID       string
	Signer    string
	CreatedAt string
	ExpiresAt string
}

// LoraPackage is what the readable header of a sealed package says.
type LoraPackage struct {
	Signer  string // the requester
	JobCID  string
	To      string // the provider's signing key
	DataKey string // CID of the data key statement it is sealed to
	Bytes   int64  // plain size
	Size    int64  // exact size of the whole package file
}

// loraDoc opens a signed statement: size, canonical form, exact outer keys, body and signature.
//
// Security: the signature is checked before a field is used, with the format as the domain, so one kind of statement
// never passes as another (CWE-347).
func loraDoc(b []byte, format string, pol Policy) (map[string]any, string, bool, error) {
	if len(b) > MaxLoraStatement {
		return nil, "", false, errors.New("too_big")
	}
	obj, err := canonicalObject(b)
	if err != nil {
		return nil, "", false, err
	}
	if e := keys(obj, []string{"format", "body", "sig"}, nil); e != nil {
		return nil, "", false, e
	}
	if text(obj, "format") != format {
		return nil, "", false, errors.New("unknown_format")
	}
	body, ok := obj["body"].(map[string]any)
	if !ok {
		return nil, "", false, errors.New("bad_body")
	}
	signer, hybrid, err := verifySig(obj, format, pol)
	if err != nil {
		return nil, "", false, err
	}
	return body, signer, hybrid, nil
}

// loraPeriod reads created_at and expires_at of a statement that may live no longer than most.
func loraPeriod(body map[string]any, most time.Duration) (string, string, error) {
	from, to := text(body, "created_at"), text(body, "expires_at")
	a, err1 := time.Parse(time.RFC3339, from)
	b, err2 := time.Parse(time.RFC3339, to)
	if !timeOK(from) || !timeOK(to) || err1 != nil || err2 != nil || !b.After(a) || b.Sub(a) > most {
		return "", "", errors.New("bad_validity")
	}
	return from, to, nil
}

// VerifyLoraOffer checks a provider's advert. Refusal codes: `too_big`, `bad_json`, `not_canonical`, `unknown_format`,
// `unknown_field`, `bad_<field>`, `bad_validity`, `unsigned`, `malformed`, `bad_signature`, `pq_required`.
//
// Security: this proves who offers, not that the machine can do it. The reader must still compare Board and Account
// with its own board and with the key that posted the offer (CWE-294, CWE-863), and the time with its own clock.
func VerifyLoraOffer(b []byte, pol Policy) (*LoraOffer, error) {
	body, signer, hybrid, err := loraDoc(b, LoraOfferFormat, pol)
	if err != nil {
		return nil, err
	}
	if e := keys(body, []string{"account", "bases", "board", "created_at", "data_key", "disk_mb", "expires_at",
		"max_hours", "open", "price", "ram_mb", "vram_mb"}, []string{"host_card"}); e != nil {
		return nil, e
	}
	o := &LoraOffer{CID: CIDOf(b), Signer: signer, Hybrid: hybrid, Board: text(body, "board"),
		Account: text(body, "account"), DataKey: text(body, "data_key")}
	if !lowerHex(o.Board, 32) {
		return nil, errors.New("bad_board")
	}
	if !loraAccountRe.MatchString(o.Account) {
		return nil, errors.New("bad_account")
	}
	if !ValidCID(o.DataKey) {
		return nil, errors.New("bad_data_key")
	}
	if v, has := body["host_card"]; has {
		if o.HostCard, _ = v.(string); !ValidCID(o.HostCard) {
			return nil, errors.New("bad_host_card")
		}
	}
	var ok bool
	if o.Open, ok = body["open"].(bool); !ok {
		return nil, errors.New("bad_open")
	}
	for _, n := range []struct {
		key      string
		to       *int64
		low, top int64
	}{{"price", &o.Price, 0, maxSafeInt - 1}, {"max_hours", &o.MaxHours, 1, loraMaxHours}, {"ram_mb", &o.RAMMB, 0, loraMaxMB},
		{"vram_mb", &o.VRAMMB, 0, loraMaxMB}, {"disk_mb", &o.DiskMB, 0, loraMaxMB}} {
		v, ok := body[n.key].(int64)
		if !ok || v < n.low || v > n.top {
			return nil, errors.New("bad_" + n.key)
		}
		*n.to = v
	}
	if o.Bases, ok = strList(body["bases"], loraMaxBases); !ok {
		return nil, errors.New("bad_bases")
	}
	for i, c := range o.Bases {
		if !ValidCID(c) || (i > 0 && o.Bases[i-1] >= c) {
			return nil, errors.New("bad_bases")
		}
	}
	if o.CreatedAt, o.ExpiresAt, err = loraPeriod(body, MaxOfferAge); err != nil {
		return nil, err
	}
	return o, nil
}

// VerifyLoraDataKey checks a provider's data key statement (handover.rs KeyBody). Refusal codes as VerifyLoraOffer, and
// `bad_suite`, `bad_x25519`, `bad_mlkem768`.
//
// Security: it proves which signing key published the data key. Whether that key may have the data is decided by the
// signed job, and the requester's program checks all of it again before it seals anything.
func VerifyLoraDataKey(b []byte, pol Policy) (*LoraDataKey, error) {
	body, signer, _, err := loraDoc(b, LoraDataKeyFormat, pol)
	if err != nil {
		return nil, err
	}
	if e := keys(body, []string{"suite", "x25519", "mlkem768", "created_at", "expires_at"}, nil); e != nil {
		return nil, e
	}
	switch {
	case text(body, "suite") != LoraSuite:
		return nil, errors.New("bad_suite") // SECURITY: never fall back to another suite (CWE-757)
	case !lowerHex(text(body, "x25519"), 64):
		return nil, errors.New("bad_x25519")
	case !lowerHex(text(body, "mlkem768"), 2368):
		return nil, errors.New("bad_mlkem768")
	}
	k := &LoraDataKey{CID: CIDOf(b), Signer: signer}
	if k.CreatedAt, k.ExpiresAt, err = loraPeriod(body, MaxDataKeyAge); err != nil {
		return nil, err
	}
	return k, nil
}

// LoraPackageHead returns how many bytes the front of a package has (magic, length and header), from its first 16
// bytes, so a reader knows how much to read before it may check anything.
//
// Security: the length is capped before anyone allocates for it (CWE-400, CWE-789).
func LoraPackageHead(first []byte) (int, error) {
	if len(first) < 16 || string(first[:12]) != loraMagic {
		return 0, errors.New("bad_package")
	}
	n := binary.BigEndian.Uint32(first[12:16])
	if n < 2 || n > MaxLoraStatement {
		return 0, errors.New("bad_package")
	}
	return 16 + int(n), nil
}

// VerifyLoraPackage checks the front of a sealed package (LoraPackageHead bytes). Refusal codes as VerifyLoraOffer, and
// `bad_package`, `bad_suite`.
//
// Security: the header is readable by design and holds no training data. The caller must compare every field with the
// job and the claim, and the file's length with Size, so a package can hide no extra bytes (CWE-345).
func VerifyLoraPackage(front []byte, pol Policy) (*LoraPackage, error) {
	n, err := LoraPackageHead(front)
	if err != nil || n != len(front) {
		return nil, errors.New("bad_package")
	}
	body, signer, _, err := loraDoc(front[16:], LoraDataFormat, pol)
	if err != nil {
		return nil, err
	}
	if e := keys(body, []string{"suite", "job_cid", "from", "to", "data_key", "epk", "ct", "bytes", "created_at"},
		nil); e != nil {
		return nil, e
	}
	p := &LoraPackage{Signer: signer, JobCID: text(body, "job_cid"), To: text(body, "to"), DataKey: text(body, "data_key")}
	size, ok := body["bytes"].(int64)
	switch {
	case text(body, "suite") != LoraSuite:
		return nil, errors.New("bad_suite")
	case text(body, "from") != signer:
		return nil, errors.New("bad_from")
	case !lowerHex(p.To, 64):
		return nil, errors.New("bad_to")
	case !ValidCID(p.JobCID):
		return nil, errors.New("bad_job_cid")
	case !ValidCID(p.DataKey):
		return nil, errors.New("bad_data_key")
	case !lowerHex(text(body, "epk"), 64):
		return nil, errors.New("bad_epk")
	case !lowerHex(text(body, "ct"), 2176):
		return nil, errors.New("bad_ct")
	case !ok || size < 1 || size > maxLoraData:
		return nil, errors.New("bad_bytes")
	case !timeOK(text(body, "created_at")):
		return nil, errors.New("bad_created_at")
	}
	chunks := (size + loraChunk - 1) / loraChunk
	p.Bytes, p.Size = size, int64(n)+size+chunks*loraTag
	return p, nil
}
