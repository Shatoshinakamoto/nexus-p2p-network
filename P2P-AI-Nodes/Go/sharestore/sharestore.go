// Package sharestore is the Go node side of community sharing (CSH-16, docs/features/community-hub.md section 10):
// a verified block store for nexus-share packages, a CAR v1 importer, the dag-pb walk that tells whether a package
// is complete, the block exchange answers (HAVE/GET) that peers ask, and lease planning within operator caps.
//
// It mirrors nexus-engine's crates/nexus-share (blocks.rs, car.rs, cid.rs, unixfs.rs decode_node, exchange.rs serve)
// byte for byte, so a Go node and the Rust tool can share one store folder and answer the same requests; the tests
// read a store and a CAR written by the Rust tool (testdata/).
//
// Security summary: CWE-345/NIST SI-7 every block re-hashed against its CID on write and read; CWE-22 file names are
// CID text only; CWE-59 no symlinked store; CWE-367 temp file + rename; CWE-400/CWE-770 block, section, node, HAVE,
// walk and store caps; CWE-200 a denied peer learns nothing; CWE-20/CWE-125 strict varints and CID allow-list.
//
// Inputs / trust boundaries: CAR files and exchange requests are UNTRUSTED bytes; the store folder is local and
// owner-only; manifests come in verified by sharepkg.
// Outputs: verified blocks on disk, exchange answers, lease plans.
//
// Security controls:
//   - Content addressing (CWE-345, CWE-494, NIST SI-7): a block is accepted only when its SHA-256 equals its CID's
//     digest, on write and again on read (a file changed on disk is dropped, never served).
//   - Allow-listed CIDs (CWE-20, CWE-327): CIDv1, codecs raw (0x55) and dag-pb (0x70), sha2-256/32 only; varints are
//     at most 9 bytes and minimal (the same rule as cid.rs get_varint); one text form per CID (CWE-436).
//   - Paths (CWE-22, CWE-59): file names are the CID's own base32 text, never peer text; the store folder must not be
//     a symbolic link and is created 0700 (CWE-276; on Windows the folder inherits the parent's ACL —
//     TODO(security): apply an owner-only DACL as the gateway's accounts.RestrictDir does).
//   - Atomic writes (CWE-367, CWE-377): a unique temp file with O_EXCL in the same folder, then rename.
//   - Bounded (CWE-400, CWE-770, CWE-409): blocks at most 1 MiB, CAR sections 2 MiB, header 1 KiB, dag-pb nodes 1 MiB
//     with at most 1,000 links, HAVE at most 256 CIDs, walks capped by the caller, a total store byte cap.
//   - Privacy (CWE-200): a denied peer gets `denied` for every request and learns nothing about what is held.
//   - Nothing received is executed or deserialized beyond these fixed formats (CWE-502).
//
// Dependencies: Go standard library only (crypto/sha256, encoding/base32), plus the sibling sharepkg for manifests,
// leases and signing.
package sharestore

import (
	"bufio"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// CodecRaw and CodecDagPB are the only CID codecs accepted (cid.rs CODEC_RAW, CODEC_DAG_PB).
	CodecRaw   = 0x55
	CodecDagPB = 0x70
	mhSHA256   = 0x12
	// MaxBlock is the largest block accepted (blocks.rs MAX_BLOCK).
	MaxBlock = 1 << 20
	// MaxSection is the largest CAR section (car.rs MAX_SECTION).
	MaxSection = 2 << 20
	// MaxHave is the most CIDs in one HAVE request (exchange.rs MAX_HAVE).
	MaxHave = 256
	// MaxNode is the largest dag-pb node and MaxLinks the most links read from one (unixfs.rs MAX_NODE,
	// MAX_DIR_ENTRIES).
	MaxNode  = 1 << 20
	MaxLinks = 1000
	// Exchange protocol (exchange.rs): version byte and request types.
	Version  = 1
	TypeHave = 48
	TypeGet  = 49
	maxCID   = 64
	maxText  = 128
)

// Exchange answer status codes (exchange.rs Status).
const (
	StatusOK         = 0
	StatusBadRequest = 1
	StatusNotHave    = 2
	StatusDenied     = 3
	StatusBusy       = 4
)

// Access is the caller's decision about one peer and request.
type Access int

const (
	Allow Access = iota
	Deny
	// Busy: the upload budget is used up for now (GET answers busy, HAVE still answers).
	Busy
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// CID is a CIDv1 with sha2-256.
type CID struct {
	Codec  uint64
	Digest [32]byte
}

// CIDOf returns the CID of block under codec.
func CIDOf(codec uint64, block []byte) CID {
	return CID{Codec: codec, Digest: sha256.Sum256(block)}
}

// Bytes is the binary form: 0x01 codec 0x12 0x20 digest.
func (c CID) Bytes() []byte {
	out := binary.AppendUvarint(nil, 1)
	out = binary.AppendUvarint(out, c.Codec)
	out = binary.AppendUvarint(out, mhSHA256)
	out = binary.AppendUvarint(out, 32)
	return append(out, c.Digest[:]...)
}

// String is the text form: "b" + lower-case base32 without padding.
func (c CID) String() string { return "b" + strings.ToLower(b32.EncodeToString(c.Bytes())) }

// Verify reports whether block hashes to c (the only way untrusted content is accepted, CWE-345).
func (c CID) Verify(block []byte) bool { return sha256.Sum256(block) == c.Digest }

// uvarint reads a minimal varint of at most 9 bytes (cid.rs get_varint).
//
// SECURITY: bounded loop, explicit bounds checks, one encoding per value (CWE-125, CWE-400, CWE-436).
func uvarint(b []byte, pos *int) (uint64, error) {
	var v uint64
	for i := 0; i < 9; i++ {
		if *pos >= len(b) {
			return 0, errors.New("bad_varint")
		}
		x := b[*pos]
		*pos++
		v |= uint64(x&0x7f) << (7 * i)
		if x&0x80 == 0 {
			if i > 0 && x == 0 {
				return 0, errors.New("bad_varint")
			}
			return v, nil
		}
	}
	return 0, errors.New("bad_varint")
}

// readCID parses a binary CID starting at *pos.
//
// SECURITY: allow-list of version, codecs and hash (CWE-20, CWE-327).
func readCID(b []byte, pos *int) (CID, error) {
	bad := errors.New("bad_cid")
	ver, e1 := uvarint(b, pos)
	codec, e2 := uvarint(b, pos)
	mh, e3 := uvarint(b, pos)
	n, e4 := uvarint(b, pos)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || ver != 1 || (codec != CodecRaw && codec != CodecDagPB) ||
		mh != mhSHA256 || n != 32 || *pos+32 > len(b) {
		return CID{}, bad
	}
	c := CID{Codec: codec}
	copy(c.Digest[:], b[*pos:*pos+32])
	*pos += 32
	return c, nil
}

// CIDFromBytes parses exactly one binary CID.
func CIDFromBytes(b []byte) (CID, error) {
	pos := 0
	c, err := readCID(b, &pos)
	if err != nil || pos != len(b) {
		return CID{}, errors.New("bad_cid")
	}
	return c, nil
}

// ParseCID parses the text form; anything but its one canonical spelling is refused (CWE-436).
func ParseCID(s string) (CID, error) {
	if len(s) > maxText || !strings.HasPrefix(s, "b") || strings.ToLower(s) != s {
		return CID{}, errors.New("bad_cid")
	}
	raw, err := b32.DecodeString(strings.ToUpper(s[1:]))
	if err != nil {
		return CID{}, errors.New("bad_cid")
	}
	c, err := CIDFromBytes(raw)
	if err != nil || c.String() != s {
		return CID{}, errors.New("bad_cid")
	}
	return c, nil
}

// Store is an on-disk block store with the same layout as nexus-share's DiskBlocks: one file per block, named by the
// CID text, holding the block bytes.
type Store struct {
	dir  string
	max  int64
	mu   sync.Mutex // serialises the cap check and the write that follows it
	used atomic.Int64
	seq  atomic.Uint64
}

// Open opens (or creates, 0700) the store folder and counts what it holds. maxBytes caps what Write may add.
//
// Errors: store_is_link (the folder is a symbolic link or not a folder), store_open_failed.
func Open(dir string, maxBytes int64) (*Store, error) {
	if fi, err := os.Lstat(dir); err == nil {
		// SECURITY: never follow a planted link to another folder (CWE-59).
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, errors.New("store_is_link")
		}
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("store_open_failed")
	}
	// SECURITY: owner-only, re-applied at every open (CWE-276, CWE-732; no-op on Windows, see file header).
	_ = os.Chmod(dir, 0o700)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("store_open_failed")
	}
	s := &Store{dir: dir, max: maxBytes}
	var used int64
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			used += fi.Size()
		}
	}
	s.used.Store(used)
	return s, nil
}

// path returns the file of c. SECURITY: the name is the CID's own text, never peer text (CWE-22).
func (s *Store) path(c CID) string { return filepath.Join(s.dir, c.String()) }

// Used returns the bytes held.
func (s *Store) Used() int64 { return s.used.Load() }

// Has reports whether a regular file for c exists (it is re-hashed on Read).
func (s *Store) Has(c CID) bool {
	fi, err := os.Lstat(s.path(c))
	return err == nil && fi.Mode().IsRegular()
}

// Size returns the stored size of c.
func (s *Store) Size(c CID) (int64, bool) {
	fi, err := os.Lstat(s.path(c))
	if err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	return fi.Size(), true
}

// Read returns the block of c, re-hashed; a changed file is removed and reported as missing.
func (s *Store) Read(c CID) ([]byte, bool) {
	p := s.path(c)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxBlock {
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	// SECURITY: re-hash on read; a file changed on disk is dropped, never served or used (CWE-345).
	if !c.Verify(b) {
		s.Remove(c)
		return nil, false
	}
	return b, true
}

// Reader is what the exchange answers need to know about held blocks: a Store, or a caller's narrower view of one that
// hides what the asking peer may not have.
type Reader interface {
	Has(c CID) bool
	Read(c CID) ([]byte, bool)
}

// Held describes one stored block for housekeeping.
type Held struct {
	CID     CID
	Size    int64
	ModTime time.Time
}

// List returns every stored block. Files whose name is not a CID are not ours and are left out, so housekeeping can
// never delete a person's own file (CWE-73).
func (s *Store) List() ([]Held, error) {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, errors.New("store_open_failed")
	}
	var out []Held
	for _, e := range ents {
		c, err := ParseCID(e.Name())
		if err != nil {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			out = append(out, Held{c, fi.Size(), fi.ModTime()})
		}
	}
	return out, nil
}

// Remove deletes one block; true when it was held.
func (s *Store) Remove(c CID) bool {
	p := s.path(c)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if os.Remove(p) != nil {
		return false
	}
	s.used.Add(-min(fi.Size(), s.used.Load()))
	return true
}

// Write stores block under c after checking it.
//
// Errors: block_too_big, bad_block (hash mismatch), store_full (cap), write_failed.
func (s *Store) Write(c CID, block []byte) error {
	if len(block) > MaxBlock {
		return errors.New("block_too_big")
	}
	// SECURITY: content addressing; the CID is the only trusted part (CWE-345).
	if !c.Verify(block) {
		return errors.New("bad_block")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Has(c) {
		return nil
	}
	// SECURITY: storage cap checked before writing (CWE-770).
	if s.used.Load()+int64(len(block)) > s.max {
		return errors.New("store_full")
	}
	tmp := filepath.Join(s.dir, fmt.Sprintf(".tmp-%d-%d", os.Getpid(), s.seq.Add(1)))
	// SECURITY: O_EXCL temp file, then an atomic rename; readers never see half a block (CWE-367, CWE-377).
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("write_failed")
	}
	_, werr := f.Write(block)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Rename(tmp, s.path(c)) != nil {
		_ = os.Remove(tmp)
		return errors.New("write_failed")
	}
	s.used.Add(int64(len(block)))
	return nil
}

// ReadLimits bound a CAR import.
type ReadLimits struct {
	MaxTotalBytes int64
	MaxBlocks     int
}

func readVarint(r *bufio.Reader) (uint64, bool, error) {
	var buf []byte
	for i := 0; i < 9; i++ {
		x, err := r.ReadByte()
		if err == io.EOF && len(buf) == 0 {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, errors.New("truncated")
		}
		buf = append(buf, x)
		if x&0x80 == 0 {
			pos := 0
			v, err := uvarint(buf, &pos)
			return v, true, err
		}
	}
	return 0, false, errors.New("bad_varint")
}

// carHeaderPrefix / carHeaderSuffix frame the canonical single-root DAG-CBOR header that nexus-share writes:
// {"roots":[tag42(bytes(0x00 cid))],"version":1}.
var (
	carHeaderPrefix = []byte{0xa2, 0x65, 'r', 'o', 'o', 't', 's', 0x81, 0xd8, 0x2a}
	carHeaderSuffix = []byte{0x67, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0x01}
)

// ImportCAR copies every block of a CAR v1 stream into s and returns the root and the block count. Each block is
// checked against its CID twice: here and by Write.
//
// Errors: bad_header, truncated, section_too_big, bad_cid, bad_block, duplicate_block, too_big, too_many_blocks,
// and Write's errors.
//
// SECURITY: header and section lengths capped before allocation (CWE-400); totals capped (CWE-409, CWE-770).
func ImportCAR(s *Store, r io.Reader, lim ReadLimits) (CID, int, error) {
	br := bufio.NewReader(r)
	hlen, okH, err := readVarint(br)
	if err != nil || !okH || hlen == 0 || hlen > 1024 {
		return CID{}, 0, errors.New("bad_header")
	}
	h := make([]byte, hlen)
	if _, err := io.ReadFull(br, h); err != nil {
		return CID{}, 0, errors.New("truncated")
	}
	if len(h) < 13 || string(h[:10]) != string(carHeaderPrefix) || h[10] != 0x58 || h[12] != 0x00 {
		return CID{}, 0, errors.New("bad_header")
	}
	cend := 12 + int(h[11])
	if cend > len(h) || string(h[cend:]) != string(carHeaderSuffix) {
		return CID{}, 0, errors.New("bad_header")
	}
	root, err := CIDFromBytes(h[13:cend])
	if err != nil {
		return CID{}, 0, errors.New("bad_header")
	}
	seen := map[CID]bool{}
	var total int64
	for {
		n, more, err := readVarint(br)
		if err != nil {
			return CID{}, 0, err
		}
		if !more {
			break
		}
		if n > MaxSection {
			return CID{}, 0, errors.New("section_too_big")
		}
		sec := make([]byte, n)
		if _, err := io.ReadFull(br, sec); err != nil {
			return CID{}, 0, errors.New("truncated")
		}
		pos := 0
		c, err := readCID(sec, &pos)
		if err != nil {
			return CID{}, 0, err
		}
		block := sec[pos:]
		// SECURITY: content is accepted only if it hashes to its CID (CWE-345).
		if !c.Verify(block) {
			return CID{}, 0, errors.New("bad_block")
		}
		if seen[c] {
			return CID{}, 0, errors.New("duplicate_block")
		}
		seen[c] = true
		total += int64(len(block))
		if total > lim.MaxTotalBytes {
			return CID{}, 0, errors.New("too_big")
		}
		if len(seen) > lim.MaxBlocks {
			return CID{}, 0, errors.New("too_many_blocks")
		}
		if err := s.Write(c, block); err != nil {
			return CID{}, 0, err
		}
	}
	return root, len(seen), nil
}

func pbBytes(b []byte, pos *int) ([]byte, error) {
	n, err := uvarint(b, pos)
	if err != nil || n > uint64(len(b)-*pos) {
		return nil, errors.New("bad_node")
	}
	out := b[*pos : *pos+int(n)]
	*pos += int(n)
	return out, nil
}

// NodeLinks decodes a dag-pb node and returns its link CIDs in order (unixfs.rs decode_node: only fields 1 and 2 at
// top level, 1..3 in links; anything else is refused).
//
// SECURITY: strict reader with size and link caps (CWE-20, CWE-400).
func NodeLinks(b []byte) ([]CID, error) {
	bad := errors.New("bad_node")
	if len(b) > MaxNode {
		return nil, bad
	}
	var links []CID
	pos := 0
	for pos < len(b) {
		key, err := uvarint(b, &pos)
		if err != nil {
			return nil, bad
		}
		switch key {
		case 0x12:
			if len(links) >= MaxLinks {
				return nil, bad
			}
			l, err := pbBytes(b, &pos)
			if err != nil {
				return nil, bad
			}
			var cid *CID
			p := 0
			for p < len(l) {
				k, err := uvarint(l, &p)
				if err != nil {
					return nil, bad
				}
				switch k {
				case 0x0a:
					cb, err := pbBytes(l, &p)
					if err != nil {
						return nil, bad
					}
					c, err := CIDFromBytes(cb)
					if err != nil {
						return nil, bad
					}
					cid = &c
				case 0x12:
					if _, err := pbBytes(l, &p); err != nil {
						return nil, bad
					}
				case 0x18:
					if _, err := uvarint(l, &p); err != nil {
						return nil, bad
					}
				default:
					return nil, bad
				}
			}
			if cid == nil {
				return nil, bad
			}
			links = append(links, *cid)
		case 0x0a:
			if _, err := pbBytes(b, &pos); err != nil {
				return nil, bad
			}
		default:
			return nil, bad
		}
	}
	return links, nil
}

// WriteCAR writes the complete DAG under root from s as a CAR v1 stream in depth-first order, each block once
// (the trustless-gateway "order=dfs;dups=n" form and the order nexus-share writes), and returns the bytes written.
// It checks completeness first, so a partial DAG never produces a partial CAR.
//
// Errors: incomplete (a block is missing), bad_node, too_many_blocks, write errors.
//
// SECURITY: every block is re-hashed by Read before it is sent (CWE-345); the walk is capped (CWE-400).
func WriteCAR(s *Store, root CID, w io.Writer, maxBlocks int) (int64, error) {
	if miss, err := Missing(s, root, maxBlocks); err != nil {
		return 0, err
	} else if len(miss) > 0 {
		return 0, errors.New("incomplete")
	}
	rb := root.Bytes()
	h := append([]byte{}, carHeaderPrefix...)
	h = append(h, 0x58, byte(len(rb)+1), 0x00)
	h = append(h, rb...)
	h = append(h, carHeaderSuffix...)
	out := binary.AppendUvarint(nil, uint64(len(h)))
	out = append(out, h...)
	var total int64
	flush := func() error {
		n, err := w.Write(out)
		total += int64(n)
		out = out[:0]
		return err
	}
	seen := map[CID]bool{}
	stack := []CID{root}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[c] {
			continue
		}
		seen[c] = true
		b, ok := s.Read(c)
		if !ok {
			return total, errors.New("incomplete")
		}
		cb := c.Bytes()
		out = binary.AppendUvarint(out, uint64(len(cb)+len(b)))
		out = append(out, cb...)
		out = append(out, b...)
		if err := flush(); err != nil {
			return total, err
		}
		if c.Codec == CodecDagPB {
			links, err := NodeLinks(b)
			if err != nil {
				return total, err
			}
			for i := len(links) - 1; i >= 0; i-- {
				stack = append(stack, links[i])
			}
		}
	}
	return total, flush()
}

// Missing returns every block of the DAG under root that s lacks (walking only the held part), like blocks.rs
// missing. An empty result means the package is complete.
//
// Errors: bad_node, too_many_blocks (more than maxBlocks distinct blocks seen; CWE-400).
func Missing(s *Store, root CID, maxBlocks int) ([]CID, error) {
	var out []CID
	seen := map[CID]bool{}
	stack := []CID{root}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[c] {
			continue
		}
		seen[c] = true
		if len(seen) > maxBlocks {
			return nil, errors.New("too_many_blocks")
		}
		b, ok := s.Read(c)
		switch {
		case !ok:
			out = append(out, c)
		case c.Codec == CodecDagPB:
			links, err := NodeLinks(b)
			if err != nil {
				return nil, err
			}
			for i := len(links) - 1; i >= 0; i-- {
				stack = append(stack, links[i])
			}
		}
	}
	return out, nil
}

func readWireCID(b []byte, pos *int) (CID, bool) {
	if *pos >= len(b) {
		return CID{}, false
	}
	n := int(b[*pos])
	*pos++
	// SECURITY: bounded CID length before slicing (CWE-125).
	if n == 0 || n > maxCID || *pos+n > len(b) {
		return CID{}, false
	}
	c, err := CIDFromBytes(b[*pos : *pos+n])
	*pos += n
	return c, err == nil
}

// Serve answers one exchange request from s (exchange.rs serve). access is the caller's decision for this peer.
//
// Wire: request = version(1)=1 | type(1) | body; HAVE body = count u16 BE (1..256) | count x (len u8 | CID);
// GET body = len u8 | CID. Answer = status(1) | payload (HAVE: bitmap, bit i = CID i held, LSB first; GET: block).
func Serve(s Reader, req []byte, access Access) []byte {
	if len(req) < 3 || req[0] != Version {
		return []byte{StatusBadRequest}
	}
	switch {
	case access == Deny:
		// SECURITY: a denied peer learns nothing about what is held (CWE-200).
		return []byte{StatusDenied}
	case access == Busy && req[1] == TypeGet:
		return []byte{StatusBusy}
	}
	switch req[1] {
	case TypeHave:
		if len(req) < 4 {
			return []byte{StatusBadRequest}
		}
		n := int(binary.BigEndian.Uint16(req[2:4]))
		if n == 0 || n > MaxHave {
			return []byte{StatusBadRequest}
		}
		bits := make([]byte, (n+7)/8)
		pos := 4
		for i := 0; i < n; i++ {
			c, ok := readWireCID(req, &pos)
			if !ok {
				return []byte{StatusBadRequest}
			}
			if s.Has(c) {
				bits[i/8] |= 1 << (i % 8)
			}
		}
		if pos != len(req) {
			return []byte{StatusBadRequest}
		}
		return append([]byte{StatusOK}, bits...)
	case TypeGet:
		pos := 2
		c, ok := readWireCID(req, &pos)
		if !ok || pos != len(req) {
			return []byte{StatusBadRequest}
		}
		b, held := s.Read(c)
		if !held {
			return []byte{StatusNotHave}
		}
		return append([]byte{StatusOK}, b...)
	}
	return []byte{StatusBadRequest}
}

// HaveRequest / GetRequest encode requests (for tests and Go fetchers).
func HaveRequest(cids []CID) ([]byte, error) {
	if len(cids) == 0 || len(cids) > MaxHave {
		return nil, errors.New("bad_request")
	}
	r := []byte{Version, TypeHave, byte(len(cids) >> 8), byte(len(cids))}
	for _, c := range cids {
		b := c.Bytes()
		r = append(append(r, byte(len(b))), b...)
	}
	return r, nil
}

// GetRequest encodes a GET request for c.
func GetRequest(c CID) []byte {
	b := c.Bytes()
	return append([]byte{Version, TypeGet, byte(len(b))}, b...)
}
