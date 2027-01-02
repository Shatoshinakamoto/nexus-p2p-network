// Package backupcrypt seals and opens a P2P-AI backup directory (made by scripts/backup.py)
// as one AES-256-GCM encrypted file. Opt-in: unsealed backups keep working unchanged
// (docs/features/backup-encryption.md).
//
// Format "P2PB1" (all integers big endian):
//
//	header : magic "P2PB1\n" | keyID len (1 byte) | keyID | chunk size (4 bytes)
//	chunks : repeated  nonce (12 bytes, crypto/rand, fresh per chunk) | ct len (4 bytes) | ciphertext+tag
//
// The plaintext stream is a tar of the flat backup directory, cut in chunks of ChunkSize.
//
// SECURITY controls:
//   - AES-256-GCM from the Go standard library, 32-byte key, random 96-bit nonce per chunk
//     from crypto/rand (NIST SP 800-38D, SC-13, SC-28; CWE-327, CWE-329).
//   - The header is authenticated: every chunk's AAD is header | chunk index (8 bytes) |
//     final flag (1 byte), so changing the key id or chunk size, reordering, dropping or
//     truncating chunks, or appending chunks makes opening fail (CWE-345, NIST SI-7).
//   - The key is read from a 0600 file or an environment variable by the CLI, never logged,
//     never in errors. Wrong key and tampering give one generic error (no oracle, CWE-209).
//   - Extraction accepts only flat, regular files whose names match the backup allow-list,
//     under size and count caps, into a new directory (CWE-22, CWE-59, CWE-400).
//
// Dependencies: Go standard library only (crypto/aes, crypto/cipher, crypto/rand, archive/tar).
package backupcrypt

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

const (
	magic        = "P2PB1\n"
	KeySize      = 32
	ChunkSize    = 1 << 20
	maxChunkSize = 16 << 20
	maxFiles     = 256
	// MaxTotal bounds the plaintext of one sealed backup (CWE-400).
	MaxTotal = 256 << 30
)

// ErrOpen is the only error for a wrong key, a tampered file or a malformed file.
var ErrOpen = errors.New("backupcrypt: cannot open (wrong key, damaged or not a sealed backup)")

var (
	keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$`)
)

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("backupcrypt: key must be %d bytes", KeySize)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func header(keyID string, chunk uint32) []byte {
	h := append([]byte(magic), byte(len(keyID)))
	h = append(h, keyID...)
	return binary.BigEndian.AppendUint32(h, chunk)
}

func appendAAD(dst, h []byte, idx uint64, final bool) []byte {
	a := append(dst[:0], h...)
	a = binary.BigEndian.AppendUint64(a, idx)
	if final {
		return append(a, 1)
	}
	return append(a, 0)
}

// chunkWriter encrypts what is written to it in ChunkSize pieces.
type chunkWriter struct {
	w        io.Writer
	g        cipher.AEAD
	h        []byte
	buf      []byte
	aadBuf   []byte
	nonceBuf []byte
	frameBuf []byte
	idx      uint64
	size     int
}

func (c *chunkWriter) emit(final bool) error {
	nonceSize := c.g.NonceSize()
	if len(c.nonceBuf) != nonceSize {
		c.nonceBuf = make([]byte, nonceSize)
	}
	if _, err := rand.Read(c.nonceBuf); err != nil { // SECURITY: CSPRNG nonce, fresh per chunk
		return err
	}
	c.aadBuf = appendAAD(c.aadBuf, c.h, c.idx, final)
	hdrLen := nonceSize + 4
	if cap(c.frameBuf) < hdrLen+len(c.buf)+c.g.Overhead() {
		c.frameBuf = make([]byte, hdrLen, hdrLen+c.size+c.g.Overhead())
	} else {
		c.frameBuf = c.frameBuf[:hdrLen]
	}
	copy(c.frameBuf[:nonceSize], c.nonceBuf)
	c.frameBuf = c.g.Seal(c.frameBuf[:hdrLen], c.nonceBuf, c.buf, c.aadBuf)
	ctLen := len(c.frameBuf) - hdrLen
	if ctLen < 0 || ctLen > math.MaxUint32 {
		return errors.New("backupcrypt: chunk ciphertext exceeds uint32")
	}
	binary.BigEndian.PutUint32(c.frameBuf[nonceSize:hdrLen], uint32(ctLen))
	if _, err := c.w.Write(c.frameBuf); err != nil {
		return err
	}
	c.idx++
	c.buf = c.buf[:0]
	return nil
}

func (c *chunkWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		room := c.size - len(c.buf)
		if room > len(p) {
			room = len(p)
		}
		c.buf = append(c.buf, p[:room]...)
		p = p[room:]
		// A full buffer is only flushed when more data follows, so the last chunk is the final one.
		if len(c.buf) == c.size && len(p) > 0 {
			if err := c.emit(false); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

// Seal writes the encrypted form of the flat directory dir to w.
// key must be 32 bytes; keyID is a label of 1-64 [A-Za-z0-9._-] stored in the clear.
func Seal(w io.Writer, dir string, key []byte, keyID string) error {
	g, err := newGCM(key)
	if err != nil {
		return err
	}
	if !keyIDRe.MatchString(keyID) {
		return errors.New("backupcrypt: invalid key id")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range ents {
		// SECURITY: only regular files of allowed names are sealed (no links, no subdirectories).
		if !e.Type().IsRegular() || !nameRe.MatchString(e.Name()) {
			return fmt.Errorf("backupcrypt: %q is not a plain backup file", e.Name())
		}
		names = append(names, e.Name())
	}
	if len(names) == 0 || len(names) > maxFiles {
		return errors.New("backupcrypt: unexpected number of files")
	}
	sort.Strings(names)
	h := header(keyID, ChunkSize)
	if _, err := w.Write(h); err != nil {
		return err
	}
	cw := &chunkWriter{w: w, g: g, h: h, size: ChunkSize, buf: make([]byte, 0, ChunkSize)}
	tw := tar.NewWriter(cw)
	for _, n := range names {
		f, err := os.Open(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		st, err := f.Stat()
		if err == nil {
			err = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: st.Size(), Typeflag: tar.TypeReg})
		}
		if err == nil {
			_, err = io.Copy(tw, f)
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return cw.emit(true)
}

// chunkReader decrypts and authenticates chunks as they are read.
type chunkReader struct {
	r     io.Reader
	g     cipher.AEAD
	h     []byte
	chunk uint32
	idx   uint64
	buf   []byte
	done  bool
	total int64
}

func (c *chunkReader) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		if c.done {
			return 0, io.EOF
		}
		nonce := make([]byte, c.g.NonceSize())
		if _, err := io.ReadFull(c.r, nonce); err != nil {
			return 0, ErrOpen // truncated: the final chunk was never seen
		}
		var l [4]byte
		if _, err := io.ReadFull(c.r, l[:]); err != nil {
			return 0, ErrOpen
		}
		n := binary.BigEndian.Uint32(l[:])
		if n < uint32(c.g.Overhead()) || n > c.chunk+uint32(c.g.Overhead()) { // SECURITY: bound allocation
			return 0, ErrOpen
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(c.r, ct); err != nil {
			return 0, ErrOpen
		}
		// Peek one byte: if nothing follows, this must be the final chunk.
		var one [1]byte
		more, err := c.r.Read(one[:])
		final := more == 0
		if more > 0 {
			c.r = io.MultiReader(bytes.NewReader(one[:]), c.r)
		} else if err != nil && err != io.EOF {
			return 0, ErrOpen
		}
		pt, err := c.g.Open(ct[:0], nonce, ct, appendAAD(nil, c.h, c.idx, final))
		if err != nil {
			return 0, ErrOpen
		}
		c.idx++
		c.done = final
		c.total += int64(len(pt))
		if c.total > MaxTotal {
			return 0, ErrOpen
		}
		c.buf = pt
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// KeyID returns the key id in a sealed file's header without decrypting (for key lookup).
func KeyID(r io.Reader) (string, error) {
	_, id, _, err := readHeader(r)
	return id, err
}

func readHeader(r io.Reader) ([]byte, string, uint32, error) {
	m := make([]byte, len(magic)+1)
	if _, err := io.ReadFull(r, m); err != nil || string(m[:len(magic)]) != magic {
		return nil, "", 0, ErrOpen
	}
	id := make([]byte, m[len(magic)])
	var c [4]byte
	if _, err := io.ReadFull(r, id); err != nil {
		return nil, "", 0, ErrOpen
	}
	if _, err := io.ReadFull(r, c[:]); err != nil {
		return nil, "", 0, ErrOpen
	}
	chunk := binary.BigEndian.Uint32(c[:])
	if chunk == 0 || chunk > maxChunkSize || !keyIDRe.Match(id) {
		return nil, "", 0, ErrOpen
	}
	h := append(append([]byte(nil), m...), id...)
	return append(h, c[:]...), string(id), chunk, nil
}

// Open decrypts r with key and extracts the flat backup into the NEW directory dest (it must
// not exist; created 0700). On any failure dest is removed so a partial backup cannot be mistaken
// for a good one. Wrong key, tampering and malformed input all return ErrOpen.
func Open(r io.Reader, dest string, key []byte) (err error) {
	g, e := newGCM(key)
	if e != nil {
		return e
	}
	h, _, chunk, e := readHeader(r)
	if e != nil {
		return e
	}
	if e := os.Mkdir(dest, 0o700); e != nil { // SECURITY: fails if dest exists, never merges into old data
		return e
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dest)
		}
	}()
	cr := &chunkReader{r: r, g: g, h: h, chunk: chunk}
	tr := tar.NewReader(cr)
	seen := map[string]bool{}
	for {
		hd, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return ErrOpen
		}
		if hd.Typeflag != tar.TypeReg || !nameRe.MatchString(hd.Name) || seen[hd.Name] || len(seen) >= maxFiles || hd.Size < 0 {
			return ErrOpen
		}
		seen[hd.Name] = true
		f, e := os.OpenFile(filepath.Join(dest, hd.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if e != nil {
			return e
		}
		_, e = io.Copy(f, io.LimitReader(tr, hd.Size))
		if ce := f.Close(); e == nil {
			e = ce
		}
		if e != nil {
			if errors.Is(e, ErrOpen) {
				return ErrOpen
			}
			return e
		}
	}
	// Drain so the final-chunk check runs even when the tar ended early.
	if _, e := io.Copy(io.Discard, cr); e != nil {
		return ErrOpen
	}
	if !cr.done || len(seen) == 0 {
		return ErrOpen
	}
	return nil
}
