package peerhost

// seal.go -- encryption of private files on the owner's computer, and every key the owner's one secret stands for.
//
// Purpose: a provider stores blocks it cannot read, change or cut short without the owner noticing. One 32-byte secret is
// all a person has to back up: the device key, the key of every site and the key of the file list are derived from it.
//
// Inputs / trust boundaries: plain files of the owner (trusted), sealed blocks from providers (UNTRUSTED).
// Outputs: sealed blocks; plain text only after its authentication tag was right.
//
// Security controls: AES-256-GCM from the standard library (NIST SP 800-38D, SC-13, SC-28; CWE-311, CWE-327); one random key
// per file, so the counter nonce never repeats under a key (CWE-323); the nonce carries the block's place and a mark on
// the last block, so blocks cannot be swapped, left out or cut off (CWE-354); HKDF-SHA256 (RFC 5869) with a named purpose
// per derived key (CWE-1240 avoided, no home-made derivation).
//
// Dependencies: Go standard library (crypto/aes, crypto/cipher, crypto/hkdf) and sharestore.

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	sealAAD   = "NEXUS-SEALED-FILE-v1\x00"
	tagSize   = 16
	sealPlain = ListChunk - tagSize // plain bytes per sealed block: the sealed block is exactly 1 MiB
	saltSize  = 32
)

// Secret is the one value an owner must keep. It is never printed, logged or sent.
type Secret [32]byte

// derive returns 32 bytes for one named purpose.
func (s Secret) derive(salt []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, s[:], salt, "nexus-peerhost-v1/"+purpose, 32)
	if err != nil { // only for a hash that is not approved or a length beyond the limit: neither can happen here
		panic("peerhost: key derivation failed")
	}
	return k
}

// Device is the key this owner's computers show to providers.
func (s Secret) Device() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.derive(nil, "device"))
}

// Site is the signing key of the site with this local name. Vault is the one of the private file list.
func (s Secret) Site(name string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.derive(nil, "site/"+name))
}

// Vault is the signing key of the owner's private file list.
func (s Secret) Vault() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(s.derive(nil, "vault")) }

// Bucket is the signing key of the file list of one bucket (bucket.go).
func (s Secret) Bucket(id string) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(s.derive(nil, "bucket/"+id))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("bad_key")
	}
	return cipher.NewGCM(b)
}

// blockNonce is the place of a block and whether it is the last one. A key is used for one file only, so no nonce repeats.
func blockNonce(i uint64, last bool) []byte {
	n := make([]byte, 12)
	if last {
		n[0] = 1
	}
	binary.BigEndian.PutUint64(n[4:], i)
	return n
}

// sealing is a file on its way to sealed blocks. It can be written down between two blocks and taken up again later.
type sealing struct {
	Key    []byte
	Blocks []sharestore.CID
	Size   int64 // plain bytes sealed so far
	Done   bool
}

// newSealing starts a file with a new random key.
func newSealing() (*sealing, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, errors.New("random_failed") // SECURITY: fail closed (CWE-338)
	}
	return &sealing{Key: key}, nil
}

// errCutOff means that the input ended before the file did. All full blocks before that point were kept.
var errCutOff = errors.New("the data ended too early")

var errRead = errors.New("read_failed")

// feed seals r and gives every plain part and its sealed block to put. length is the size of the whole file, or -1 when
// the end of r is the end of the file.
//
// SECURITY: a block is sealed only after all its plain bytes arrived, and only once, so no key and nonce pair ever covers
// two different texts (CWE-323). After any error but errCutOff the caller must throw the sealing away.
func (s *sealing) feed(r io.Reader, length int64, put func(c sharestore.CID, sealed, plain []byte) error) error {
	g, err := newGCM(s.Key)
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(r, 64<<10)
	buf := make([]byte, sealPlain)
	for !s.Done {
		want := int64(sealPlain)
		if length >= 0 {
			want = min(want, length-s.Size)
		}
		n, rerr := io.ReadFull(br, buf[:want])
		last := length >= 0 && s.Size+want == length
		switch {
		case length >= 0 && rerr != nil:
			return errCutOff
		case rerr == io.EOF || rerr == io.ErrUnexpectedEOF:
			last = true
		case rerr != nil:
			return errRead
		case length < 0: // a full block: look one byte ahead to know whether it is the last one
			if _, perr := br.Peek(1); perr == io.EOF {
				last = true
			} else if perr != nil {
				return errRead
			}
		}
		if len(s.Blocks) >= maxVaultBlocks {
			return errors.New("file_too_big")
		}
		sealed := g.Seal(nil, blockNonce(uint64(len(s.Blocks)), last), buf[:n], []byte(sealAAD))
		c := sharestore.CIDOf(sharestore.CodecRaw, sealed)
		if err := put(c, sealed, buf[:n]); err != nil {
			return err
		}
		s.Blocks, s.Size, s.Done = append(s.Blocks, c), s.Size+int64(n), last
	}
	return nil
}

// sealTo encrypts all of r under a new random key and gives every sealed block to put.
//
// Returns the key, the blocks in order and the plain size. An empty file is one block that holds only a tag.
func sealTo(r io.Reader, put func(sharestore.CID, []byte) error) (key []byte, blocks []sharestore.CID, size int64, err error) {
	s, err := newSealing()
	if err != nil {
		return nil, nil, 0, err
	}
	err = s.feed(r, -1, func(c sharestore.CID, sealed, _ []byte) error { return put(c, sealed) })
	return s.Key, s.Blocks, s.Size, err
}

// openBlock decrypts block i of n.
func openBlock(g cipher.AEAD, i, n int, sealed []byte) ([]byte, error) {
	if i < 0 || i >= n {
		return nil, errors.New("sealed_block_changed")
	}
	plain, err := g.Open(nil, blockNonce(uint64(i), i == n-1), sealed, []byte(sealAAD))
	if err != nil {
		return nil, errors.New("sealed_block_changed")
	}
	return plain, nil
}

// openTo decrypts blocks in order into w. get returns a block that already matched its hash.
//
// Errors: bad_key, sealed_block_changed (wrong key, place or content), errors of get and w.
func openTo(w io.Writer, key []byte, blocks []sharestore.CID, get func(sharestore.CID) ([]byte, error)) error {
	g, err := newGCM(key)
	if err != nil {
		return err
	}
	for i, c := range blocks {
		b, err := get(c)
		if err != nil {
			return err
		}
		// SECURITY: nothing is written before its tag was checked (CWE-354).
		plain, err := openBlock(g, i, len(blocks), b)
		if err != nil {
			return err
		}
		if _, err := w.Write(plain); err != nil {
			return errors.New("write_failed")
		}
	}
	return nil
}

// sealList encrypts the owner's file list: a random salt, then one sealed message under a key made from it.
func (s Secret) sealList(plain []byte) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, errors.New("random_failed")
	}
	g, err := newGCM(s.derive(salt, "list"))
	if err != nil {
		return nil, err
	}
	// SECURITY: a new salt makes a new key each time, so the fixed nonce is used once per key (CWE-323).
	return g.Seal(salt, blockNonce(0, true), plain, []byte(sealAAD)), nil
}

func (s Secret) openList(sealed []byte) ([]byte, error) {
	if len(sealed) < saltSize+tagSize {
		return nil, errors.New("sealed_list_changed")
	}
	g, err := newGCM(s.derive(sealed[:saltSize], "list"))
	if err != nil {
		return nil, err
	}
	plain, err := g.Open(nil, blockNonce(0, true), sealed[saltSize:], []byte(sealAAD))
	if err != nil {
		return nil, errors.New("sealed_list_changed")
	}
	return plain, nil
}
