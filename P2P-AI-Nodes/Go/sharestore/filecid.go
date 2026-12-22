// File: P2P-AI-Nodes/Go/sharestore/filecid.go
// Purpose: the CID of a local file without storing it (NBS-46): what nexus-engine `nexus-share cid FILE` and
// `ipfs add --cid-version=1` print (Kubo defaults: 256 KiB chunks, raw leaves, balanced layout, 174 links per node).
// `p2pbench own` uses it to name the model a score belongs to, so a changed model file gets another id by itself.
//
// Input: a file chosen by the owner. Output: a CID. The file is streamed: a 70 GB model needs one chunk in memory plus
// 80 bytes per chunk (CWE-400). Equality with the Rust writer is pinned in filecid_test.go (NIST SI-7).
// Dependencies: Go standard library only.
package sharestore

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
)

const (
	fileChunk    = 262_144 // unixfs.rs CHUNK
	fileMaxLinks = 174     // unixfs.rs MAX_LINKS
)

// fileNode is one built node: its CID, the size of its subtree as stored, and the file bytes below it.
type fileNode struct {
	cid         CID
	tsize, size uint64
}

func putBytesField(out []byte, field uint64, data []byte) []byte {
	out = binary.AppendUvarint(out, field<<3|2)
	out = binary.AppendUvarint(out, uint64(len(data)))
	return append(out, data...)
}

func putVarintField(out []byte, field, v uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(out, field<<3), v)
}

// FileCID reads r to its end and returns its CID and length. Errors: `read_failed`, or ctx's error when it ends.
func FileCID(ctx context.Context, r io.Reader) (CID, int64, error) {
	var level []fileNode
	buf := make([]byte, fileChunk)
	total := int64(0)
	for {
		if err := ctx.Err(); err != nil { // a big model takes minutes; stop at once on shutdown
			return CID{}, 0, err
		}
		n, err := io.ReadFull(r, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return CID{}, 0, errors.New("read_failed")
		}
		// SECURITY: a reader must not report more than the buffer or a negative count; checked before the
		// conversions below so a length can never wrap (CWE-190, CWE-681).
		if n < 0 || n > fileChunk {
			return CID{}, 0, errors.New("read_failed")
		}
		if n > 0 || len(level) == 0 { // an empty file is one empty block
			size := uint64(n)
			level = append(level, fileNode{CIDOf(CodecRaw, buf[:n]), size, size})
			total += int64(n)
		}
		if n < fileChunk {
			break
		}
	}
	for len(level) > 1 { // group 174 at a time until one root is left
		var next []fileNode
		for len(level) > 0 {
			k := min(len(level), fileMaxLinks)
			next = append(next, joinNodes(level[:k]))
			level = level[k:]
		}
		level = next
	}
	return level[0].cid, total, nil
}

// joinNodes builds the dag-pb node over children: all links first, then the UnixFS file data, as Kubo writes it.
func joinNodes(children []fileNode) fileNode {
	var node []byte
	out := fileNode{}
	for _, c := range children {
		out.size += c.size
		out.tsize += c.tsize
		link := putBytesField(nil, 1, c.cid.Bytes())
		link = putBytesField(link, 2, nil) // Kubo writes the name even when it is empty
		link = putVarintField(link, 3, c.tsize)
		node = putBytesField(node, 2, link)
	}
	data := putVarintField(nil, 1, 2) // type: file
	data = putVarintField(data, 3, out.size)
	for _, c := range children {
		data = putVarintField(data, 4, c.size)
	}
	node = putBytesField(node, 1, data)
	out.cid = CIDOf(CodecDagPB, node)
	out.tsize += uint64(len(node))
	return out
}
