// Package dht — node.go
//
// Purpose: Mainline DHT (BEP-5) node identity and the "compact" wire forms for
// node and peer contact information. A NodeID is a 160-bit identifier; routing
// is by XOR distance (Kademlia). get_peers/find_node responses pack contacts in
// a fixed compact layout, which is parsed here from untrusted bytes.
//
// Trust boundary: ParseCompactNodes / ParseCompactPeers take bytes that arrived
// in a KRPC response from an unauthenticated peer; they are strictly length-
// checked and bounded.
//
// Security controls:
//   - Fixed-width, exact-multiple length validation before indexing
//     (CWE-129/CWE-20): a compact nodes blob must be an exact multiple of 26
//     bytes (20 id + 4 IPv4 + 2 port), a peers entry exactly 6 bytes; any other
//     length fails closed rather than reading past the end.
//   - A hard cap on how many contacts one message may carry (CWE-400/CWE-770).
//   - A discovered contact is a HINT only: this module does not trust or dial it;
//     identity/authority still rests on the signed-advert path elsewhere
//     (CWE-345). Parsing never resolves DNS or opens a socket.
//
// Dependencies: Go standard library only (crypto/rand, encoding/binary,
// encoding/hex, errors, net).
package dht

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
)

const (
	// NodeIDLen is the Kademlia identifier length in bytes (160 bits), BEP-5.
	NodeIDLen = 20
	// compactNodeLen is one compact node info entry: 20-byte id + 4-byte IPv4 +
	// 2-byte big-endian port.
	compactNodeLen = NodeIDLen + 4 + 2 // 26
	// compactPeerLen is one compact peer info entry: 4-byte IPv4 + 2-byte port.
	compactPeerLen = 4 + 2 // 6
	// MaxCompactContacts bounds how many contacts one message may carry
	// (CWE-400/CWE-770). BEP-5 find_node returns up to K (8); responses in the
	// wild carry a handful. 256 is a generous ceiling.
	MaxCompactContacts = 256
)

// ErrNodeInfo is returned for malformed identity or compact contact bytes. It
// carries no attacker-controlled data (CWE-209).
var ErrNodeInfo = errors.New("dht: malformed node or contact information")

// NodeID is a 160-bit Kademlia identifier.
type NodeID [NodeIDLen]byte

// NewRandomNodeID returns a cryptographically random NodeID.
//
// Security: uses crypto/rand (CWE-330 — never math/rand for an identifier a peer
// could try to predict or grind toward). Panics only if the OS CSPRNG fails,
// which is unrecoverable and must not yield a weak id silently.
func NewRandomNodeID() (NodeID, error) {
	var id NodeID
	if _, err := rand.Read(id[:]); err != nil {
		return NodeID{}, err
	}
	return id, nil
}

// NodeIDFromBytes validates and copies a 20-byte id (CWE-129: exact length).
func NodeIDFromBytes(b []byte) (NodeID, error) {
	var id NodeID
	if len(b) != NodeIDLen {
		return id, ErrNodeInfo
	}
	copy(id[:], b)
	return id, nil
}

// Hex returns the lowercase hex form of the id (for logs/tests; no secret).
func (id NodeID) Hex() string { return hex.EncodeToString(id[:]) }

// Xor returns the bitwise XOR of two ids, the raw Kademlia distance metric.
func (id NodeID) Xor(other NodeID) NodeID {
	var out NodeID
	for i := 0; i < NodeIDLen; i++ {
		out[i] = id[i] ^ other[i]
	}
	return out
}

// Closer reports whether a is strictly closer than b to target under XOR
// distance (big-endian unsigned compare of the XOR results).
func (target NodeID) Closer(a, b NodeID) bool {
	da := target.Xor(a)
	db := target.Xor(b)
	for i := 0; i < NodeIDLen; i++ {
		if da[i] != db[i] {
			return da[i] < db[i]
		}
	}
	return false // equal distance => not strictly closer
}

// bucketIndex returns the index of the most-significant differing bit between id
// and other (0..159), i.e. the shared-prefix length. Returns NodeIDLen*8 (160)
// when the ids are equal. Used to place a contact in a k-bucket.
func (id NodeID) bucketIndex(other NodeID) int {
	for i := 0; i < NodeIDLen; i++ {
		x := id[i] ^ other[i]
		if x == 0 {
			continue
		}
		// Leading-zero count within this byte gives the bit position.
		for bit := 0; bit < 8; bit++ {
			if x&(0x80>>uint(bit)) != 0 {
				return i*8 + bit
			}
		}
	}
	return NodeIDLen * 8
}

// Contact is a discovered node: its id and UDP address. A Contact is a HINT; it
// is not trusted or dialed by this module (CWE-345).
type Contact struct {
	ID   NodeID
	IP   net.IP // 4-byte IPv4
	Port uint16
}

// ParseCompactNodes parses a BEP-5 "nodes" value: zero or more 26-byte entries.
//
// Security: the blob length must be an exact multiple of compactNodeLen
// (CWE-20/CWE-129) and the contact count is capped (CWE-400/CWE-770). An IPv4
// and port are read with fixed-width big-endian decoding — no index is derived
// from the data itself.
func ParseCompactNodes(b []byte) ([]Contact, error) {
	if len(b)%compactNodeLen != 0 {
		return nil, ErrNodeInfo
	}
	n := len(b) / compactNodeLen
	if n > MaxCompactContacts {
		return nil, ErrNodeInfo
	}
	out := make([]Contact, 0, n)
	for i := 0; i < n; i++ {
		off := i * compactNodeLen
		var c Contact
		copy(c.ID[:], b[off:off+NodeIDLen])
		ip := make(net.IP, 4)
		copy(ip, b[off+NodeIDLen:off+NodeIDLen+4])
		c.IP = ip
		c.Port = binary.BigEndian.Uint16(b[off+NodeIDLen+4 : off+compactNodeLen])
		out = append(out, c)
	}
	return out, nil
}

// EncodeCompactNodes serialises contacts into the BEP-5 compact nodes form. Only
// IPv4 contacts are emitted (BEP-5 "nodes" is IPv4; "nodes6" is a separate key,
// out of scope here). A non-IPv4 address is an error (fail-closed).
func EncodeCompactNodes(cs []Contact) ([]byte, error) {
	if len(cs) > MaxCompactContacts {
		return nil, ErrNodeInfo
	}
	out := make([]byte, 0, len(cs)*compactNodeLen)
	for _, c := range cs {
		ip4 := c.IP.To4()
		if ip4 == nil {
			return nil, ErrNodeInfo
		}
		out = append(out, c.ID[:]...)
		out = append(out, ip4...)
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], c.Port)
		out = append(out, p[:]...)
	}
	return out, nil
}

// PeerAddr is a discovered peer's transport address (no node id; "values" in a
// get_peers response are compact peer info).
type PeerAddr struct {
	IP   net.IP
	Port uint16
}

// ParseCompactPeers parses a list of 6-byte compact peer entries (one per
// bencoded string in a get_peers "values" list).
//
// Security: each entry must be exactly compactPeerLen (CWE-20/CWE-129); the
// total is capped (CWE-400/CWE-770).
func ParseCompactPeers(entries [][]byte) ([]PeerAddr, error) {
	if len(entries) > MaxCompactContacts {
		return nil, ErrNodeInfo
	}
	out := make([]PeerAddr, 0, len(entries))
	for _, e := range entries {
		if len(e) != compactPeerLen {
			return nil, ErrNodeInfo
		}
		ip := make(net.IP, 4)
		copy(ip, e[0:4])
		out = append(out, PeerAddr{IP: ip, Port: binary.BigEndian.Uint16(e[4:6])})
	}
	return out, nil
}
