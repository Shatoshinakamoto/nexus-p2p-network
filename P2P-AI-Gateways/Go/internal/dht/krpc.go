// Package dht — krpc.go
//
// Purpose: the KRPC message layer of the Mainline DHT (BEP-5): the four queries
// (ping, find_node, get_peers, announce_peer), their responses, and the error
// form, all carried as bencode dictionaries. This builds trusted outbound
// messages and parses untrusted inbound datagrams into a small typed struct.
//
// Trust boundary: ParseMessage runs on raw UDP payloads from unauthenticated
// peers. It delegates the byte-level parse to the bounded bencode decoder and
// then validates the KRPC shape strictly.
//
// Security controls:
//   - Strict shape validation (CWE-20): "y" must be exactly q/r/e; a query must
//     name a known method and carry an "a" dict with a valid 20-byte "id"; a
//     response must carry an "r" dict with a 20-byte "id". Unknown/typeless
//     messages fail closed.
//   - Transaction id length is bounded (CWE-400/CWE-770): a "t" field is required
//     and capped, so a peer cannot force large per-transaction state.
//   - All lengths/ids validated before use (CWE-129): a 20-byte id, a target /
//     info_hash of exactly 20 bytes, a port in range.
//   - Error messages built here carry no attacker bytes (CWE-209); parsing never
//     dials, resolves DNS, or trusts a contact (CWE-345/CWE-918).
//
// Dependencies: Go standard library only (errors). Uses this package's bencode
// and node helpers.
package dht

import "errors"

// KRPC query method names (BEP-5).
const (
	MethodPing         = "ping"
	MethodFindNode     = "find_node"
	MethodGetPeers     = "get_peers"
	MethodAnnouncePeer = "announce_peer"
)

// Message kinds ("y" field).
const (
	KindQuery    = "q"
	KindResponse = "r"
	KindError    = "e"
)

// maxTxnLen bounds a transaction id ("t"). Real ids are 2 bytes; 32 is generous
// and bounds per-transaction state a peer can request (CWE-400).
const maxTxnLen = 32

// ErrKRPC is returned for any malformed or out-of-shape KRPC message. Generic
// message, no attacker bytes (CWE-209).
var ErrKRPC = errors.New("krpc: malformed or out-of-shape message")

// Message is a parsed/buildable KRPC message. Only the fields relevant to the
// message's kind are populated.
type Message struct {
	Txn    []byte // "t" transaction id
	Kind   string // "y": q | r | e
	Method string // "q": query method (queries only)
	// Query arguments / response values, already validated where typed:
	SenderID  NodeID   // "id" in "a" (query) or "r" (response)
	Target    NodeID   // find_node "target"
	InfoHash  NodeID   // get_peers / announce_peer "info_hash"
	Port      int      // announce_peer "port"
	Token     []byte   // get_peers response / announce_peer "token"
	Nodes     []byte   // find_node / get_peers response "nodes" (compact, raw)
	Values    [][]byte // get_peers response "values" (compact peer strings)
	ErrorCode int      // error "e"[0]
	ErrorMsg  string   // error "e"[1]
}

// ParseMessage decodes and validates one KRPC datagram.
//
// Security: the bencode decode is already size/depth/element-bounded; here we
// enforce the KRPC shape and every id/length (CWE-20/CWE-129). Any deviation
// fails closed with ErrKRPC.
func ParseMessage(buf []byte) (*Message, error) {
	v, err := Decode(buf)
	if err != nil {
		return nil, err
	}
	top, ok := v.(map[string]any)
	if !ok {
		return nil, ErrKRPC
	}
	m := &Message{}

	txn, ok := bytesField(top, "t")
	if !ok || len(txn) == 0 || len(txn) > maxTxnLen {
		return nil, ErrKRPC
	}
	m.Txn = txn

	y, ok := bytesField(top, "y")
	if !ok {
		return nil, ErrKRPC
	}
	switch string(y) {
	case KindQuery:
		return parseQuery(top, m)
	case KindResponse:
		return parseResponse(top, m)
	case KindError:
		return parseError(top, m)
	default:
		return nil, ErrKRPC
	}
}

func parseQuery(top map[string]any, m *Message) (*Message, error) {
	m.Kind = KindQuery
	q, ok := bytesField(top, "q")
	if !ok {
		return nil, ErrKRPC
	}
	m.Method = string(q)
	a, ok := top["a"].(map[string]any)
	if !ok {
		return nil, ErrKRPC
	}
	id, err := idField(a, "id")
	if err != nil {
		return nil, err
	}
	m.SenderID = id
	switch m.Method {
	case MethodPing:
		// id only.
	case MethodFindNode:
		t, err := idField(a, "target")
		if err != nil {
			return nil, err
		}
		m.Target = t
	case MethodGetPeers:
		ih, err := idField(a, "info_hash")
		if err != nil {
			return nil, err
		}
		m.InfoHash = ih
	case MethodAnnouncePeer:
		ih, err := idField(a, "info_hash")
		if err != nil {
			return nil, err
		}
		m.InfoHash = ih
		port, ok := intField(a, "port")
		if !ok || port < 0 || port > 65535 {
			return nil, ErrKRPC
		}
		m.Port = port
		tok, ok := bytesField(a, "token")
		if !ok || len(tok) == 0 || len(tok) > 64 {
			return nil, ErrKRPC
		}
		m.Token = tok
	default:
		return nil, ErrKRPC // unknown query method: fail closed
	}
	return m, nil
}

func parseResponse(top map[string]any, m *Message) (*Message, error) {
	m.Kind = KindResponse
	r, ok := top["r"].(map[string]any)
	if !ok {
		return nil, ErrKRPC
	}
	id, err := idField(r, "id")
	if err != nil {
		return nil, err
	}
	m.SenderID = id
	// Optional fields, validated if present.
	if nodes, ok := bytesField(r, "nodes"); ok {
		if len(nodes)%compactNodeLen != 0 || len(nodes) > compactNodeLen*MaxCompactContacts {
			return nil, ErrKRPC
		}
		m.Nodes = nodes
	}
	if tok, ok := bytesField(r, "token"); ok {
		if len(tok) > 64 {
			return nil, ErrKRPC
		}
		m.Token = tok
	}
	if vals, ok := r["values"].([]any); ok {
		if len(vals) > MaxCompactContacts {
			return nil, ErrKRPC
		}
		out := make([][]byte, 0, len(vals))
		for _, e := range vals {
			b, ok := e.([]byte)
			if !ok || len(b) != compactPeerLen {
				return nil, ErrKRPC
			}
			out = append(out, b)
		}
		m.Values = out
	}
	return m, nil
}

func parseError(top map[string]any, m *Message) (*Message, error) {
	m.Kind = KindError
	e, ok := top["e"].([]any)
	if !ok || len(e) != 2 {
		return nil, ErrKRPC
	}
	code, ok := e[0].(int64)
	if !ok {
		return nil, ErrKRPC
	}
	msg, ok := e[1].([]byte)
	if !ok || len(msg) > 256 {
		return nil, ErrKRPC
	}
	m.ErrorCode = int(code)
	m.ErrorMsg = string(msg)
	return m, nil
}

// ---- builders (trusted, code-built outbound messages) ----

// BuildPingQuery builds a ping query from self with the given transaction id.
func BuildPingQuery(txn []byte, self NodeID) ([]byte, error) {
	return buildQuery(txn, MethodPing, map[string]any{"id": self[:]})
}

// BuildFindNodeQuery builds a find_node query for target.
func BuildFindNodeQuery(txn []byte, self, target NodeID) ([]byte, error) {
	return buildQuery(txn, MethodFindNode, map[string]any{"id": self[:], "target": target[:]})
}

// BuildGetPeersQuery builds a get_peers query for infoHash.
func BuildGetPeersQuery(txn []byte, self, infoHash NodeID) ([]byte, error) {
	return buildQuery(txn, MethodGetPeers, map[string]any{"id": self[:], "info_hash": infoHash[:]})
}

// BuildFindNodeResponse builds a find_node/get_peers-style response carrying the
// compact nodes blob (caller supplies it from the routing table).
func BuildFindNodeResponse(txn []byte, self NodeID, compactNodes []byte) ([]byte, error) {
	if len(compactNodes)%compactNodeLen != 0 {
		return nil, ErrKRPC
	}
	return Encode(map[string]any{
		"t": txn,
		"y": KindResponse,
		"r": map[string]any{"id": self[:], "nodes": compactNodes},
	})
}

// BuildErrorMessage builds an error message. msg is trusted (code-built) text.
func BuildErrorMessage(txn []byte, code int, msg string) ([]byte, error) {
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return Encode(map[string]any{
		"t": txn,
		"y": KindError,
		"e": []any{int64(code), msg},
	})
}

func buildQuery(txn []byte, method string, args map[string]any) ([]byte, error) {
	if len(txn) == 0 || len(txn) > maxTxnLen {
		return nil, ErrKRPC
	}
	return Encode(map[string]any{
		"t": txn,
		"y": KindQuery,
		"q": method,
		"a": args,
	})
}

// ---- field helpers ----

// bytesField returns a []byte-valued field (bencoded strings decode to []byte).
func bytesField(m map[string]any, key string) ([]byte, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok
}

// intField returns an int64-valued field as an int.
func intField(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	if !ok {
		return 0, false
	}
	return int(n), true
}

// idField returns a field validated as exactly a 20-byte NodeID (CWE-129).
func idField(m map[string]any, key string) (NodeID, error) {
	b, ok := bytesField(m, key)
	if !ok {
		return NodeID{}, ErrKRPC
	}
	return NodeIDFromBytes(b)
}
