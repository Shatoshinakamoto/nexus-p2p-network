package reach

// tlshello.go: reads the first handshake message of each direction of a TLS connection as it passes by (plan row
// SHP-N3, docs/features/reach-post-quantum.md).
//
// `p2preach serve`, `p2preach dial` and p2pegress carry another program's TLS through a relay. They have no connection
// state to ask, but TLS 1.3 sends both hello messages in the clear: the client's names the groups it offers, the
// server's names the one group that was picked. helloScan reads just that.
//
// Inputs / trust boundaries: every byte is untrusted (a local program, a relay, a device on the other side).
// Outputs: helloInfo, a few numbers. No text, certificate or address is kept (CWE-532).
//
// Security controls:
//   - CWE-20, CWE-125: every length is checked against what is left before it is used; a record or message of any other
//     shape ends the scan as "not a TLS hello". Go's bounds checks are the second line, never the first.
//   - CWE-400, CWE-770: at most maxHelloMsg bytes of one message and one record are ever kept, and scanning stops at
//     the first decision; the work is linear in the bytes read.
//   - CWE-444 (two readers of the same bytes disagree): the shapes TLS allows but nobody needs here (an empty handshake
//     record, a repeated extension, a hello retry that names no group) are refused, not interpreted.
//
// Dependencies: Go standard library only. RFC 8446 sections 4.1, 4.2 and 5.1 define the format.

import (
	"crypto/tls"
	"encoding/binary"
	"slices"
)

const (
	recordAlert      = 21
	recordHandshake  = 22
	maxRecordBody    = 1 << 14  // RFC 8446 section 5.1: 2^14 bytes for a plaintext record
	maxHelloMsg      = 16 << 10 // one hello message; a client hello with ML-KEM shares is under 4 KiB
	extGroups        = 10       // supported_groups
	extEarlyData     = 42       // early_data
	extVersions      = 43       // supported_versions
	extKeyShare      = 51       // key_share
	noCommonVersion  = 70       // alert protocol_version
	insufficientSec  = 71       // alert insufficient_security
	helloClientHello = 1
	helloServerHello = 2
)

// alertInsufficientSecurity is the TLS record a server sends instead of its hello when it "requires parameters more
// secure than those supported by the client" (RFC 8446 section 6.2): fatal, insufficient_security. Every TLS client
// understands it, also one that has never heard of this program. watchconn.go sends the same record to the serving end
// when the dialing end refuses.
var alertInsufficientSecurity = []byte{recordAlert, 3, 3, 0, 2, 2, insufficientSec}

// helloRetryRandom marks a server hello as a HelloRetryRequest (RFC 8446 section 4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

type scanState int

const (
	scanMore  scanState = iota // needs more bytes
	scanHello                  // the hello was read: see info
	scanAlert                  // an alert came instead of the hello: see info.alert
	scanBad                    // these bytes are not a TLS hello
)

// helloInfo is what one hello says about the key exchange.
type helloInfo struct {
	tls13     bool          // client: offers TLS 1.3; server: picked it
	groups    []tls.CurveID // client: the groups it offers; server: the one group it picked
	earlyData bool          // client: sends data before the server answered
	alert     byte          // scanAlert: the alert's number
}

// helloScan reads one direction. The zero value reads a client's hello; server makes it read a server's.
type helloScan struct {
	server bool
	state  scanState
	info   helloInfo
	rec    []byte // the record being collected, with its 5-byte header
	msg    []byte // the handshake message being collected, with its 4-byte header
}

// feed takes the next bytes of the direction and returns those that follow the hello or the alert that settled the scan
// (nothing while it still waits, and nothing after bytes that are no hello).
func (s *helloScan) feed(p []byte) []byte {
	for len(p) > 0 && s.state == scanMore {
		if len(s.rec) < 5 {
			n := min(5-len(s.rec), len(p))
			s.rec = append(s.rec, p[:n]...)
			p = p[n:]
			if !s.headerOK() {
				s.end(scanBad)
				break
			}
			if len(s.rec) < 5 {
				break
			}
		}
		n := min(5+int(binary.BigEndian.Uint16(s.rec[3:5]))-len(s.rec), len(p))
		s.rec = append(s.rec, p[:n]...)
		p = p[n:]
		if len(s.rec) == 5+int(binary.BigEndian.Uint16(s.rec[3:5])) {
			s.record(s.rec[0], s.rec[5:])
			s.rec = s.rec[:0]
		}
	}
	if s.state == scanBad {
		return nil
	}
	return p
}

// end settles the scan and lets go of the collected bytes.
func (s *helloScan) end(st scanState) { s.state, s.rec, s.msg = st, nil, nil }

// headerOK checks as much of the record header as is there, so plain text is recognised at its first byte.
func (s *helloScan) headerOK() bool {
	h := s.rec
	if h[0] != recordHandshake && h[0] != recordAlert {
		return false
	}
	if len(h) > 1 && h[1] != 3 { // every TLS version writes 3 here
		return false
	}
	if len(h) == 5 {
		n := int(binary.BigEndian.Uint16(h[3:5]))
		return n > 0 && n <= maxRecordBody
	}
	return true
}

// record handles one complete record.
func (s *helloScan) record(typ byte, body []byte) {
	if typ == recordAlert {
		if len(body) != 2 || len(s.msg) > 0 {
			s.end(scanBad)
			return
		}
		s.info.alert = body[1]
		s.end(scanAlert)
		return
	}
	// A hello may be cut into several records (RFC 8446 section 5.1).
	if len(s.msg)+len(body) > maxHelloMsg+4 { // SECURITY: bounded memory (CWE-770)
		s.end(scanBad)
		return
	}
	s.msg = append(s.msg, body...)
	want := byte(helloClientHello)
	if s.server {
		want = helloServerHello
	}
	if s.msg[0] != want {
		s.end(scanBad)
		return
	}
	if len(s.msg) < 4 {
		return
	}
	n := int(s.msg[1])<<16 | int(s.msg[2])<<8 | int(s.msg[3])
	if n > maxHelloMsg {
		s.end(scanBad)
		return
	}
	if len(s.msg) < 4+n {
		return
	}
	info, ok := parseHello(s.msg[4:4+n], s.server)
	if !ok {
		s.end(scanBad)
		return
	}
	s.info = info
	s.end(scanHello)
}

// cursor reads big-endian fields with a bounds check on each; ok turns false at the first short read and stays so.
type cursor struct {
	b  []byte
	ok bool
}

func (c *cursor) take(n int) []byte {
	if !c.ok || n > len(c.b) { // SECURITY: never past the end (CWE-125)
		// SECURITY: a short read also drops what is left, so a loop over the cursor always ends. A list of odd length
		// from the network must not keep one running (CWE-835, CWE-770; TestHelloScanHostileInput).
		c.b, c.ok = nil, false
		return nil
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v
}

func (c *cursor) u8() int {
	if v := c.take(1); c.ok {
		return int(v[0])
	}
	return 0
}

func (c *cursor) u16() int {
	if v := c.take(2); c.ok {
		return int(binary.BigEndian.Uint16(v))
	}
	return 0
}

// group reads a key exchange group. It stays a 16-bit number on the way, so nothing can be cut off (CWE-681).
func (c *cursor) group() tls.CurveID {
	if v := c.take(2); c.ok {
		return tls.CurveID(binary.BigEndian.Uint16(v))
	}
	return 0
}

// parseHello reads the body of a client hello or a server hello.
func parseHello(b []byte, server bool) (helloInfo, bool) {
	var info helloInfo
	c := &cursor{b: b, ok: true}
	c.take(2) // legacy_version: TLS 1.3 is named in supported_versions only
	random := c.take(32)
	id := c.u8() // legacy_session_id (or its echo)
	if id > 32 {
		return info, false
	}
	c.take(id)
	if server {
		c.take(3) // cipher suite, compression
	} else {
		c.take(c.u16()) // cipher suites
		c.take(c.u8())  // compression methods
	}
	if !c.ok {
		return info, false
	}
	if len(c.b) == 0 {
		return info, true // no extensions: TLS 1.2 or older
	}
	ext := &cursor{b: c.take(c.u16()), ok: true}
	if !c.ok || len(c.b) != 0 {
		return info, false
	}
	retry := server && slices.Equal(random, helloRetryRandom)
	var seen []int
	for len(ext.b) > 0 {
		typ := ext.u16()
		body := ext.take(ext.u16())
		if !ext.ok || slices.Contains(seen, typ) { // SECURITY: a repeated extension could be read two ways (CWE-444)
			return info, false
		}
		if len(seen) >= 64 { // SECURITY: the check above stays cheap (CWE-407); real hellos have about 20
			return info, false
		}
		seen = append(seen, typ)
		if !info.extension(typ, &cursor{b: body, ok: true}, server, retry) {
			return info, false
		}
	}
	if retry && len(info.groups) != 1 {
		return info, false
	}
	return info, true
}

// extension reads one extension; the ones that say nothing about the key exchange are skipped.
func (h *helloInfo) extension(typ int, c *cursor, server, retry bool) bool {
	switch typ {
	case extVersions:
		if server {
			h.tls13 = c.u16() == tls.VersionTLS13
			return c.ok && len(c.b) == 0
		}
		list := &cursor{b: c.take(c.u8()), ok: true}
		if !c.ok || len(c.b) != 0 {
			return false
		}
		for len(list.b) > 0 {
			if list.u16() == tls.VersionTLS13 {
				h.tls13 = true
			}
		}
		return list.ok
	case extGroups:
		if server {
			return true // a TLS 1.2 server may send it; it says nothing about the pick
		}
		list := &cursor{b: c.take(c.u16()), ok: true}
		if !c.ok || len(c.b) != 0 {
			return false
		}
		for len(list.b) > 0 {
			h.groups = append(h.groups, list.group())
		}
		return list.ok
	case extKeyShare:
		if !server {
			return true // the client's shares are for groups it already listed
		}
		h.groups = []tls.CurveID{c.group()}
		if !retry {
			c.take(c.u16()) // the server's share
		}
		return c.ok && len(c.b) == 0
	case extEarlyData:
		h.earlyData = true
	}
	return true
}

// offersHybrid reports whether a client hello can lead to a TLS 1.3 session with the hybrid of sessionGroups or one of
// the other hybrids Go knows.
func (h helloInfo) offersHybrid() bool {
	return h.tls13 && slices.ContainsFunc(h.groups, func(g tls.CurveID) bool {
		return keyExchangeWord(tls.VersionTLS13, g) == KeyExchangeHybrid
	})
}

// word names the key exchange a server hello picked.
func (h helloInfo) word() string {
	if !h.tls13 {
		return KeyExchangeClassical // TLS 1.2 and older have no post-quantum group
	}
	if len(h.groups) != 1 {
		return KeyExchangeUnknown // resumption without a key exchange: nothing to name
	}
	return keyExchangeWord(tls.VersionTLS13, h.groups[0])
}
