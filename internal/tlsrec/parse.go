// Package tlsrec parses the plaintext part of a TLS handshake (record layer,
// ClientHello, ServerHello, alerts). It is used by the recording conn that
// wraps every probe connection, and by the startup self-test.
package tlsrec

import (
	"encoding/binary"
	"errors"
)

// Record content types.
const (
	RecordChangeCipherSpec = 20
	RecordAlert            = 21
	RecordHandshake        = 22
	RecordApplicationData  = 23
)

// Handshake message types.
const (
	HandshakeClientHello = 1
	HandshakeServerHello = 2
)

// Extension types.
const (
	extServerName        = 0
	extSupportedGroups   = 10
	extALPN              = 16
	extSupportedVersions = 43
	extKeyShare          = 51
)

// HRRRandom is the ServerHello.random value that marks a HelloRetryRequest
// (RFC 8446 4.1.3): SHA-256("HelloRetryRequest").
var HRRRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var errShort = errors.New("tlsrec: truncated message")

// ClientHello is the subset of a ClientHello that kemscope inspects.
type ClientHello struct {
	LegacyVersion     uint16
	CipherSuites      []uint16
	ServerName        string
	SupportedGroups   []uint16
	KeyShareGroups    []uint16
	SupportedVersions []uint16
	ALPN              []string
}

// ServerHello is the subset of a ServerHello (or HelloRetryRequest) that
// kemscope inspects.
type ServerHello struct {
	LegacyVersion   uint16
	Random          [32]byte
	CipherSuite     uint16
	SelectedVersion uint16 // from supported_versions; 0 if absent (TLS <= 1.2)
	KeyShareGroup   uint16 // selected (or, for HRR, requested) group; 0 if absent
	IsHRR           bool
}

// Version returns the negotiated protocol version.
func (s *ServerHello) Version() uint16 {
	if s.SelectedVersion != 0 {
		return s.SelectedVersion
	}
	return s.LegacyVersion
}

type reader struct{ b []byte }

func (r *reader) u8() (uint8, error) {
	if len(r.b) < 1 {
		return 0, errShort
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, nil
}

func (r *reader) u16() (uint16, error) {
	if len(r.b) < 2 {
		return 0, errShort
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || len(r.b) < n {
		return nil, errShort
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, nil
}

func (r *reader) vec8() ([]byte, error) {
	n, err := r.u8()
	if err != nil {
		return nil, err
	}
	return r.bytes(int(n))
}

func (r *reader) vec16() ([]byte, error) {
	n, err := r.u16()
	if err != nil {
		return nil, err
	}
	return r.bytes(int(n))
}

func u16list(b []byte) ([]uint16, error) {
	if len(b)%2 != 0 {
		return nil, errors.New("tlsrec: odd-length uint16 list")
	}
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out, nil
}

// ParseClientHello parses a ClientHello handshake body (without the 4-byte
// handshake header).
func ParseClientHello(body []byte) (*ClientHello, error) {
	r := &reader{body}
	ch := &ClientHello{}
	var err error
	if ch.LegacyVersion, err = r.u16(); err != nil {
		return nil, err
	}
	if _, err = r.bytes(32); err != nil { // random
		return nil, err
	}
	if _, err = r.vec8(); err != nil { // session id
		return nil, err
	}
	suites, err := r.vec16()
	if err != nil {
		return nil, err
	}
	if ch.CipherSuites, err = u16list(suites); err != nil {
		return nil, err
	}
	if _, err = r.vec8(); err != nil { // compression methods
		return nil, err
	}
	if len(r.b) == 0 {
		return ch, nil // no extensions
	}
	exts, err := r.vec16()
	if err != nil {
		return nil, err
	}
	er := &reader{exts}
	for len(er.b) > 0 {
		typ, err := er.u16()
		if err != nil {
			return nil, err
		}
		data, err := er.vec16()
		if err != nil {
			return nil, err
		}
		d := &reader{data}
		switch typ {
		case extServerName:
			list, err := d.vec16()
			if err != nil {
				return nil, err
			}
			l := &reader{list}
			for len(l.b) > 0 {
				nt, err := l.u8()
				if err != nil {
					return nil, err
				}
				name, err := l.vec16()
				if err != nil {
					return nil, err
				}
				if nt == 0 {
					ch.ServerName = string(name)
				}
			}
		case extSupportedGroups:
			list, err := d.vec16()
			if err != nil {
				return nil, err
			}
			if ch.SupportedGroups, err = u16list(list); err != nil {
				return nil, err
			}
		case extSupportedVersions:
			list, err := d.vec8()
			if err != nil {
				return nil, err
			}
			if ch.SupportedVersions, err = u16list(list); err != nil {
				return nil, err
			}
		case extKeyShare:
			list, err := d.vec16()
			if err != nil {
				return nil, err
			}
			l := &reader{list}
			for len(l.b) > 0 {
				g, err := l.u16()
				if err != nil {
					return nil, err
				}
				if _, err := l.vec16(); err != nil {
					return nil, err
				}
				ch.KeyShareGroups = append(ch.KeyShareGroups, g)
			}
		case extALPN:
			list, err := d.vec16()
			if err != nil {
				return nil, err
			}
			l := &reader{list}
			for len(l.b) > 0 {
				p, err := l.vec8()
				if err != nil {
					return nil, err
				}
				ch.ALPN = append(ch.ALPN, string(p))
			}
		}
	}
	return ch, nil
}

// ParseServerHello parses a ServerHello handshake body (without the 4-byte
// handshake header). A HelloRetryRequest is reported with IsHRR set.
func ParseServerHello(body []byte) (*ServerHello, error) {
	r := &reader{body}
	sh := &ServerHello{}
	var err error
	if sh.LegacyVersion, err = r.u16(); err != nil {
		return nil, err
	}
	rnd, err := r.bytes(32)
	if err != nil {
		return nil, err
	}
	copy(sh.Random[:], rnd)
	sh.IsHRR = sh.Random == HRRRandom
	if _, err = r.vec8(); err != nil { // session id
		return nil, err
	}
	if sh.CipherSuite, err = r.u16(); err != nil {
		return nil, err
	}
	if _, err = r.u8(); err != nil { // compression
		return nil, err
	}
	if len(r.b) == 0 {
		return sh, nil
	}
	exts, err := r.vec16()
	if err != nil {
		return nil, err
	}
	er := &reader{exts}
	for len(er.b) > 0 {
		typ, err := er.u16()
		if err != nil {
			return nil, err
		}
		data, err := er.vec16()
		if err != nil {
			return nil, err
		}
		d := &reader{data}
		switch typ {
		case extSupportedVersions:
			if sh.SelectedVersion, err = d.u16(); err != nil {
				return nil, err
			}
		case extKeyShare:
			// ServerHello: group + key_exchange; HRR: group only.
			if sh.KeyShareGroup, err = d.u16(); err != nil {
				return nil, err
			}
		}
	}
	return sh, nil
}
