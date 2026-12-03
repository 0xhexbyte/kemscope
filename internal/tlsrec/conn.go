package tlsrec

import (
	"encoding/binary"
	"net"
	"sync"
)

// maxObserve bounds how many bytes per direction are fed to the parser. The
// interesting messages (ClientHello, ServerHello/HRR, early alerts) all fit
// well within this.
const maxObserve = 128 << 10

// Alert is a plaintext TLS alert.
type Alert struct {
	Level       uint8
	Description uint8
}

// Observation is what the recording conn learned from the plaintext records.
type Observation struct {
	// ClientHelloBytes is the on-the-wire size (record headers included) of
	// the first ClientHello.
	ClientHelloBytes int
	ClientHello      *ClientHello
	ClientHellos     int // 2 after a HelloRetryRequest

	HRR      bool
	HRRGroup uint16

	// ServerHello is the final (non-HRR) ServerHello, if one was seen.
	ServerHello *ServerHello

	// ReceivedAlert is the first plaintext alert from the server.
	ReceivedAlert *Alert
	// SentAlert is the first plaintext alert we sent.
	SentAlert *Alert

	BytesIn, BytesOut int
}

// stream incrementally parses one direction of a TLS connection.
type stream struct {
	buf       []byte // unparsed record-layer bytes
	hs        []byte // handshake reassembly buffer
	hsRecords int    // records contributing to the current handshake message
	encrypted bool   // CCS seen (TLS <= 1.2): later handshake records are ciphertext
	tls13     bool   // TLS 1.3 detected: CCS is a dummy (RFC 8446 D.4)
	seen      int
	onAlert   func(Alert)
	onHS      func(typ uint8, body []byte, wireBytes int)
}

func (s *stream) feed(p []byte) {
	if s.seen >= maxObserve {
		return
	}
	if s.seen+len(p) > maxObserve {
		p = p[:maxObserve-s.seen]
	}
	s.seen += len(p)
	s.buf = append(s.buf, p...)
	for len(s.buf) >= 5 {
		typ := s.buf[0]
		n := int(binary.BigEndian.Uint16(s.buf[3:5]))
		if len(s.buf) < 5+n {
			return
		}
		payload := s.buf[5 : 5+n]
		s.record(typ, payload)
		s.buf = s.buf[5+n:]
	}
}

func (s *stream) record(typ uint8, payload []byte) {
	switch typ {
	case RecordChangeCipherSpec:
		if !s.tls13 {
			s.encrypted = true
		}
	case RecordAlert:
		// Encrypted alerts in TLS 1.2 are longer than two bytes.
		if !s.encrypted && len(payload) == 2 && s.onAlert != nil {
			s.onAlert(Alert{Level: payload[0], Description: payload[1]})
		}
	case RecordHandshake:
		if s.encrypted {
			return
		}
		s.hs = append(s.hs, payload...)
		s.hsRecords++
		for len(s.hs) >= 4 {
			mt := s.hs[0]
			ml := int(s.hs[1])<<16 | int(s.hs[2])<<8 | int(s.hs[3])
			if len(s.hs) < 4+ml {
				return
			}
			if s.onHS != nil {
				// Wire size: message plus one header per record it spanned
				// (exact for the common single-message case).
				s.onHS(mt, s.hs[4:4+ml], 4+ml+5*s.hsRecords)
			}
			s.hs = s.hs[4+ml:]
			s.hsRecords = 0
			if len(s.hs) > 0 {
				s.hsRecords = 1
			}
		}
	}
}

// Conn wraps a net.Conn and observes the plaintext TLS records flowing in both
// directions. It never modifies the data.
type Conn struct {
	net.Conn
	mu      sync.Mutex
	in, out stream
	obs     Observation
}

// Wrap returns a recording conn around c.
func Wrap(c net.Conn) *Conn {
	rc := &Conn{Conn: c}
	rc.out.onAlert = func(a Alert) {
		if rc.obs.SentAlert == nil {
			rc.obs.SentAlert = &a
		}
	}
	rc.in.onAlert = func(a Alert) {
		if rc.obs.ReceivedAlert == nil {
			rc.obs.ReceivedAlert = &a
		}
	}
	rc.out.onHS = func(typ uint8, body []byte, wire int) {
		if typ != HandshakeClientHello {
			return
		}
		rc.obs.ClientHellos++
		if rc.obs.ClientHello == nil {
			rc.obs.ClientHelloBytes = wire
			if ch, err := ParseClientHello(body); err == nil {
				rc.obs.ClientHello = ch
			}
		}
	}
	rc.in.onHS = func(typ uint8, body []byte, _ int) {
		if typ != HandshakeServerHello {
			return
		}
		sh, err := ParseServerHello(body)
		if err != nil {
			return
		}
		if sh.IsHRR || sh.Version() == 0x0304 {
			rc.in.tls13, rc.out.tls13 = true, true
		}
		if sh.IsHRR {
			rc.obs.HRR = true
			rc.obs.HRRGroup = sh.KeyShareGroup
			return
		}
		if rc.obs.ServerHello == nil {
			rc.obs.ServerHello = sh
		}
	}
	return rc
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.obs.BytesIn += n
		c.in.feed(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.obs.BytesOut += len(p)
	c.out.feed(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// Observation returns a snapshot of what has been observed so far.
func (c *Conn) Observation() Observation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.obs
}
