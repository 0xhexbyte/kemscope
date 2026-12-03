package probe

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/redteampartners/kemscope/internal/tlsrec"
)

// captureConn accepts writes and fails reads, so a TLS client writes its
// ClientHello and then gives up.
type captureConn struct {
	mu  sync.Mutex
	buf []byte
}

func (c *captureConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *captureConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf = append(c.buf, p...)
	c.mu.Unlock()
	return len(p), nil
}
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// CaptureClientHello returns the ClientHello cfg produces and its wire size.
func CaptureClientHello(cfg *tls.Config) (*tlsrec.ClientHello, int, error) {
	rc := tlsrec.Wrap(&captureConn{})
	_ = tls.Client(rc, cfg).Handshake()
	obs := rc.Observation()
	if obs.ClientHello == nil {
		return nil, 0, errors.New("no ClientHello captured")
	}
	return obs.ClientHello, obs.ClientHelloBytes, nil
}

// SelfTest checks that this binary's crypto/tls really offers the hybrid PQ
// groups (plan R1): a go.mod "go" line below 1.26 or GODEBUG tlsmlkem=0 /
// tlssecpmlkem=0 silently drops them, which would make every host look
// classic-only.
func SelfTest() error {
	ch, _, err := CaptureClientHello(ConfigA("selftest.invalid"))
	if err != nil {
		return fmt.Errorf("self-test: probe A: %w", err)
	}
	for _, g := range []uint16{tlsrec.GroupX25519MLKEM768, tlsrec.GroupSecP256r1MLKEM768, tlsrec.GroupSecP384r1MLKEM1024} {
		if !slices.Contains(ch.SupportedGroups, g) {
			return fmt.Errorf("self-test: probe A supported_groups %v lacks %s (%d); check the go.mod go line (needs 1.26) and GODEBUG tlsmlkem/tlssecpmlkem", ch.SupportedGroups, tlsrec.GroupName(g), g)
		}
	}
	for _, g := range ch.SupportedGroups {
		if !tlsrec.IsPQGroup(g) {
			return fmt.Errorf("self-test: probe A offers non-PQ group %s", tlsrec.GroupName(g))
		}
	}
	if !slices.Equal(ch.KeyShareGroups, []uint16{tlsrec.GroupX25519MLKEM768}) {
		return fmt.Errorf("self-test: probe A key shares %v, want [X25519MLKEM768]", ch.KeyShareGroups)
	}
	chB, _, err := CaptureClientHello(ConfigB("selftest.invalid"))
	if err != nil {
		return fmt.Errorf("self-test: probe B: %w", err)
	}
	if !slices.Equal(chB.KeyShareGroups, []uint16{tlsrec.GroupX25519MLKEM768, tlsrec.GroupX25519}) {
		return fmt.Errorf("self-test: probe B key shares %v, want [X25519MLKEM768 X25519]", chB.KeyShareGroups)
	}
	return nil
}
