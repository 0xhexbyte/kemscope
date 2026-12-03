// Package middlebox is a deliberately broken TCP proxy for the testlab: it
// imitates firewalls/IPS that choke on large or post-quantum ClientHellos.
package middlebox

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/redteampartners/kemscope/internal/tlsrec"
)

// Modes.
const (
	ModeHold      = "hold"      // ClientHello record > Limit: stop reading, hold the connection
	ModeReset     = "rst"       // ClientHello record > Limit: send TCP RST
	ModeCodepoint = "codepoint" // ClientHello offers a PQ group: send TCP RST (any size)
)

// Proxy forwards to Backend, except for ClientHellos that trip the mode.
type Proxy struct {
	Backend string
	Mode    string
	Limit   int // record payload bytes; default 1200
	HoldFor time.Duration
	Logf    func(format string, args ...any)
}

func (p *Proxy) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Serve accepts connections until ln is closed or ctx is done.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.handle(ctx, c)
	}
}

func (p *Proxy) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	limit := p.Limit
	if limit == 0 {
		limit = 1200
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	drop := false
	var body []byte
	switch p.Mode {
	case ModeHold, ModeReset:
		drop = n > limit
	case ModeCodepoint:
		body = make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		if len(body) > 4 && body[0] == tlsrec.HandshakeClientHello {
			if ch, err := tlsrec.ParseClientHello(body[4:]); err == nil {
				drop = slices.ContainsFunc(ch.SupportedGroups, tlsrec.IsPQGroup)
			}
		}
	}
	if drop {
		p.logf("middlebox(%s): dropping ClientHello record of %d bytes from %s", p.Mode, n, c.RemoteAddr())
		if p.Mode == ModeHold {
			hold := p.HoldFor
			if hold == 0 {
				hold = 60 * time.Second
			}
			select {
			case <-time.After(hold):
			case <-ctx.Done():
			}
			return
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // close => RST
		}
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	b, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", p.Backend)
	if err != nil {
		log.Printf("middlebox: backend %s: %v", p.Backend, err)
		return
	}
	defer b.Close()
	if _, err := b.Write(hdr[:]); err != nil {
		return
	}
	if body != nil {
		if _, err := b.Write(body); err != nil {
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(b, c); b.(*net.TCPConn).CloseWrite() }()
	go func() { defer wg.Done(); io.Copy(c, b); c.(*net.TCPConn).CloseWrite() }()
	wg.Wait()
}
