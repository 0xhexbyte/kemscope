// Package probe runs the TLS and SSH probes against one endpoint.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/redteampartners/kemscope/internal/classify"
	"github.com/redteampartners/kemscope/internal/guard"
	"github.com/redteampartners/kemscope/internal/result"
	"github.com/redteampartners/kemscope/internal/tlsrec"
)

// Prober holds the shared dialing policy. One Prober can be used concurrently.
type Prober struct {
	Guard            *guard.Guard     // nil: no address policy
	Limiter          *guard.IPLimiter // nil: unlimited
	Budget           *guard.Budget    // nil: unlimited
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	Retries          int // extra attempts after a timeout/reset/EOF (default 1)
	// PadTarget is the ClientHello size the padded classic probe aims for.
	PadTarget int
	// OnHandshake, if set, is called once per connection attempt (metrics).
	OnHandshake func(proto string)
	// Now is overridable for tests.
	Now func() time.Time
}

// NewProber returns a Prober with the plan's defaults (5s dial, 8s handshake,
// one retry).
func NewProber() *Prober {
	return &Prober{DialTimeout: 5 * time.Second, HandshakeTimeout: 8 * time.Second, Retries: 1, PadTarget: 1500}
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Group lists used by the probes (plan §4.2, R2).
var (
	PQGroups      = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	BrowserGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	ClassicGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
)

var defaultALPN = []string{"h2", "http/1.1"}

func baseConfig(name string) *tls.Config {
	c := &tls.Config{
		InsecureSkipVerify: true, // measure, don't trust; chain checked separately
		NextProtos:         defaultALPN,
	}
	if _, err := netip.ParseAddr(name); err != nil {
		c.ServerName = name
	}
	return c
}

// ConfigA is the PQ-only probe: TLS 1.3, hybrid groups only.
func ConfigA(name string) *tls.Config {
	c := baseConfig(name)
	c.MinVersion, c.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	c.CurvePreferences = PQGroups
	return c
}

// ConfigB is the browser-like probe: X25519MLKEM768 + X25519 key shares.
func ConfigB(name string) *tls.Config {
	c := baseConfig(name)
	c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS13
	c.CurvePreferences = BrowserGroups
	return c
}

// ConfigC is the classic probe (run only if A fails).
func ConfigC(name string) *tls.Config {
	c := baseConfig(name)
	c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS13
	c.CurvePreferences = ClassicGroups
	return c
}

// ConfigCPad is the classic probe with the ClientHello padded to about target
// bytes via a long ALPN list ending in http/1.1. base is the size of an
// unpadded classic ClientHello.
func ConfigCPad(name string, base, target int) *tls.Config {
	c := ConfigC(name)
	c.NextProtos = PaddingALPN(target - base)
	return c
}

// PaddingALPN returns an ALPN list that adds about extra bytes to a
// ClientHello whose ALPN list was ["h2","http/1.1"], ending in http/1.1.
func PaddingALPN(extra int) []string {
	// Replacing ["h2","http/1.1"] (12 bytes of list) with padding + "http/1.1".
	need := extra + 3 // the dropped "h2" entry
	var out []string
	for i := 0; need > 0; i++ {
		n := need - 1 // each entry costs len+1
		if n > 255 {
			n = 255
		}
		if n < 8 {
			n = 8
		}
		prefix := "kemscope-pad-" + strconv.Itoa(i) + "-"
		if n < len(prefix) {
			prefix = prefix[:n]
		}
		out = append(out, prefix+strings.Repeat("x", n-len(prefix)))
		need -= n + 1
	}
	return append(out, "http/1.1")
}

// Hygiene configs (plan R4): no GODEBUG, explicit versions and suites.
func allSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func rsaKexSuites() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if strings.HasPrefix(s.Name, "TLS_RSA_") {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// ConfigLegacy offers exactly one legacy version (TLS 1.0 or 1.1) with every
// suite Go implements.
func ConfigLegacy(name string, version uint16) *tls.Config {
	c := baseConfig(name)
	c.MinVersion, c.MaxVersion = version, version
	c.CipherSuites = allSuites()
	return c
}

// ConfigRSAKex offers only TLS_RSA_* suites (TLS 1.0-1.2). An explicit list
// bypasses the tlsrsakex default filter.
func ConfigRSAKex(name string) *tls.Config {
	c := baseConfig(name)
	c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
	c.CipherSuites = rsaKexSuites()
	return c
}

// attempt is one TLS connection attempt.
func (p *Prober) attempt(ctx context.Context, ip netip.Addr, port int, cfg *tls.Config) (result.Probe, *tls.ConnectionState) {
	var pr result.Probe
	start := p.now()
	defer func() { pr.DurationMS = p.now().Sub(start).Milliseconds() }()

	conn, errClass, err := p.dial(ctx, ip, port, "tls")
	if err != nil {
		pr.ErrClass, pr.Error = errClass, err.Error()
		return pr, nil
	}
	defer conn.Close()

	rc := tlsrec.Wrap(conn)
	deadline := p.now().Add(p.HandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = rc.SetDeadline(deadline)
	tc := tls.Client(rc, cfg)
	herr := tc.HandshakeContext(ctx)
	obs := rc.Observation()
	pr.HRR = obs.HRR
	pr.ClientHelloBytes = obs.ClientHelloBytes
	if obs.ReceivedAlert != nil {
		pr.Alert = result.Ptr(int(obs.ReceivedAlert.Description))
	}
	if herr != nil {
		pr.ErrClass = classifyErr(ctx, herr, obs)
		pr.Error = herr.Error()
		return pr, nil
	}
	st := tc.ConnectionState()
	pr.OK = true
	pr.Version = result.Ptr(tlsrec.VersionName(st.Version))
	if st.CurveID != 0 {
		pr.Group = result.Ptr(tlsrec.GroupName(uint16(st.CurveID)))
	}
	return pr, &st
}

// dial connects to ip:port through the guard, limiter and budget. On failure
// it returns an error class from classify.
func (p *Prober) dial(ctx context.Context, ip netip.Addr, port int, proto string) (net.Conn, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, classify.ErrCanceled, err
	}
	if err := p.Guard.Check(ip); err != nil {
		return nil, classify.ErrBlocked, err
	}
	release, err := p.Limiter.Acquire(ctx, ip)
	if err != nil {
		return nil, classify.ErrCanceled, err
	}
	if err := p.Budget.Take(ip); err != nil {
		release()
		return nil, classify.ErrBudget, err
	}
	if p.OnHandshake != nil {
		p.OnHandshake(proto)
	}
	d := net.Dialer{Timeout: p.DialTimeout}
	if !p.Guard.Disabled() {
		d.ControlContext = p.Guard.Control
	}
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err != nil {
		release()
		switch {
		case guard.IsBlocked(err):
			return nil, classify.ErrBlocked, err
		case ctx.Err() != nil:
			return nil, classify.ErrCanceled, err
		}
		return nil, classify.ErrConnect, err
	}
	return &releaseConn{Conn: conn, release: release}, "", nil
}

type releaseConn struct {
	net.Conn
	release func()
}

func (c *releaseConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func classifyErr(ctx context.Context, err error, obs tlsrec.Observation) string {
	if obs.ReceivedAlert != nil {
		return classify.ErrAlert
	}
	var ne net.Error
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		// The per-handshake deadline fired. If the job context is done too,
		// it was the job deadline, not the server.
		if ctx.Err() != nil {
			return classify.ErrCanceled
		}
		return classify.ErrTimeout
	case ctx.Err() != nil:
		return classify.ErrCanceled
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, syscall.ECONNABORTED):
		return classify.ErrReset
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return classify.ErrEOF
	case strings.HasPrefix(err.Error(), "tls:"):
		return classify.ErrTLS
	}
	return classify.ErrOther
}

// run performs a probe with retries on connection-level failures.
func (p *Prober) run(ctx context.Context, name string, ip netip.Addr, port int, cfg *tls.Config, retries int) (result.Probe, *tls.ConnectionState) {
	var pr result.Probe
	var st *tls.ConnectionState
	for i := 0; i <= retries; i++ {
		pr, st = p.attempt(ctx, ip, port, cfg)
		pr.Attempts = i + 1
		if pr.OK || !classify.ConnLevel(&pr) {
			break
		}
	}
	pr.Probe = name
	return pr, st
}

// TLSOptions controls ProbeTLS.
type TLSOptions struct {
	Hygiene bool
}

// ProbeTLS runs probes A, B (and C / padded C when needed), optionally the
// hygiene probes, against name pinned to ip:port, and classifies the result.
func (p *Prober) ProbeTLS(ctx context.Context, name string, ip netip.Addr, port int, opt TLSOptions) result.Endpoint {
	ep := result.Endpoint{Port: port, Proto: "tls", IP: ip.String()}
	in := classify.TLSInput{}
	var states []*tls.ConnectionState
	add := func(pr result.Probe, st *tls.ConnectionState) *result.Probe {
		ep.Probes = append(ep.Probes, pr)
		if st != nil {
			states = append(states, st)
		}
		return &pr
	}

	a, stA := p.run(ctx, "A", ip, port, ConfigA(name), p.Retries)
	in.A = add(a, stA)
	switch a.ErrClass {
	case classify.ErrConnect, classify.ErrBlocked, classify.ErrBudget, classify.ErrCanceled:
		// Skip B/C/hygiene when TCP connect fails (R2) or we may not dial.
		return finishTLS(ep, in, nil, name, p.now())
	}

	b, stB := p.run(ctx, "B", ip, port, ConfigB(name), p.Retries)
	in.B = add(b, stB)
	// Prefer B's state for certificate info (the realistic handshake).
	if stB != nil {
		states = append([]*tls.ConnectionState{stB}, states[:len(states)-1]...)
	}

	if !a.OK {
		c, stC := p.run(ctx, "C", ip, port, ConfigC(name), p.Retries)
		in.C = add(c, stC)
		if c.OK && classify.ConnLevel(in.A) && classify.ConnLevel(in.B) {
			base := c.ClientHelloBytes
			if base == 0 {
				base = 300
			}
			cp, stP := p.run(ctx, "Cpad", ip, port, ConfigCPad(name, base, p.PadTarget), p.Retries)
			in.CPad = add(cp, stP)
		}
	}

	if opt.Hygiene && ctx.Err() == nil {
		h := &result.Hygiene{}
		for _, hp := range []struct {
			name string
			cfg  *tls.Config
			dst  **bool
		}{
			{"tls10", ConfigLegacy(name, tls.VersionTLS10), &h.TLS10},
			{"tls11", ConfigLegacy(name, tls.VersionTLS11), &h.TLS11},
			{"rsakex", ConfigRSAKex(name), &h.RSAKex},
		} {
			pr, st := p.run(ctx, hp.name, ip, port, hp.cfg, 0)
			add(pr, st)
			switch pr.ErrClass {
			case classify.ErrBlocked, classify.ErrBudget, classify.ErrCanceled:
				// not tested
			default:
				*hp.dst = result.Ptr(pr.OK)
			}
		}
		ep.Hygiene = h
		in.Hygiene = h
	}
	return finishTLS(ep, in, states, name, p.now())
}

func finishTLS(ep result.Endpoint, in classify.TLSInput, states []*tls.ConnectionState, name string, now time.Time) result.Endpoint {
	v := classify.TLS(in)
	ep.Verdict, ep.Reason = v.Verdict, v.Reason
	ep.PQGroup, ep.PreferredGroup, ep.Version = v.PQGroup, v.PreferredGroup, v.Version
	if len(states) > 0 {
		ep.Cert = CertInfo(states[0], name, now)
	}
	return ep
}
