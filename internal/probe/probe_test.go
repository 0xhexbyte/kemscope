package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/redteampartners/kemscope/internal/guard"
	"github.com/redteampartners/kemscope/internal/middlebox"
	"github.com/redteampartners/kemscope/internal/result"
	"github.com/redteampartners/kemscope/internal/testcert"
)

var (
	ecCert  = testcert.TLS(false, "lab.test")
	rsaCert = testcert.TLS(true, "lab.test")
)

// tlsServer starts a Go TLS server on loopback and returns its port.
func tlsServer(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				s := tls.Server(c, cfg)
				_ = s.SetDeadline(time.Now().Add(5 * time.Second))
				_ = s.Handshake()
				s.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func testProber() *Prober {
	p := NewProber()
	p.Guard = guard.AllowAll()
	p.Limiter = guard.NewIPLimiter(2)
	p.DialTimeout = 2 * time.Second
	p.HandshakeTimeout = 1500 * time.Millisecond
	return p
}

var lo = netip.MustParseAddr("127.0.0.1")

func probeNames(ep result.Endpoint) []string {
	var out []string
	for _, p := range ep.Probes {
		out = append(out, p.Probe)
	}
	return out
}

func TestSelfTest(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}

func TestPaddedClientHelloSize(t *testing.T) {
	_, base, err := CaptureClientHello(ConfigC("lab.test"))
	if err != nil {
		t.Fatal(err)
	}
	ch, padded, err := CaptureClientHello(ConfigCPad("lab.test", base, 1500))
	if err != nil {
		t.Fatal(err)
	}
	if padded < 1480 || padded > 1530 {
		t.Errorf("padded ClientHello = %d bytes (base %d), want ~1500", padded, base)
	}
	if ch.ALPN[len(ch.ALPN)-1] != "http/1.1" {
		t.Errorf("ALPN does not end in http/1.1: %v", ch.ALPN)
	}
	if slices.ContainsFunc(ch.SupportedGroups, func(g uint16) bool { return g > 0x1000 }) {
		t.Error("padded classic probe offers PQ groups")
	}
	_, a, _ := CaptureClientHello(ConfigA("lab.test"))
	if base > 1200 || a <= 1200 {
		t.Errorf("classic %d bytes should be <= 1200 and PQ %d bytes > 1200", base, a)
	}
}

func TestProbePQReady(t *testing.T) {
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.PQReady || *ep.PQGroup != "X25519MLKEM768" || *ep.PreferredGroup != "X25519MLKEM768" {
		t.Fatalf("got %+v", ep)
	}
	if !slices.Equal(probeNames(ep), []string{"A", "B"}) {
		t.Errorf("probes = %v", probeNames(ep))
	}
	if ep.Cert == nil || ep.Cert.Key != "ECDSA-P-256" || !ep.Cert.NameMatch || ep.Cert.ChainValid {
		t.Errorf("cert = %+v", ep.Cert)
	}
}

func TestProbePCurveHybridViaHRR(t *testing.T) {
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert},
		CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}})
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	// Browsers (and probe B) don't offer the P-256 hybrid, so a server that
	// only supports that hybrid negotiates classic P-256 with real clients.
	if ep.Verdict != result.PQAcceptedNotPreferred || *ep.PQGroup != "SecP256r1MLKEM768" || *ep.PreferredGroup != "P-256" {
		t.Fatalf("got %s %v %v", ep.Verdict, *ep.PQGroup, *ep.PreferredGroup)
	}
	if !ep.Probes[0].HRR {
		t.Error("probe A should have needed a HelloRetryRequest")
	}
}

func TestProbeClassic(t *testing.T) {
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.ClassicOnly || ep.Reason != "" || *ep.PreferredGroup != "X25519" {
		t.Fatalf("got %s/%s %v", ep.Verdict, ep.Reason, ep.PreferredGroup)
	}
	a := ep.Probes[0]
	if a.ErrClass != "alert" || a.Alert == nil || *a.Alert != 40 {
		t.Errorf("probe A = %+v, want alert 40", a)
	}
	if !slices.Equal(probeNames(ep), []string{"A", "B", "C"}) {
		t.Errorf("probes = %v", probeNames(ep))
	}
}

func TestProbeTLS12OnlyWithHygiene(t *testing.T) {
	suites := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA}
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{rsaCert},
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: suites})
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{Hygiene: true})
	if ep.Verdict != result.ClassicOnly || ep.Reason != result.ReasonTLS12Only || *ep.Version != "TLS1.2" {
		t.Fatalf("got %s/%s %v", ep.Verdict, ep.Reason, ep.Version)
	}
	if *ep.Probes[0].Alert != 70 {
		t.Errorf("A alert = %d, want 70 (protocol_version)", *ep.Probes[0].Alert)
	}
	h := ep.Hygiene
	if h == nil || !*h.TLS10 || !*h.TLS11 || !*h.RSAKex {
		t.Errorf("hygiene = %+v", h)
	}
	if ep.Cert.Key != "RSA-2048" {
		t.Errorf("key = %s", ep.Cert.Key)
	}
}

func TestHygieneModernServer(t *testing.T) {
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{rsaCert}})
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{Hygiene: true})
	h := ep.Hygiene
	if h == nil || *h.TLS10 || *h.TLS11 || *h.RSAKex {
		t.Errorf("hygiene = %+v", h)
	}
}

func TestProbeUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{Hygiene: true})
	if ep.Verdict != result.Unreachable || ep.Reason != result.ReasonConnectFailed || len(ep.Probes) != 1 {
		t.Fatalf("got %s/%s probes=%v", ep.Verdict, ep.Reason, probeNames(ep))
	}
}

func TestProbeBlockedByGuard(t *testing.T) {
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	p := testProber()
	p.Guard = guard.New()
	ep := p.ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.Skipped || ep.Reason != result.ReasonBlocked {
		t.Fatalf("got %s/%s", ep.Verdict, ep.Reason)
	}
	sp := p.ProbeSSH(context.Background(), lo, port)
	if sp.Verdict != result.Skipped || sp.Reason != result.ReasonBlocked {
		t.Fatalf("ssh got %s/%s", sp.Verdict, sp.Reason)
	}
}

func TestProbeBudget(t *testing.T) {
	port := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	p := testProber()
	p.Budget = guard.NewBudget(1, time.Hour)
	ep := p.ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	// A used the only handshake; B is refused.
	if ep.Probes[1].ErrClass != "budget" {
		t.Fatalf("B = %+v", ep.Probes[1])
	}
	ep = p.ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.Skipped || ep.Reason != result.ReasonBudget {
		t.Fatalf("got %s/%s", ep.Verdict, ep.Reason)
	}
}

func middleboxPort(t *testing.T, backendPort int, mode string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mb := &middlebox.Proxy{Backend: net.JoinHostPort("127.0.0.1", strconv.Itoa(backendPort)), Mode: mode, HoldFor: 10 * time.Second}
	go mb.Serve(ctx, ln)
	return ln.Addr().(*net.TCPAddr).Port
}

func TestProbeIntolerantHold(t *testing.T) {
	backend := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	port := middleboxPort(t, backend, middlebox.ModeHold)
	p := testProber()
	p.HandshakeTimeout = 700 * time.Millisecond
	ep := p.ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.PQIntolerant || ep.Reason != result.ReasonSizeIntolerant {
		t.Fatalf("got %s/%s probes=%+v", ep.Verdict, ep.Reason, ep.Probes)
	}
	for _, pr := range ep.Probes {
		if pr.Probe != "C" && (pr.ErrClass != "timeout" || pr.Attempts != 2) {
			t.Errorf("probe %s = %s attempts %d, want timeout confirmed by a retry", pr.Probe, pr.ErrClass, pr.Attempts)
		}
	}
}

func TestProbeIntolerantReset(t *testing.T) {
	backend := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	port := middleboxPort(t, backend, middlebox.ModeReset)
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.PQIntolerant {
		t.Fatalf("got %s/%s probes=%+v", ep.Verdict, ep.Reason, ep.Probes)
	}
}

func TestProbeCodepointIntolerant(t *testing.T) {
	backend := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	port := middleboxPort(t, backend, middlebox.ModeCodepoint)
	ep := testProber().ProbeTLS(context.Background(), "lab.test", lo, port, TLSOptions{})
	if ep.Verdict != result.ClassicOnly || ep.Reason != result.ReasonPQCodepointIntolerant {
		t.Fatalf("got %s/%s probes=%+v", ep.Verdict, ep.Reason, ep.Probes)
	}
}

func TestProbeDeadline(t *testing.T) {
	backend := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{ecCert}})
	port := middleboxPort(t, backend, middlebox.ModeHold)
	p := testProber()
	p.HandshakeTimeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	ep := p.ProbeTLS(ctx, "lab.test", lo, port, TLSOptions{Hygiene: true})
	if time.Since(start) > 2*time.Second {
		t.Errorf("probe ignored the job deadline (%v)", time.Since(start))
	}
	if ep.Verdict != result.Skipped || ep.Reason != result.ReasonDeadline {
		t.Fatalf("got %s/%s", ep.Verdict, ep.Reason)
	}
}

// --- SSH ---

func nameList(s string) []byte {
	b := make([]byte, 4, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	return append(b, s...)
}

func kexinitPacket(kex string) []byte {
	payload := []byte{20}
	payload = append(payload, bytes.Repeat([]byte{0xAB}, 16)...)
	for _, l := range []string{kex, "ssh-ed25519,rsa-sha2-512", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		payload = append(payload, nameList(l)...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	pkt := make([]byte, 5, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(pkt, uint32(1+len(payload)+pad))
	pkt[4] = byte(pad)
	pkt = append(pkt, payload...)
	return append(pkt, make([]byte, pad)...)
}

func TestParseKexInit(t *testing.T) {
	pkt := kexinitPacket("mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com")
	payload, err := ReadPacket(bytes.NewReader(pkt))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKexInit(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Kex) != 3 || k.Kex[0] != "mlkem768x25519-sha256" || k.HostKey[1] != "rsa-sha2-512" || k.LangC2S != nil {
		t.Errorf("parsed %+v", k)
	}
}

func TestParseKexInitErrors(t *testing.T) {
	good := kexinitPacket("curve25519-sha256")
	payload, _ := ReadPacket(bytes.NewReader(good))
	// Truncate inside name-lists.
	for _, n := range []int{0, 5, 17, 20, 40, len(payload) - 3} {
		if _, err := ParseKexInit(payload[:n]); err == nil {
			t.Errorf("truncated at %d: no error", n)
		}
	}
	bad := append([]byte{}, payload...)
	bad[0] = 21
	if _, err := ParseKexInit(bad); err == nil {
		t.Error("wrong message type accepted")
	}
	// Name-list length overrunning the packet.
	over := append([]byte{}, payload...)
	binary.BigEndian.PutUint32(over[17:], 1<<30)
	if _, err := ParseKexInit(over); err == nil {
		t.Error("overrunning name-list accepted")
	}
	// packet_length too large / padding too large.
	big := []byte{0, 0, 0x90, 0, 4}
	if _, err := ReadPacket(bytes.NewReader(big)); err == nil {
		t.Error("oversized packet accepted")
	}
	pad := []byte{0, 0, 0, 8, 8, 1, 2, 3, 4, 5, 6, 7}
	if _, err := ReadPacket(bytes.NewReader(pad)); err == nil {
		t.Error("padding_length >= packet_length accepted")
	}
}

func TestReadBanner(t *testing.T) {
	b, err := ReadBanner(bufio.NewReader(strings.NewReader("hello\r\nworld\nSSH-1.99-OpenSSH_3.9\r\nrest")))
	if err != nil || b != "SSH-1.99-OpenSSH_3.9" {
		t.Errorf("banner %q %v", b, err)
	}
	if _, err := ReadBanner(bufio.NewReader(strings.NewReader(strings.Repeat("junk\n", 17) + "SSH-2.0-x\n"))); err == nil {
		t.Error("more than 16 pre-banner lines accepted")
	}
	if _, err := ReadBanner(bufio.NewReader(strings.NewReader(strings.Repeat("x", 9000) + "\n"))); err == nil {
		t.Error("more than 8 KB accepted")
	}
}

func sshServer(t *testing.T, waitForClient bool, banner string, pkt []byte) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				if waitForClient {
					line, _ := br.ReadString('\n')
					if !strings.HasPrefix(line, "SSH-2.0-kemscope") {
						return
					}
				}
				io.WriteString(c, banner)
				c.Write(pkt)
				time.Sleep(200 * time.Millisecond)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestProbeSSH(t *testing.T) {
	p := testProber()
	port := sshServer(t, true, "SSH-2.0-OpenSSH_10.0\r\n", kexinitPacket("mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,kex-strict-s-v00@openssh.com"))
	ep := p.ProbeSSH(context.Background(), lo, port)
	if ep.Verdict != result.PQReady || !ep.PQ || !ep.StrictKex || ep.Banner != "SSH-2.0-OpenSSH_10.0" || len(ep.PQKex) != 2 {
		t.Fatalf("got %+v", ep)
	}
	// Dropbear-style: banner first, preceded by junk lines.
	port = sshServer(t, false, "Welcome\r\nSSH-2.0-dropbear_2022.83\r\n", kexinitPacket("curve25519-sha256,diffie-hellman-group14-sha256"))
	ep = p.ProbeSSH(context.Background(), lo, port)
	if ep.Verdict != result.ClassicOnly || ep.PQ || ep.StrictKex {
		t.Fatalf("got %+v", ep)
	}
	// Not SSH.
	port = sshServer(t, false, "HTTP/1.1 400 Bad Request\r\n\r\n", nil)
	ep = p.ProbeSSH(context.Background(), lo, port)
	if ep.Verdict != result.Unreachable || ep.Reason != result.ReasonNotSSH {
		t.Fatalf("got %s/%s", ep.Verdict, ep.Reason)
	}
}
