package tlsrec

import (
	"crypto/tls"
	"net"
	"slices"
	"testing"

	"github.com/redteampartners/kemscope/internal/testcert"
)

// handshake runs a client/server handshake over net.Pipe and returns what the
// recording conn on the client side observed.
func handshake(t *testing.T, ccfg, scfg *tls.Config) (Observation, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvErr := make(chan error, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		srv := tls.Server(s, scfg)
		err = srv.Handshake()
		srv.Close()
		srvErr <- err
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rc := Wrap(c)
	cl := tls.Client(rc, ccfg)
	err = cl.Handshake()
	cl.Close()
	<-srvErr
	return rc.Observation(), err
}

var cert = testcert.TLS(false, "example.test")

func TestRecordingConnPQHandshake(t *testing.T) {
	obs, err := handshake(t,
		&tls.Config{InsecureSkipVerify: true, ServerName: "example.test", MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}},
		&tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	ch := obs.ClientHello
	if ch == nil {
		t.Fatal("no ClientHello observed")
	}
	for _, g := range []uint16{4588, 4587, 4589} {
		if !slices.Contains(ch.SupportedGroups, g) {
			t.Errorf("supported_groups %v missing %d", ch.SupportedGroups, g)
		}
	}
	if !slices.Equal(ch.KeyShareGroups, []uint16{4588}) {
		t.Errorf("key shares = %v, want [4588]", ch.KeyShareGroups)
	}
	if ch.ServerName != "example.test" {
		t.Errorf("sni = %q", ch.ServerName)
	}
	if obs.ClientHelloBytes < 1200 {
		t.Errorf("PQ ClientHello only %d bytes", obs.ClientHelloBytes)
	}
	if obs.ServerHello == nil || obs.ServerHello.KeyShareGroup != 4588 || obs.ServerHello.Version() != tls.VersionTLS13 {
		t.Errorf("server hello = %+v", obs.ServerHello)
	}
	if obs.HRR {
		t.Error("unexpected HRR")
	}
}

func TestRecordingConnHRR(t *testing.T) {
	obs, err := handshake(t,
		&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}},
		&tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}})
	if err != nil {
		t.Fatal(err)
	}
	if !obs.HRR || obs.HRRGroup != 4587 {
		t.Errorf("HRR=%v group=%d, want HRR for 4587", obs.HRR, obs.HRRGroup)
	}
	if obs.ClientHellos != 2 {
		t.Errorf("ClientHellos = %d, want 2", obs.ClientHellos)
	}
	if obs.ServerHello == nil || obs.ServerHello.KeyShareGroup != 4587 {
		t.Errorf("final server hello = %+v", obs.ServerHello)
	}
}

func TestRecordingConnAlert(t *testing.T) {
	// Server only speaks TLS 1.2, client only 1.3: server sends protocol_version (70).
	obs, err := handshake(t,
		&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		&tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	if err == nil {
		t.Fatal("expected handshake error")
	}
	if obs.ReceivedAlert == nil || obs.ReceivedAlert.Description != 70 {
		t.Errorf("alert = %+v, want 70", obs.ReceivedAlert)
	}
}

func TestRecordingConnTLS12(t *testing.T) {
	obs, err := handshake(t,
		&tls.Config{InsecureSkipVerify: true},
		&tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	if obs.ServerHello == nil || obs.ServerHello.Version() != tls.VersionTLS12 {
		t.Errorf("server hello = %+v", obs.ServerHello)
	}
	if obs.ReceivedAlert != nil {
		t.Errorf("unexpected alert %+v (encrypted records misparsed?)", obs.ReceivedAlert)
	}
}

func TestStreamByteByByte(t *testing.T) {
	// alert record split across many writes, preceded by a fragmented
	// handshake message spanning two records.
	var got []Alert
	var hs [][]byte
	s := &stream{
		onAlert: func(a Alert) { got = append(got, a) },
		onHS:    func(typ uint8, body []byte, wire int) { hs = append(hs, append([]byte{typ}, body...)) },
	}
	data := []byte{
		22, 3, 3, 0, 3, 99, 0, 0, // record 1: first 3 bytes of a handshake header
		22, 3, 3, 0, 3, 2, 0xAA, 0xBB, // record 2: rest of header + 2-byte body
		21, 3, 3, 0, 2, 2, 40, // fatal handshake_failure
	}
	for i := range data {
		s.feed(data[i : i+1])
	}
	if len(hs) != 1 || hs[0][0] != 99 || len(hs[0]) != 3 {
		t.Errorf("handshake msgs = %v", hs)
	}
	if len(got) != 1 || got[0] != (Alert{2, 40}) {
		t.Errorf("alerts = %v", got)
	}
}

func TestEncryptedAlertIgnored(t *testing.T) {
	var got []Alert
	s := &stream{onAlert: func(a Alert) { got = append(got, a) }}
	s.feed([]byte{20, 3, 3, 0, 1, 1})          // CCS
	s.feed([]byte{21, 3, 3, 0, 2, 2, 40})      // after CCS: treat as ciphertext
	s.feed([]byte{21, 3, 3, 0, 4, 1, 2, 3, 4}) // long alert
	if len(got) != 0 {
		t.Errorf("alerts = %v", got)
	}
}

func TestParseTruncated(t *testing.T) {
	if _, err := ParseClientHello([]byte{3, 3, 1}); err == nil {
		t.Error("expected error for truncated ClientHello")
	}
	if _, err := ParseServerHello(make([]byte, 20)); err == nil {
		t.Error("expected error for truncated ServerHello")
	}
}
