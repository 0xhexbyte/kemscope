package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/redteampartners/kemscope/internal/classify"
	"github.com/redteampartners/kemscope/internal/result"
)

// SSH limits (plan R5).
const (
	sshMaxPreLines   = 16
	sshMaxPreBytes   = 8 << 10
	sshBannerTimeout = 5 * time.Second
	sshMaxPacket     = 35000
	sshMsgKexInit    = 20
)

// ClientBanner is sent immediately after connecting.
const ClientBanner = "SSH-2.0-kemscope_0.1"

// SSHPQKex are the post-quantum hybrid kex names (exact match).
var SSHPQKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

// KexInit is a parsed SSH_MSG_KEXINIT.
type KexInit struct {
	Cookie                 [16]byte
	Kex                    []string
	HostKey                []string
	CiphersC2S, CiphersS2C []string
	MACsC2S, MACsS2C       []string
	CompC2S, CompS2C       []string
	LangC2S, LangS2C       []string
	FirstKexPacketFollows  bool
}

// ParseKexInit parses a KEXINIT payload (starting with the message type byte).
func ParseKexInit(payload []byte) (*KexInit, error) {
	if len(payload) < 17 {
		return nil, errors.New("ssh: short KEXINIT")
	}
	if payload[0] != sshMsgKexInit {
		return nil, fmt.Errorf("ssh: expected KEXINIT (20), got message %d", payload[0])
	}
	k := &KexInit{}
	copy(k.Cookie[:], payload[1:17])
	b := payload[17:]
	lists := []*[]string{&k.Kex, &k.HostKey, &k.CiphersC2S, &k.CiphersS2C, &k.MACsC2S, &k.MACsS2C, &k.CompC2S, &k.CompS2C, &k.LangC2S, &k.LangS2C}
	for i, dst := range lists {
		if len(b) < 4 {
			return nil, fmt.Errorf("ssh: truncated name-list %d", i)
		}
		n := binary.BigEndian.Uint32(b)
		b = b[4:]
		if uint64(n) > uint64(len(b)) {
			return nil, fmt.Errorf("ssh: name-list %d overruns packet", i)
		}
		if n > 0 {
			*dst = strings.Split(string(b[:n]), ",")
		}
		b = b[n:]
	}
	if len(b) < 5 {
		return nil, errors.New("ssh: truncated KEXINIT trailer")
	}
	k.FirstKexPacketFollows = b[0] != 0
	return k, nil
}

// ReadBanner reads lines until one starts with "SSH-" (R5: at most 16 lines /
// 8 KB). It returns the banner without CR/LF.
func ReadBanner(r *bufio.Reader) (string, error) {
	total := 0
	for i := 0; i < sshMaxPreLines; i++ {
		var line []byte
		for {
			c, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			total++
			if total > sshMaxPreBytes {
				return "", errors.New("ssh: no banner within 8 KB")
			}
			if c == '\n' {
				break
			}
			if len(line) < 1024 {
				line = append(line, c)
			}
		}
		s := strings.TrimRight(string(line), "\r")
		if strings.HasPrefix(s, "SSH-") {
			return s, nil
		}
	}
	return "", errors.New("ssh: no banner within 16 lines")
}

// ReadPacket reads one unencrypted binary packet and returns its payload.
func ReadPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := uint32(hdr[4])
	if plen > sshMaxPacket {
		return nil, fmt.Errorf("ssh: packet_length %d > %d", plen, sshMaxPacket)
	}
	if plen < 1 || pad >= plen {
		return nil, fmt.Errorf("ssh: bad padding_length %d for packet_length %d", pad, plen)
	}
	rest := make([]byte, plen-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return rest[:plen-1-pad], nil
}

// ProbeSSH reads the server banner and KEXINIT without authenticating.
func (p *Prober) ProbeSSH(ctx context.Context, ip netip.Addr, port int) result.Endpoint {
	ep := result.Endpoint{Port: port, Proto: "ssh", IP: ip.String()}
	conn, errClass, err := p.dial(ctx, ip, port, "ssh")
	if err != nil {
		ep.Error = err.Error()
		switch errClass {
		case classify.ErrBlocked:
			ep.Verdict, ep.Reason = result.Skipped, result.ReasonBlocked
		case classify.ErrBudget:
			ep.Verdict, ep.Reason = result.Skipped, result.ReasonBudget
		case classify.ErrCanceled:
			ep.Verdict, ep.Reason = result.Skipped, result.ReasonDeadline
		default:
			ep.Verdict, ep.Reason = result.Unreachable, result.ReasonConnectFailed
		}
		return ep
	}
	defer conn.Close()
	// Abort blocking reads when the job context ends.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	_ = conn.SetDeadline(p.now().Add(sshBannerTimeout))
	// OpenSSH waits for the client banner; Dropbear doesn't. Send it now.
	if _, err := io.WriteString(conn, ClientBanner+"\r\n"); err != nil {
		ep.Verdict, ep.Reason, ep.Error = result.Unreachable, result.ReasonNotSSH, err.Error()
		return ep
	}
	br := bufio.NewReader(conn)
	banner, err := ReadBanner(br)
	if err != nil {
		ep.Verdict, ep.Reason, ep.Error = result.Unreachable, result.ReasonNotSSH, err.Error()
		return ep
	}
	ep.Banner = banner
	_ = conn.SetDeadline(p.now().Add(p.HandshakeTimeout))
	payload, err := ReadPacket(br)
	if err == nil {
		var k *KexInit
		if k, err = ParseKexInit(payload); err == nil {
			ep.Kex, ep.HostKeyAlgs = k.Kex, k.HostKey
		}
	}
	if err != nil {
		ep.Verdict, ep.Reason, ep.Error = result.Unreachable, result.ReasonNotSSH, err.Error()
		return ep
	}
	ApplySSHVerdict(&ep)
	return ep
}

// ApplySSHVerdict sets PQ, PQKex, StrictKex and the verdict from ep.Kex. SSH
// has no "prefers classic" state: the client chooses (R5).
func ApplySSHVerdict(ep *result.Endpoint) {
	ep.PQKex = nil
	for _, k := range ep.Kex {
		for _, pq := range SSHPQKex {
			if k == pq {
				ep.PQKex = append(ep.PQKex, k)
			}
		}
		if k == "kex-strict-s-v00@openssh.com" {
			ep.StrictKex = true
		}
	}
	ep.PQ = len(ep.PQKex) > 0
	if ep.PQ {
		ep.Verdict = result.PQReady
	} else {
		ep.Verdict = result.ClassicOnly
	}
}
