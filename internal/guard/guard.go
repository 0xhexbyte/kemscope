// Package guard implements the SSRF address policy (plan R6), the per-IP
// concurrency limiter (R8), the per-destination handshake budget (R7) and the
// opt-out list.
package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// ErrBlocked is returned (wrapped) when an address is refused by the guard.
var ErrBlocked = errors.New("guard: destination address not allowed")

// IsBlocked reports whether err was caused by the guard.
func IsBlocked(err error) bool { return errors.Is(err, ErrBlocked) }

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Denied ranges from plan R6.
var (
	deniedV4 = mustPrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	)
	deniedV6 = mustPrefixes(
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	)
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// Guard decides whether an address may be dialled. The zero value is not
// usable; use New or AllowAll.
type Guard struct {
	extra    []netip.Prefix
	disabled bool
}

// New returns a guard enforcing the R6 ranges plus the extra denied prefixes
// (own egress IP, own VPC ranges, opt-out CIDRs).
func New(extra ...netip.Prefix) *Guard {
	return &Guard{extra: extra}
}

// AllowAll returns a disabled guard (CLI --allow-private, dev override).
func AllowAll() *Guard { return &Guard{disabled: true} }

// Disabled reports whether the guard lets everything through.
func (g *Guard) Disabled() bool { return g == nil || g.disabled }

// Check returns nil if addr may be dialled.
func (g *Guard) Check(addr netip.Addr) error {
	if g.Disabled() {
		return nil
	}
	return g.check(addr, 0)
}

func (g *Guard) check(addr netip.Addr, depth int) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlocked)
	}
	addr = addr.WithZone("").Unmap()
	if !addr.IsGlobalUnicast() {
		return fmt.Errorf("%w: %s is not global unicast", ErrBlocked, addr)
	}
	list := deniedV4
	if addr.Is6() {
		list = deniedV6
	}
	for _, p := range list {
		if p.Contains(addr) {
			// 6to4: also report the embedded IPv4 address for clarity; the
			// whole 2002::/16 range is denied regardless.
			if p == sixToFour && depth == 0 {
				b := addr.As16()
				v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
				if err := g.check(v4, 1); err != nil {
					return fmt.Errorf("%w: 6to4 %s embeds denied %s", ErrBlocked, addr, v4)
				}
			}
			return fmt.Errorf("%w: %s is in %s", ErrBlocked, addr, p)
		}
	}
	for _, p := range g.extra {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s is in configured deny/opt-out range %s", ErrBlocked, addr, p)
		}
	}
	return nil
}

// Control is a net.Dialer.ControlContext hook. It checks the final socket
// address, which defeats DNS rebinding and CNAME tricks: whatever name was
// resolved, the kernel only connects to an address that passed the check.
func (g *Guard) Control(_ context.Context, network, address string, _ syscall.RawConn) error {
	if g.Disabled() {
		return nil
	}
	if !strings.HasPrefix(network, "tcp") && !strings.HasPrefix(network, "udp") {
		return fmt.Errorf("%w: network %q", ErrBlocked, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable address %q", ErrBlocked, address)
	}
	return g.Check(ap.Addr())
}

// Dialer returns a net.Dialer whose every connection goes through Control.
func (g *Guard) Dialer(base net.Dialer) *net.Dialer {
	d := base
	d.ControlContext = g.Control
	return &d
}

// ParsePrefixes parses a comma/space/newline separated list of CIDRs or bare
// IPs.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}
