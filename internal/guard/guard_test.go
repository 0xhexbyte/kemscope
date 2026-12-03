package guard

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// lastAddr returns the last address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func TestEveryDeniedRangeBlocked(t *testing.T) {
	g := New()
	ranges := []string{
		// v4 (R6)
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		// v6 (R6)
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	}
	for _, r := range ranges {
		p := netip.MustParsePrefix(r)
		first := p.Masked().Addr()
		last := lastAddr(p)
		mid := first.Next()
		for _, a := range []netip.Addr{first, mid, last} {
			if !p.Contains(a) {
				continue // e.g. ::/128 has a single address
			}
			if err := g.Check(a); err == nil || !IsBlocked(err) {
				t.Errorf("%s (in %s) allowed, want blocked", a, r)
			}
		}
	}
}

func TestAllowedNeighbours(t *testing.T) {
	g := New()
	for _, s := range []string{
		"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0",
		"126.255.255.255", "128.0.0.0", "169.253.255.255", "169.255.0.0", "172.15.255.255",
		"172.32.0.0", "192.0.1.255", "192.0.3.0", "192.88.98.255", "192.167.255.255",
		"192.169.0.0", "198.17.255.255", "198.20.0.0", "203.0.112.255", "223.255.255.255",
		"104.16.0.1", "20.0.0.1",
		"2606:4700::1111", "2a00:1450:4001::1", "2001:4860:4860::8888", "2003::1",
	} {
		if err := g.Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s blocked: %v", s, err)
		}
	}
}

func TestIPv4MappedIPv6(t *testing.T) {
	g := New()
	for _, s := range []string{"::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254", "::ffff:192.168.0.1", "::ffff:0.0.0.0"} {
		if err := g.Check(netip.MustParseAddr(s)); !IsBlocked(err) {
			t.Errorf("%s allowed", s)
		}
	}
	// A mapped public address is the public IPv4 address after Unmap.
	if err := g.Check(netip.MustParseAddr("::ffff:1.1.1.1")); err != nil {
		t.Errorf("::ffff:1.1.1.1 blocked: %v", err)
	}
}

func Test6to4(t *testing.T) {
	g := New()
	// 2002:7f00:0001:: embeds 127.0.0.1; 2002:0a00:0001:: embeds 10.0.0.1.
	for _, s := range []string{"2002:7f00:1::1", "2002:a00:1::", "2002:a9fe:a9fe::1"} {
		err := g.Check(netip.MustParseAddr(s))
		if !IsBlocked(err) {
			t.Fatalf("%s allowed", s)
		}
		if !strings.Contains(err.Error(), "6to4") {
			t.Errorf("%s: error %q does not mention embedded address", s, err)
		}
	}
	// The whole 6to4 range is denied even with a public embedded address.
	if err := g.Check(netip.MustParseAddr("2002:808:808::1")); !IsBlocked(err) {
		t.Error("2002:808:808::1 allowed")
	}
}

func TestMetadataAndZones(t *testing.T) {
	g := New()
	for _, s := range []string{"169.254.169.254", "fe80::1%en0", "fd00:ec2::254"} {
		if err := g.Check(netip.MustParseAddr(s)); !IsBlocked(err) {
			t.Errorf("%s allowed", s)
		}
	}
	if err := g.Check(netip.Addr{}); !IsBlocked(err) {
		t.Error("zero addr allowed")
	}
}

func TestExtraPrefixes(t *testing.T) {
	extra, err := ParsePrefixes("203.0.114.0/24, 8.8.4.4 2606:4700:10::/48")
	if err != nil {
		t.Fatal(err)
	}
	g := New(extra...)
	for _, s := range []string{"203.0.114.7", "8.8.4.4", "2606:4700:10::1"} {
		if err := g.Check(netip.MustParseAddr(s)); !IsBlocked(err) {
			t.Errorf("%s allowed", s)
		}
	}
	if err := g.Check(netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Error(err)
	}
}

func TestControl(t *testing.T) {
	g := New()
	cases := map[string]bool{ // address -> allowed
		"1.1.1.1:443":         true,
		"127.0.0.1:443":       false,
		"[::1]:22":            false,
		"[::ffff:10.0.0.1]:1": false,
		"[2606:4700::1]:443":  true,
		"bogus":               false,
	}
	for addr, ok := range cases {
		err := g.Control(context.Background(), "tcp4", addr, nil)
		if (err == nil) != ok {
			t.Errorf("Control(%s) err=%v, want allowed=%v", addr, err, ok)
		}
	}
	if err := g.Control(context.Background(), "unix", "1.1.1.1:1", nil); err == nil {
		t.Error("unix network allowed")
	}
	if err := AllowAll().Control(context.Background(), "tcp", "127.0.0.1:1", nil); err != nil {
		t.Errorf("AllowAll blocked: %v", err)
	}
	var nilGuard *Guard
	if !nilGuard.Disabled() {
		t.Error("nil guard should be disabled")
	}
}

func TestDialerBlocksLoopback(t *testing.T) {
	d := New().Dialer(netDialer())
	_, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:9")
	if !IsBlocked(err) {
		t.Fatalf("dial loopback: %v, want blocked", err)
	}
}

func TestBudget(t *testing.T) {
	b := NewBudget(3, time.Hour)
	now := time.Unix(1000, 0)
	b.now = func() time.Time { return now }
	ip := netip.MustParseAddr("1.2.3.4")
	for i := 0; i < 3; i++ {
		if err := b.Take(ip); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Take(ip); err != ErrBudget {
		t.Fatalf("4th take: %v", err)
	}
	if err := b.Take(netip.MustParseAddr("1.2.3.5")); err != nil {
		t.Fatal("other IP should have its own budget")
	}
	now = now.Add(61 * time.Minute)
	if err := b.Take(ip); err != nil {
		t.Fatalf("after window: %v", err)
	}
	var nb *Budget
	if nb.Take(ip) != nil {
		t.Fatal("nil budget should be unlimited")
	}
}

func TestIPLimiter(t *testing.T) {
	l := NewIPLimiter(2)
	ip := netip.MustParseAddr("1.2.3.4")
	ctx := context.Background()
	r1, _ := l.Acquire(ctx, ip)
	r2, _ := l.Acquire(ctx, ip)
	tctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(tctx, ip); err == nil {
		t.Fatal("third acquire should block")
	}
	other, err := l.Acquire(tctx, netip.MustParseAddr("5.6.7.8"))
	if err != nil {
		t.Fatal("other IP should not be limited")
	}
	other()
	r1()
	r1() // double release is a no-op
	r3, err := l.Acquire(ctx, ip)
	if err != nil {
		t.Fatal(err)
	}
	r2()
	r3()
	if len(l.sem) != 0 {
		t.Errorf("limiter leaked %d entries", len(l.sem))
	}
}

func TestOptOut(t *testing.T) {
	o, err := ParseOptOut(strings.NewReader("# comment\nExample.COM\n*.other.org.\n198.51.100.7\n2001:db8::/32 # doc\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "notexample.com": false,
		"a.other.org": true, "other.org": true, "org": false,
	} {
		if got := o.CoversName(name); got != want {
			t.Errorf("CoversName(%s)=%v", name, got)
		}
	}
	if len(o.Prefixes) != 2 {
		t.Errorf("prefixes = %v", o.Prefixes)
	}
}

func netDialer() net.Dialer { return net.Dialer{Timeout: time.Second} }
