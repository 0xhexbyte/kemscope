package guard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// IPLimiter bounds concurrent connections per destination IP. One instance is
// shared process-wide across all jobs (plan R8).
type IPLimiter struct {
	max int
	mu  sync.Mutex
	sem map[netip.Addr]*ipSem
}

type ipSem struct {
	ch   chan struct{}
	refs int
}

// NewIPLimiter returns a limiter allowing max concurrent connections per IP.
func NewIPLimiter(max int) *IPLimiter {
	if max < 1 {
		max = 1
	}
	return &IPLimiter{max: max, sem: map[netip.Addr]*ipSem{}}
}

// Acquire blocks until a slot for ip is free or ctx is done. The returned
// function releases the slot.
func (l *IPLimiter) Acquire(ctx context.Context, ip netip.Addr) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	l.mu.Lock()
	s := l.sem[ip]
	if s == nil {
		s = &ipSem{ch: make(chan struct{}, l.max)}
		l.sem[ip] = s
	}
	s.refs++
	l.mu.Unlock()

	unref := func() {
		l.mu.Lock()
		s.refs--
		if s.refs == 0 {
			delete(l.sem, ip)
		}
		l.mu.Unlock()
	}
	select {
	case s.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-s.ch
				unref()
			})
		}, nil
	case <-ctx.Done():
		unref()
		return nil, ctx.Err()
	}
}

// ErrBudget is returned when a destination's handshake budget is exhausted.
var ErrBudget = errors.New("guard: destination handshake budget exhausted")

// Budget is a process-global per-destination-IP handshake budget over a
// sliding window (plan R7). A nil *Budget is unlimited.
type Budget struct {
	max    int
	window time.Duration
	now    func() time.Time
	mu     sync.Mutex
	hits   map[netip.Addr][]time.Time
}

// NewBudget allows max handshakes per IP per window.
func NewBudget(max int, window time.Duration) *Budget {
	return &Budget{max: max, window: window, now: time.Now, hits: map[netip.Addr][]time.Time{}}
}

// Take consumes one handshake for ip, or returns ErrBudget.
func (b *Budget) Take(ip netip.Addr) error {
	if b == nil || b.max <= 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	cut := now.Add(-b.window)
	h := b.hits[ip]
	i := 0
	for i < len(h) && !h[i].After(cut) {
		i++
	}
	h = h[i:]
	if len(h) >= b.max {
		b.hits[ip] = h
		return ErrBudget
	}
	b.hits[ip] = append(h, now)
	// Opportunistic cleanup to keep the map bounded.
	if len(b.hits) > 10000 {
		for k, v := range b.hits {
			if len(v) == 0 || !v[len(v)-1].After(cut) {
				delete(b.hits, k)
			}
		}
	}
	return nil
}

// OptOut is the list of domains and address ranges whose owners asked not to
// be scanned. It is enforced at discovery (names) and at dial (addresses).
type OptOut struct {
	Domains  []string
	Prefixes []netip.Prefix
}

// ParseOptOut reads one entry per line: a domain (covers all subdomains), an
// IP, or a CIDR. '#' starts a comment.
func ParseOptOut(r io.Reader) (*OptOut, error) {
	o := &OptOut{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(strings.ToLower(line))
		if line == "" {
			continue
		}
		if ps, err := ParsePrefixes(line); err == nil {
			o.Prefixes = append(o.Prefixes, ps...)
			continue
		}
		o.Domains = append(o.Domains, strings.TrimSuffix(strings.TrimPrefix(line, "*."), "."))
	}
	return o, sc.Err()
}

// CoversName reports whether name equals or is under an opted-out domain.
func (o *OptOut) CoversName(name string) bool {
	if o == nil {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, d := range o.Domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}
