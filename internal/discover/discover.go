// Package discover finds hosts for a domain: crt.sh (plan R9) with a 24h
// cache, DNS resolution, wildcard detection, and --hosts files.
package discover

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CTEntry is one crt.sh JSON row (fields used by kemscope).
type CTEntry struct {
	NameValue      string `json:"name_value"`
	NotBefore      string `json:"not_before"`
	EntryTimestamp string `json:"entry_timestamp"`
}

// Crtsh queries crt.sh.
type Crtsh struct {
	BaseURL string // default https://crt.sh/
	HTTP    *http.Client
	Retries int
	// Backoff is the base wait between attempts; it doubles each retry.
	// crt.sh answers slow queries with fast 502s, so this must be seconds.
	Backoff time.Duration
}

// Fetch returns the unexpired, deduplicated certificate entries for *.domain.
func (c *Crtsh) Fetch(ctx context.Context, domain string) ([]CTEntry, error) {
	base := c.BaseURL
	if base == "" {
		base = "https://crt.sh/"
	}
	hc := c.HTTP
	if hc == nil {
		// A query for a mid-sized domain routinely takes 30-50s on crt.sh.
		hc = &http.Client{Timeout: 120 * time.Second}
	}
	u := base + "?q=" + url.QueryEscape("%."+domain) + "&output=json&exclude=expired&deduplicate=Y"
	retries := c.Retries
	if retries == 0 {
		retries = 5
	}
	backoff := c.Backoff
	if backoff == 0 {
		backoff = 5 * time.Second
	}
	var lastErr error
	for i := 0; i < retries; i++ {
		if i > 0 {
			select {
			case <-time.After(backoff << (i - 1)):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("User-Agent", "kemscope/0.1 (+post-quantum readiness scanner)")
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var out []CTEntry
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("crt.sh: HTTP %d", resp.StatusCode)
			resp.Body.Close()
			continue
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(&out)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("crt.sh: decode: %w", err)
			continue
		}
		return out, nil
	}
	return nil, lastErr
}

// Name is a candidate hostname with the most recent issuance seen for it.
type Name struct {
	Name     string    `json:"name"`
	LastSeen time.Time `json:"lastSeen"`
}

// Names is the normalised discovery output.
type Names struct {
	Names        []Name `json:"names"`
	WildcardCert bool   `json:"wildcardCert"`
}

func parseTime(s string) time.Time {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func validName(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// Normalize splits newline-separated name_value fields, lowercases, strips
// "*.", keeps names at or under domain, dedupes, and records wildcards.
func Normalize(entries []CTEntry, domain string) Names {
	seen := map[string]time.Time{}
	var out Names
	for _, e := range entries {
		t := parseTime(e.NotBefore)
		if et := parseTime(e.EntryTimestamp); et.After(t) {
			t = et
		}
		for _, n := range strings.Split(e.NameValue, "\n") {
			n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
			if strings.HasPrefix(n, "*.") {
				n = n[2:]
				if n == domain || strings.HasSuffix(n, "."+domain) {
					out.WildcardCert = true
				}
			}
			if !(n == domain || strings.HasSuffix(n, "."+domain)) || !validName(n) {
				continue
			}
			if old, ok := seen[n]; !ok || t.After(old) {
				seen[n] = t
			}
		}
	}
	for n, t := range seen {
		out.Names = append(out.Names, Name{n, t})
	}
	return out
}

// Select orders names by most recent issuance, always puts the apex and www
// first, and caps the list at max (0 = no cap).
func Select(ns Names, domain string, max int) (names []string, capped bool) {
	list := append([]Name(nil), ns.Names...)
	sort.Slice(list, func(i, j int) bool {
		if !list[i].LastSeen.Equal(list[j].LastSeen) {
			return list[i].LastSeen.After(list[j].LastSeen)
		}
		return list[i].Name < list[j].Name
	})
	names = []string{domain, "www." + domain}
	for _, n := range list {
		if n.Name != domain && n.Name != "www."+domain {
			names = append(names, n.Name)
		}
	}
	if max > 0 && len(names) > max {
		return names[:max], true
	}
	return names, false
}

// FileCache is a 24h on-disk cache for crt.sh results.
type FileCache struct {
	Dir string
	TTL time.Duration
}

// DefaultCacheDir is ~/Library/Caches/kemscope (or OS equivalent).
func DefaultCacheDir() string {
	d, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "kemscope", "crtsh")
}

// Get returns cached names for domain if fresh.
func (c *FileCache) Get(domain string) (*Names, bool) {
	if c == nil || c.Dir == "" {
		return nil, false
	}
	p := filepath.Join(c.Dir, domain+".json")
	st, err := os.Stat(p)
	if err != nil || time.Since(st.ModTime()) > c.TTL {
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var n Names
	if json.Unmarshal(b, &n) != nil {
		return nil, false
	}
	return &n, true
}

// Put stores names for domain.
func (c *FileCache) Put(domain string, n Names) error {
	if c == nil || c.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(n)
	return os.WriteFile(filepath.Join(c.Dir, domain+".json"), b, 0o600)
}

// NewResolver returns a resolver that queries server (host:port) through
// dialer; empty server means the system resolver.
func NewResolver(server string, dialer *net.Dialer) *net.Resolver {
	if server == "" {
		return net.DefaultResolver
	}
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 5 * time.Second}
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, server)
	}}
}

// Resolved holds the addresses of one name.
type Resolved struct {
	Name   string
	V4, V6 []netip.Addr
	Err    error
}

func sortAddrs(a []netip.Addr) []netip.Addr {
	sort.Slice(a, func(i, j int) bool { return a[i].Less(a[j]) })
	return a
}

// Resolve looks up A and AAAA for one name.
func Resolve(ctx context.Context, r *net.Resolver, name string) Resolved {
	res := Resolved{Name: name}
	v4, err4 := r.LookupNetIP(ctx, "ip4", name)
	v6, err6 := r.LookupNetIP(ctx, "ip6", name)
	for _, a := range v4 {
		res.V4 = append(res.V4, a.Unmap())
	}
	res.V6 = v6
	sortAddrs(res.V4)
	sortAddrs(res.V6)
	if len(res.V4) == 0 && len(res.V6) == 0 {
		res.Err = err4
		if res.Err == nil {
			res.Err = err6
		}
		if res.Err == nil {
			res.Err = fmt.Errorf("no addresses for %s", name)
		}
	}
	return res
}

// ResolveAll resolves names concurrently, preserving order.
func ResolveAll(ctx context.Context, r *net.Resolver, names []string, concurrency int) []Resolved {
	if concurrency < 1 {
		concurrency = 16
	}
	out := make([]Resolved, len(names))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			out[i] = Resolve(ctx, r, n)
			<-sem
		}()
	}
	wg.Wait()
	return out
}

// WildcardDNS reports whether a random label under domain resolves.
func WildcardDNS(ctx context.Context, r *net.Resolver, domain string) bool {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	res := Resolve(ctx, r, "kemscope-"+hex.EncodeToString(b)+"."+domain)
	return res.Err == nil
}

// PortSpec is a port and protocol ("tls" or "ssh").
type PortSpec struct {
	Port  int
	Proto string
}

func (p PortSpec) String() string { return strconv.Itoa(p.Port) + "/" + p.Proto }

// ParsePorts parses "443,8443,22,2222/ssh". Port 22 defaults to ssh, all
// others to tls.
func ParsePorts(s string) ([]PortSpec, error) {
	var out []PortSpec
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		num, proto, _ := strings.Cut(f, "/")
		n, err := strconv.Atoi(num)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("bad port %q", f)
		}
		switch proto {
		case "":
			proto = "tls"
			if n == 22 {
				proto = "ssh"
			}
		case "tls", "ssh":
		default:
			return nil, fmt.Errorf("bad protocol %q (want tls or ssh)", proto)
		}
		out = append(out, PortSpec{n, proto})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports")
	}
	return out, nil
}

// HostEntry is one line of a --hosts file.
type HostEntry struct {
	Name  string
	IP    netip.Addr // optional pinned address
	Ports []PortSpec // optional; overrides -p
}

// ParseHostsFile reads lines of the form
//
//	name[:ports] [ip]     e.g.  app.internal  |  lab.test:8443,2222/ssh 127.0.0.1  |  10.0.0.5
//
// '#' starts a comment.
func ParseHostsFile(r io.Reader) ([]HostEntry, error) {
	var out []HostEntry
	sc := bufio.NewScanner(r)
	ln := 0
	for sc.Scan() {
		ln++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) > 2 {
			return nil, fmt.Errorf("line %d: too many fields", ln)
		}
		var e HostEntry
		target := f[0]
		if a, err := netip.ParseAddr(target); err == nil {
			e.Name, e.IP = a.String(), a
		} else {
			host, ports := target, ""
			if strings.HasPrefix(target, "[") {
				end := strings.Index(target, "]")
				if end < 0 {
					return nil, fmt.Errorf("line %d: bad target %q", ln, target)
				}
				host, ports = target[1:end], strings.TrimPrefix(target[end+1:], ":")
			} else if h, p, ok := strings.Cut(target, ":"); ok {
				host, ports = h, p
			}
			e.Name = strings.TrimSuffix(strings.ToLower(host), ".")
			if a, err := netip.ParseAddr(e.Name); err == nil {
				e.IP = a
			}
			if ports != "" {
				ps, err := ParsePorts(ports)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", ln, err)
				}
				e.Ports = ps
			}
		}
		if len(f) == 2 {
			a, err := netip.ParseAddr(f[1])
			if err != nil {
				return nil, fmt.Errorf("line %d: bad IP %q", ln, f[1])
			}
			e.IP = a.Unmap()
		}
		if e.Name == "" {
			return nil, fmt.Errorf("line %d: empty host", ln)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
