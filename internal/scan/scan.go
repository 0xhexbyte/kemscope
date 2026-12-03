// Package scan orchestrates resolution and probing for a list of hosts.
package scan

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/redteampartners/kemscope/internal/classify"
	"github.com/redteampartners/kemscope/internal/discover"
	"github.com/redteampartners/kemscope/internal/guard"
	"github.com/redteampartners/kemscope/internal/probe"
	"github.com/redteampartners/kemscope/internal/result"
)

// Config controls a scan.
type Config struct {
	Prober              *probe.Prober
	Resolver            *net.Resolver
	Ports               []discover.PortSpec
	Concurrency         int
	Hygiene             bool
	HygieneMinRemaining time.Duration
	IPv6                bool
	OptOut              *guard.OptOut
	Progress            func(done, total int)
}

type task struct {
	host int
	name string
	ip   netip.Addr
	port discover.PortSpec
	skip string // reason, if not probed
}

// shared dedupes name-independent work per ip:port within one scan: SSH
// results and TLS connect failures.
type shared struct {
	once sync.Once
	done chan struct{}
	ep   result.Endpoint
}

// Run resolves (where not pinned) and probes the hosts.
func Run(ctx context.Context, cfg Config, domain string, hosts []discover.HostEntry, disc *result.Discovery) *result.Result {
	start := time.Now()
	res := &result.Result{SchemaVersion: result.SchemaVersion, ScannerVersion: result.ScannerVersion,
		Domain: domain, ScannedAt: start.UTC(), Discovery: disc}
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 64
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}

	// Opt-out and resolution.
	var keep []discover.HostEntry
	for _, h := range hosts {
		if cfg.OptOut.CoversName(h.Name) {
			if disc != nil {
				disc.OptedOut++
			}
			continue
		}
		keep = append(keep, h)
	}
	var toResolve []string
	for _, h := range keep {
		if !h.IP.IsValid() {
			toResolve = append(toResolve, h.Name)
		}
	}
	resolved := map[string]discover.Resolved{}
	for _, r := range discover.ResolveAll(ctx, cfg.Resolver, toResolve, cfg.Concurrency) {
		resolved[r.Name] = r
	}
	if disc != nil {
		disc.Names = len(hosts)
	}

	var tasks []task
	for _, h := range keep {
		var v4, v6 []netip.Addr
		if h.IP.IsValid() {
			if h.IP.Unmap().Is4() {
				v4 = []netip.Addr{h.IP.Unmap()}
			} else {
				v6 = []netip.Addr{h.IP}
			}
		} else if r := resolved[h.Name]; r.Err == nil {
			v4, v6 = r.V4, r.V6
		} else {
			if disc != nil {
				disc.Unresolved++
			}
			continue
		}
		host := result.Host{Name: h.Name, Provider: classify.ProviderGeneric, Fixes: []string{}}
		for _, a := range v4 {
			host.IPs = append(host.IPs, a.String())
		}
		for _, a := range v6 {
			host.IPv6 = append(host.IPv6, a.String())
		}
		if host.IPs == nil {
			host.IPs = []string{}
		}
		res.Hosts = append(res.Hosts, host)
		ports := cfg.Ports
		if len(h.Ports) > 0 {
			ports = h.Ports
		}
		for _, p := range ports {
			t := task{host: len(res.Hosts) - 1, name: h.Name, port: p}
			switch {
			case len(v4) > 0:
				t.ip = v4[0]
			case len(v6) > 0 && cfg.IPv6:
				t.ip = v6[0]
			default:
				t.skip = result.ReasonIPv6Only
				if len(v6) > 0 {
					t.ip = v6[0]
				}
			}
			tasks = append(tasks, t)
		}
	}
	if disc != nil {
		disc.Resolved = len(res.Hosts)
	}

	eps := make([]result.Endpoint, len(tasks))
	var mu sync.Mutex
	sh := map[string]*shared{}
	getShared := func(key string) (*shared, bool) {
		mu.Lock()
		defer mu.Unlock()
		s, ok := sh[key]
		if !ok {
			s = &shared{done: make(chan struct{})}
			sh[key] = s
		}
		return s, !ok
	}
	var done int
	ch := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				eps[i] = runTask(ctx, cfg, tasks[i], getShared)
				mu.Lock()
				done++
				d := done
				mu.Unlock()
				if cfg.Progress != nil {
					cfg.Progress(d, len(tasks))
				}
			}
		}()
	}
	for i := range tasks {
		ch <- i
	}
	close(ch)
	wg.Wait()

	for i, t := range tasks {
		h := &res.Hosts[t.host]
		h.Endpoints = append(h.Endpoints, eps[i])
		if eps[i].Reason == result.ReasonDeadline {
			res.Partial = true
		}
	}
	for i := range res.Hosts {
		h := &res.Hosts[i]
		var ip netip.Addr
		issuer := ""
		for _, e := range h.Endpoints {
			if e.Proto == "tls" {
				ip, _ = netip.ParseAddr(e.IP)
				if e.Cert != nil {
					issuer = e.Cert.Issuer
					break
				}
			}
		}
		h.Provider, h.EdgeOnly = classify.Provider(ip, issuer)
	}
	sort.SliceStable(res.Hosts, func(i, j int) bool { return res.Hosts[i].Name < res.Hosts[j].Name })
	if ctx.Err() != nil {
		res.Partial = true
	}
	res.Summarize()
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func runTask(ctx context.Context, cfg Config, t task, getShared func(string) (*shared, bool)) result.Endpoint {
	if t.skip != "" {
		return result.Endpoint{Port: t.port.Port, Proto: t.port.Proto, IP: t.ip.String(), Verdict: result.Skipped, Reason: t.skip}
	}
	if ctx.Err() != nil {
		return result.Endpoint{Port: t.port.Port, Proto: t.port.Proto, IP: t.ip.String(), Verdict: result.Skipped, Reason: result.ReasonDeadline}
	}
	key := netip.AddrPortFrom(t.ip, uint16(t.port.Port)).String()
	if t.port.Proto == "ssh" {
		s, _ := getShared("ssh " + key)
		s.once.Do(func() {
			s.ep = cfg.Prober.ProbeSSH(ctx, t.ip, t.port.Port)
			close(s.done)
		})
		<-s.done
		return s.ep
	}
	hygiene := cfg.Hygiene
	if d, ok := ctx.Deadline(); ok && time.Until(d) < cfg.HygieneMinRemaining {
		hygiene = false
	}
	s, first := getShared("tls " + key)
	if !first {
		<-s.done
		if s.ep.Reason == result.ReasonConnectFailed {
			return s.ep
		}
		return cfg.Prober.ProbeTLS(ctx, t.name, t.ip, t.port.Port, probe.TLSOptions{Hygiene: hygiene})
	}
	ep := cfg.Prober.ProbeTLS(ctx, t.name, t.ip, t.port.Port, probe.TLSOptions{Hygiene: hygiene})
	s.ep = ep
	close(s.done)
	return ep
}
