// Command kemscope checks hosts for hybrid post-quantum key exchange.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/0xhexbyte/kemscope/internal/discover"
	"github.com/0xhexbyte/kemscope/internal/guard"
	"github.com/0xhexbyte/kemscope/internal/probe"
	"github.com/0xhexbyte/kemscope/internal/report"
	"github.com/0xhexbyte/kemscope/internal/result"
	"github.com/0xhexbyte/kemscope/internal/scan"
	"github.com/0xhexbyte/kemscope/internal/validate"
)

const usage = `usage:
  kemscope scan [flags] <domain>
  kemscope scan [flags] --hosts file.txt
  kemscope selftest
  kemscope version
`

func main() {
	if err := probe.SelfTest(); err != nil {
		fmt.Fprintln(os.Stderr, "kemscope:", err)
		os.Exit(2)
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "selftest":
		fmt.Println("self-test OK: probe A offers X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024")
	case "version":
		fmt.Println("kemscope", result.ScannerVersion)
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	ports := fs.String("p", "443,22", "ports, e.g. 443,8443,22,2222/ssh (22 is ssh, others tls)")
	hostsFile := fs.String("hosts", "", "scan hosts from this file instead of crt.sh discovery")
	allowPrivate := fs.Bool("allow-private", false, "disable the SSRF guard (private/internal addresses)")
	asJSON := fs.Bool("json", false, "write JSON to stdout instead of a table")
	out := fs.String("o", "", "also write JSON to this file")
	conc := fs.Int("concurrency", 64, "concurrent endpoint probes")
	perIP := fs.Int("per-ip", 2, "max concurrent connections per IP")
	maxHosts := fs.Int("max-hosts", 5000, "cap on discovered names")
	noHygiene := fs.Bool("no-hygiene", false, "skip TLS 1.0/1.1 and static-RSA probes")
	ipv6 := fs.Bool("ipv6", false, "probe IPv6 when a host has no IPv4 address")
	resolver := fs.String("resolver", "", "DNS server host:port (default: system resolver)")
	dialTO := fs.Duration("dial-timeout", 5*time.Second, "TCP connect timeout")
	hsTO := fs.Duration("handshake-timeout", 8*time.Second, "handshake timeout")
	noCache := fs.Bool("no-cache", false, "ignore the 24h crt.sh cache")
	verbose := fs.Bool("v", false, "show closed SSH ports")
	fs.Parse(args)
	domain := ""
	if fs.NArg() > 0 {
		domain = fs.Arg(0)
		fs.Parse(fs.Args()[1:])
	}
	ps, err := discover.ParsePorts(*ports)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kemscope:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	g := guard.New()
	if *allowPrivate {
		g = guard.AllowAll()
	}
	pr := probe.NewProber()
	pr.Guard, pr.Limiter = g, guard.NewIPLimiter(*perIP)
	pr.DialTimeout, pr.HandshakeTimeout = *dialTO, *hsTO

	var hosts []discover.HostEntry
	disc := &result.Discovery{}
	switch {
	case *hostsFile != "":
		f, err := os.Open(*hostsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "kemscope:", err)
			return 2
		}
		hosts, err = discover.ParseHostsFile(f)
		f.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "kemscope:", err)
			return 2
		}
		disc.Source = "hosts-file"
	case domain != "":
		d, err := validate.Domain(domain)
		if err != nil {
			fmt.Fprintln(os.Stderr, "kemscope:", err)
			return 2
		}
		domain = d
		cache := &discover.FileCache{Dir: discover.DefaultCacheDir(), TTL: 24 * time.Hour}
		ns, ok := cache.Get(domain)
		disc.Source = "ct (cache)"
		if !ok || *noCache {
			fmt.Fprintf(os.Stderr, "querying Cert Spotter for %s ...\n", domain)
			disc.Source = "certspotter"
			entries, err := (&discover.CertSpotter{APIKey: os.Getenv("KEMSCOPE_CERTSPOTTER_KEY")}).Fetch(ctx, domain)
			if err != nil {
				fmt.Fprintln(os.Stderr, "kemscope: Cert Spotter failed, falling back to crt.sh:", err)
				disc.Source = "crt.sh"
				fmt.Fprintf(os.Stderr, "querying crt.sh for %s (can take a minute) ...\n", domain)
				entries, err = (&discover.Crtsh{}).Fetch(ctx, domain)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "kemscope: CT discovery failed, scanning apex and www only:", err)
				disc.Error = err.Error()
			}
			n := discover.Normalize(entries, domain)
			ns = &n
			if err == nil {
				_ = cache.Put(domain, n)
			}
		}
		names, capped := discover.Select(*ns, domain, *maxHosts)
		disc.Capped, disc.WildcardCert = capped, ns.WildcardCert
		disc.WildcardDNS = discover.WildcardDNS(ctx, discover.NewResolver(*resolver, nil), domain)
		for _, n := range names {
			hosts = append(hosts, discover.HostEntry{Name: n})
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		return 2
	}

	cfg := scan.Config{Prober: pr, Resolver: discover.NewResolver(*resolver, nil), Ports: ps,
		Concurrency: *conc, Hygiene: !*noHygiene, IPv6: *ipv6,
		Progress: func(d, t int) { fmt.Fprintf(os.Stderr, "\rprobing %d/%d endpoints", d, t) }}
	fmt.Fprintf(os.Stderr, "%d names to scan\n", len(hosts))
	res := scan.Run(ctx, cfg, domain, hosts, disc)
	fmt.Fprintln(os.Stderr)

	js, _ := json.MarshalIndent(res, "", "  ")
	if *out != "" {
		if err := os.WriteFile(*out, append(js, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "kemscope:", err)
			return 1
		}
	}
	if *asJSON {
		os.Stdout.Write(append(js, '\n'))
	} else {
		report.Table(os.Stdout, res, *verbose, useColor())
	}
	return 0
}

// useColor reports whether stdout is a terminal that wants colour
// (https://no-color.org).
func useColor() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
