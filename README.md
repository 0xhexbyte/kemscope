# kemscope

**Find out which of your servers are ready for post-quantum key exchange, and which aren't.**

Give kemscope a domain. It finds every public host from Certificate Transparency logs, then
handshakes with each one over TLS and SSH to see whether it negotiates **hybrid ML-KEM**
(`X25519MLKEM768`, standardised by NIST in FIPS 203). For each endpoint you get a verdict and
the evidence behind it.

<p align="center">
  <img src="docs/img/testlab-run.svg" alt="kemscope scanning the bundled testlab: one server per verdict" width="100%">
</p>

<sub>The screenshot is a real run against the bundled [testlab](#testlab): seven local servers,
one for each verdict kemscope can return.</sub>

---

## Why this matters

Attackers can record encrypted traffic today and decrypt it once a large quantum computer
exists. This is "harvest now, decrypt later". The key exchange is the part that a future
quantum computer breaks, so it's the first thing to migrate. Browsers, Cloudflare, Go 1.24+,
OpenSSL 3.5+ and OpenSSH 10 already speak hybrid ML-KEM. kemscope tells you which of your
endpoints don't yet.

## What makes it different

- **It separates "accepts" from "prefers".** Many scanners only ask "can this server do
  post-quantum?". kemscope also offers a browser-like handshake (ML-KEM + X25519 key shares)
  and records which one the server *chooses*. A server that supports ML-KEM but picks X25519
  protects nobody.
- **It detects middleboxes.** A post-quantum ClientHello is around 1.4 KB, and some
  firewalls and load balancers silently drop handshakes that large. kemscope re-tests with a
  classic handshake padded to the same size and reports `pq-intolerant`. That tells you to
  fix the network device, not the server.
- **It reads the wire, not just the API.** A recording connection parses the TLS records
  themselves. That gives the exact alert code, whether a HelloRetryRequest happened, the
  negotiated group and the ClientHello size. Go's `crypto/tls` doesn't expose all of these.
- **It checks SSH too.** It reads the server's `KEXINIT` before authentication and looks for
  `mlkem768x25519-sha256` and `sntrup761x25519-sha512`. It also records strict-kex (the
  Terrapin mitigation) and the server banner.
- **It reports TLS hygiene alongside.** It flags TLS 1.0, TLS 1.1 and static-RSA key exchange
  (no forward secrecy), plus certificate expiry and chain problems.
- **It's safe to point at the internet.** An SSRF guard enforced at the socket blocks
  private, loopback, link-local, CGNAT, NAT64, 6to4, Teredo and documentation ranges, and is
  immune to DNS rebinding. It also has per-IP concurrency limits and a per-destination
  handshake budget.
- **It's validated against a reference.** On a real 48-name production domain, kemscope's
  results matched [areyouquantumsafe.com](https://areyouquantumsafe.com) host for host: the
  same 42 hosts checked, the same 24 PQ-ready, the same 18 classic-only.

## Verdicts

| Verdict | Meaning | Counts as ready? |
|---|---|---|
| `pq-ready` | Completes a handshake offering only hybrid PQ groups, **and** picks ML-KEM when offered both | ✅ |
| `pq-accepted-not-preferred` | Supports ML-KEM, but picks classic X25519 when a client offers both | ❌ |
| `classic-only` | Rejects post-quantum groups and falls back to X25519 / P-256. The reason can be `tls12-only`, `legacy-only` or `pq-codepoint-intolerant` | ❌ |
| `pq-intolerant` | PQ handshakes time out or reset while a same-size classic handshake also fails: a middlebox is dropping large ClientHellos | ❌ |
| `unreachable` | Nothing answered on that port | n/a |

The domain score is the share of answering endpoints that are `pq-ready`.

## How it works

```
domain ─► discover ─► resolve ─► probe every host:port ─► classify ─► table / JSON
          Cert Spotter  A/AAAA    TLS: A, B, C, padded C
          (crt.sh       wildcard  hygiene: TLS1.0, 1.1, RSA kex
           fallback)    detection SSH: banner + KEXINIT
```

| Probe | ClientHello | What it answers |
|---|---|---|
| **A** PQ-only | TLS 1.3, groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | Can the server do post-quantum key exchange at all? |
| **B** browser-like | `X25519MLKEM768` + `X25519` key shares, plus `P-256` | What does it pick for real clients? |
| **C** classic | `X25519`, `P-256`, `P-384`, TLS 1.2 + 1.3 | What does it fall back to? Is the host alive? |
| **C′** padded | Probe C padded to ~1500 bytes | Is a middlebox dropping large handshakes? |

All probes for one endpoint go to the same resolved IP, with SNI set to the hostname. They
use Go's own `crypto/tls`, and a startup self-test confirms that all three hybrid groups
really appear in the ClientHello.

## Install

Requires **Go 1.26+**.

```sh
go install github.com/0xhexbyte/kemscope/cmd/kemscope@latest
```

Or build from source:

```sh
git clone https://github.com/0xhexbyte/kemscope && cd kemscope
go build -o kemscope ./cmd/kemscope
./kemscope selftest
```

## Usage

```sh
# Discover every public host for a domain and check 443 (TLS) and 22 (SSH)
kemscope scan example.com

# Extra ports: 22 is SSH, everything else TLS; force a protocol with /ssh or /tls
kemscope scan example.com -p 443,8443,993,2222/ssh

# Your own host list, e.g. internal servers that never appear in CT logs
kemscope scan --hosts targets.txt --allow-private

# Machine-readable output
kemscope scan example.com --json | jq '.summary'
kemscope scan example.com -o results.json
```

`--hosts` file format: one target per line, with optional ports and a pinned IP.

```
app.internal
api.internal:443,8443
bastion.internal:22/ssh 10.0.4.12
10.0.9.7
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `-p` | `443,22` | Ports to check (`22` = SSH, others TLS; `port/ssh` or `port/tls` to force) |
| `--hosts` | | Scan targets from a file instead of CT discovery |
| `--allow-private` | `false` | Disable the SSRF guard so private/internal addresses can be scanned |
| `--json` | `false` | Print JSON instead of a table |
| `-o` | | Also write JSON to this file |
| `--concurrency` | `64` | Concurrent endpoint probes |
| `--per-ip` | `2` | Max concurrent connections to any single IP |
| `--max-hosts` | `5000` | Cap on discovered names (most recently issued first) |
| `--no-hygiene` | `false` | Skip the TLS 1.0 / 1.1 / static-RSA probes |
| `--ipv6` | `false` | Probe IPv6 when a host has no IPv4 address |
| `--resolver` | system | DNS server `host:port` |
| `--dial-timeout` | `5s` | TCP connect timeout |
| `--handshake-timeout` | `8s` | Handshake timeout |
| `--no-cache` | `false` | Ignore the 24-hour discovery cache |
| `-v` | `false` | Also show closed SSH ports |

### Environment

| Variable | Purpose |
|---|---|
| `KEMSCOPE_CERTSPOTTER_KEY` | Cert Spotter API key. Optional; it raises the small unauthenticated quota. |
| `NO_COLOR` | Disable coloured output ([no-color.org](https://no-color.org)). |

### Host discovery

kemscope asks [Cert Spotter](https://sslmate.com/certspotter/) for every unexpired
certificate issued for the domain and its subdomains, paging through all results. If that
fails, it falls back to [crt.sh](https://crt.sh), with a long timeout and exponential backoff,
since crt.sh is slow for large domains and lags on indexing new certificates. Results are
cached for 24 hours. Names that don't resolve are counted and skipped. Wildcard certificates
and wildcard DNS are flagged, because they can hide hosts that CT logs never name.

## JSON output

```json
{
  "schemaVersion": 1,
  "domain": "example.com",
  "summary": { "endpoints": 42, "pqReady": 24, "pqAcceptedNotPreferred": 0,
               "classicOnly": 18, "pqIntolerant": 0, "unreachable": 0, "score": 57 },
  "discovery": { "source": "certspotter", "names": 48, "resolved": 42, "unresolved": 6 },
  "hosts": [{
    "name": "api.example.com", "ips": ["203.0.113.10"], "provider": "generic",
    "endpoints": [{
      "port": 443, "proto": "tls", "verdict": "classic-only",
      "pqGroup": null, "preferredGroup": "X25519", "version": "TLS1.3",
      "probes": [{ "probe": "A", "alert": 40, "hrr": false, "clientHelloBytes": 1460 }],
      "hygiene": { "tls10": false, "tls11": false, "rsaKex": false },
      "cert": { "issuer": "…", "key": "RSA-2048", "notAfter": "…", "chainValid": true }
    }]
  }]
}
```

Every endpoint keeps its per-probe evidence (group, version, alert code, HelloRetryRequest,
error class, ClientHello size), so you can see *why* a verdict was reached.

## Testlab

`testlab/` is a Docker Compose lab with one server per verdict, all bound to `127.0.0.1`:

| Service | Port | Server | Expected verdict |
|---|---|---|---|
| `pq-ready` | 8441 | nginx + OpenSSL 3.5 | `pq-ready` |
| `not-preferred` | 8442 | nginx + OpenSSL 3.5, `X25519/X25519MLKEM768` | `pq-accepted-not-preferred` |
| `classic` | 8443 | nginx + OpenSSL 3.0 | `classic-only` |
| `legacy` | 8444 | nginx with TLS 1.0/1.1 + static RSA | `classic-only` + hygiene flags |
| `intolerant` | 8445 | proxy that stalls ClientHellos > 1200 bytes | `pq-intolerant` |
| `ssh-pq` | 2231 | OpenSSH 10.0 | `pq-ready` |
| `ssh-classic` | 2232 | OpenSSH 8.4 | `classic-only` |

```sh
cd testlab
OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl ./gen-certs.sh   # any OpenSSL 3.x
docker compose -p kemscope-lab up -d
kemscope scan --hosts lab.hosts --allow-private
docker compose -p kemscope-lab down
```

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

Unit tests run real Go TLS servers in-process to cover every verdict path: HelloRetryRequest,
alerts, timeouts, resets, size- and codepoint-intolerant middleboxes, the SSRF guard's ranges
and budgets, and the CT parsing.

```
cmd/kemscope/        CLI
internal/discover/   Cert Spotter + crt.sh, normalisation, DNS, hosts files
internal/probe/      TLS probes A/B/C/C′, hygiene, certificate, SSH KEXINIT, self-test
internal/tlsrec/     recording net.Conn that parses TLS records off the wire
internal/classify/   verdict precedence, provider detection
internal/guard/      SSRF guard, per-IP limiter, destination budget, opt-out list
internal/validate/   domain input validation (IDNA, public-suffix aware)
internal/scan/       scan engine
internal/report/     terminal table
testlab/             Docker lab + ClientHello-dropping middlebox
```

## Limitations

- **Key exchange only.** Certificates and signatures are still RSA/ECDSA everywhere, since no
  public CA issues post-quantum certificates yet. kemscope reports them but doesn't score
  them.
- **Point in time.** A result describes the servers at scan time.
- **CDN edges.** For Cloudflare-fronted hosts, only the visitor-to-edge hop is tested. The
  edge-to-origin hop is invisible from outside; scan the origins directly with `--hosts`.
- **Accepts vs. used.** A `pq-ready` server still needs a client that offers ML-KEM. Check
  your mobile apps, SDKs and API partners too.

## Roadmap

- [x] Discovery, TLS + SSH probes, verdicts, hygiene, table + JSON, SSRF guard
- [x] Docker testlab with every verdict
- [ ] Fix suggestions per server/provider (nginx, Apache, HAProxy, AWS ELB, CloudFront, OpenSSH)
- [ ] `kemscope-web`: hosted scanner with rate limiting, Turnstile and private result links
- [ ] HTML/PDF reports and `diff` between scans
- [ ] STARTTLS (SMTP, IMAP, Postgres), Cloudflare origin-hop checks

## Responsible use

kemscope performs ordinary TLS and SSH handshakes, the same as a browser or `ssh` client. It
never authenticates or sends application data. Only scan systems you own or are authorised
to assess.

## License

[MIT](LICENSE)
