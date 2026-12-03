# kemscope — in-house post-quantum readiness scanner: build plan (v0, pre-review)

Context: modelled on areyouquantumsafe.com (Cantina Security). That tool takes a domain, enumerates hosts from Certificate Transparency logs, and checks each host for hybrid post-quantum key exchange on 443 (TLS 1.3 groups X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024) and 22 (SSH kex mlkem768x25519-sha256 / sntrup761x25519-sha512). kemscope reproduces and extends that check, and is validated host by host against it on a reference domain.
Two uses: an internal CLI for security engagements, and a hosted public web tool.

Decisions made: Go, single codebase (CLI + web service), separate repo (this one).

---

## 1. What it does

```
domain ──► discover hosts ──► resolve ──► probe each host:port ──► classify ──► report + fixes
          (CT logs, DNS,      (+ block    (TLS PQ probe, TLS
           user list)          private)    classic probe, SSH kex,
                                           cert + hygiene)
```

Per-host verdicts:
- **PQ-ready** — completes a handshake when offered only hybrid PQ groups.
- **PQ-accepted, not preferred** — accepts PQ but picks classic X25519 when offered both.
- **Classic only** — rejects PQ, falls back to X25519/P-256.
- **PQ-intolerant** — PQ handshake times out/resets while classic works (middlebox dropping the larger ClientHello).

## 2. Two products, one engine

| | Internal CLI (`kemscope`) | Public web tool |
|---|---|---|
| Who | Team, client engagements | Anyone on the website |
| Input | domain, host list, CIDR, internal DNS | one domain |
| Ports | any (443, 8443, 993/995/465, 636, 22, later STARTTLS) | 443 + 22 only |
| Private/internal IPs | allowed with `--allow-private` | always blocked |
| Output | table, JSON, CSV, HTML/PDF report | web page + private link |
| Data leaves machine? | never | stored on our server |

## 3. Repo layout

```
kemscope/
  cmd/kemscope/          CLI
  cmd/kemscope-web/      HTTP API + worker
  internal/discover/   crt.sh + Cert Spotter + DNS
  internal/probe/      tls.go, ssh.go, hygiene.go
  internal/classify/   verdicts, provider detection (Cloudflare/AWS/Azure/Akamai)
  internal/remediate/  fix snippets per provider/server
  internal/report/     json, csv, html templates
  internal/guard/      IP blocklist, rate limits (web only)
  web/                 frontend (static HTML/JS)
  testlab/             docker-compose of reference servers
```

## 4. Engine

### 4.1 Discovery
1. crt.sh `https://crt.sh/?q=%.example.com&output=json` (slow/flaky: retries, 30s timeout); Cert Spotter as fallback.
2. Normalise: lowercase, strip `*.`, dedupe, keep only names under the target. Always add apex and `www`.
3. Sort by most recent cert issuance; cap N (CLI 5000, web ~200).
4. Resolve A/AAAA via a fixed resolver; drop non-resolving names.
5. CLI `--hosts file.txt` skips discovery (internal hosts never appear in CT).

### 4.2 TLS probe
Three handshakes per host:port, always dialling the validated resolved IP (see 6.2):

| Probe | ClientHello | Tells you |
|---|---|---|
| A: PQ-only | TLS 1.3, CurvePreferences = [X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024] | can it do PQ at all |
| B: browser-like | [X25519MLKEM768, X25519, P-256] | what it picks for real clients |
| C: classic (only if A fails) | [X25519, P-256, P-384], TLS 1.2+1.3 | fallback group; confirms host alive |

- Negotiated group from `tls.ConnectionState.CurveID` (Go 1.25+). Check which Go version supports SecP256r1MLKEM768/SecP384r1MLKEM1024; otherwise skip them (browsers only use X25519MLKEM768).
- Error mapping: alert 40 → classic only; timeout/reset on A but C OK → PQ-intolerant; nothing answers → unreachable.
- Timeouts 5s dial / 8s handshake, 1 retry on timeout; global pool ~64; max 2 concurrent per IP.
- Certificate: InsecureSkipVerify (measure, don't trust); record issuer, key type/size, sig alg, notAfter, chain-valid flag; flag expired / <30 days.

### 4.3 Hygiene probe
TLS 1.0/1.1 and TLS 1.2 static-RSA kex. Go's crypto/tls disables these, so hand-build a minimal ClientHello in raw bytes and parse ServerHello (~150 lines, no deps).

### 4.4 SSH probe
No auth. Connect, read banner, send `SSH-2.0-kemscope_1.0`, read one binary packet (server KEXINIT, unencrypted), parse `kex_algorithms`; look for mlkem768x25519-sha256, sntrup761x25519-sha512 (+ @openssh.com variant). Record banner.

### 4.5 Classification + provider detection
- Provider from published IP ranges (Cloudflare ips-v4/v6, AWS ip-ranges.json, refreshed daily) + headers (`server`, `cf-ray`, `x-amz-cf-id`) from one HEAD + cert issuer patterns.
- Flag Cloudflare-fronted passes: only edge hop tested; CLI `--origin host=ip` tests origins directly.
- Domain score = % of reachable hosts PQ-ready (every answering protocol must pass); always show breakdown.

### 4.6 Remediation
YAML table keyed by provider × server × verdict:
- nginx: OpenSSL ≥ 3.5, `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
- Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:P-256`
- HAProxy: `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` (OpenSSL 3.5 build)
- AWS ALB/NLB: `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`
- CloudFront: current PQ-capable TLS policy (verify)
- Go / Java / .NET: Go 1.24+ default; JDK/OS version with ML-KEM
- OpenSSH: 9.9+ for mlkem768x25519-sha256; 10.x default
- PQ-intolerant: firewall/IPS/LB dropping large ClientHello
- static RSA kex: remove non-ECDHE/DHE suites
Verify each against vendor docs.

### 4.7 Result schema (shared, versioned)
```json
{
  "domain": "example.com", "scannedAt": "...", "scannerVersion": "1.0.0",
  "summary": { "hosts": 10, "pqReady": 6, "pqAcceptedNotPreferred": 0,
               "classicOnly": 4, "pqIntolerant": 0, "unreachable": 0, "score": 60 },
  "hosts": [{
    "name": "api.example.com", "ip": "...", "provider": "generic",
    "tls": { "port": 443, "verdict": "classic-only", "pqGroup": null,
             "preferredGroup": "X25519", "version": "TLS1.3",
             "hygiene": { "tls10": false, "tls11": false, "rsaKex": false },
             "cert": { "issuer": "DigiCert", "key": "RSA-2048", "sig": "sha256WithRSA",
                       "notAfter": "...", "valid": true } },
    "ssh": null,
    "fixes": ["nginx-openssl35"]
  }]
}
```

## 5. Internal CLI
```
kemscope scan example.com
kemscope scan example.com -p 443,8443,22,993
kemscope scan --hosts internal.txt --allow-private
kemscope scan example.com -o report.html
kemscope scan example.com --json | jq ...
kemscope diff before.json after.json
```
HTML report: summary, per-host table, fixes grouped by provider, methodology appendix, branding; print to PDF. No telemetry; only network calls are to targets and CT APIs.

## 6. Public web tool

### 6.1 Architecture
Browser → Cloudflare (WAF, Turnstile) → kemscope-web API (Go) → job queue → worker pool (same engine); SQLite/Postgres. Host on a VM/container with fixed egress IP (not Workers: no TLS group control).
- `POST /api/scan {domain, turnstileToken}` → `{jobId}`
- `GET /api/scan/:id` → progress + results (poll or SSE)
- `GET /r/:token` → results page (unguessable token)
- Job: queued → discovering → probing (n/N) → done; cap 3 min, 200 hosts, mark partial.

### 6.2 Safety (required)
1. SSRF guard: resolve yourself, refuse loopback, RFC1918, link-local (169.254/16 incl. metadata), CGNAT 100.64/10, multicast, IPv6 ULA/link-local, IPv4-mapped IPv6, own infra; dial the resolved IP (no rebinding). Unit-test every range.
2. Rate limits: Turnstile; 5 scans/IP/hour; per-domain 1-hour result cache; global max 4 concurrent scans.
3. Fixed ports 443/22 only.
4. Identify: rDNS on scanner IP, `/scanner` page (IPs, what we send, abuse contact), opt-out list.
5. Log requester IP + domain + time, 30 days.
6. Terms of use, privacy note, legal sign-off.

### 6.3 Visibility
- Anonymous: score, verdict breakdown, hostnames, generic fixes, behind unguessable `noindex` link. No public leaderboard by default.
- Verified owner (DNS TXT): full report HTML/PDF, scheduled rescans + alerts, opt-in leaderboard/badge.
- CTA: "Need help migrating? Book a PQ readiness review."

### 6.4 Frontend
Single static page: input, live progress, host-by-host streaming results; share templates with CLI report.

## 7. Testing
- Unit: ClientHello build/parse, SSH KEXINIT parse (captured bytes), IP guard, CT normalisation, verdict logic.
- testlab docker-compose: nginx+OpenSSL 3.5 PQ (ready), nginx+OpenSSL 3.5 prefers X25519 (not preferred), nginx+OpenSSL 3.0 (classic), nginx with static RSA + TLS1.0 (hygiene), proxy dropping >1200-byte ClientHello (intolerant), OpenSSH 10.x (ready), OpenSSH 8.x (classic). Integration tests assert each verdict.
- Real-world: scan a reference domain and diff host by host against areyouquantumsafe.
- Load: 200 hosts < 3 min with per-IP limits.

## 8. Phases
1. Engine + CLI: discovery, TLS A/B/C, SSH, classify, JSON/table, testlab.
2. Internal polish: hygiene, cert, provider detection, remediation, HTML report, diff, extra ports.
3. Public MVP: API, queue, guard, Turnstile, rate limits, private links, frontend, scanner page.
4. Owner features: DNS TXT verification, PDF, scheduled rescans/alerts, leaderboard/badge.
5. Later: STARTTLS, origin hop, PQ certs, CI API.

## 9. Risks
- crt.sh down → Cert Spotter fallback, 24h cache, host lists.
- Group names / vendor policies change → config not code, pin versions.
- Scanner IP flagged → strict limits, scanner page, rDNS, spare IP.
- False classic-only from flakiness → retry; confirm PQ-intolerant on repeat.
- "100%" read as "quantum-safe" → report states key-exchange-only, point-in-time.

---

# v1 revisions after review (2026-12-04). These SUPERSEDE the sections above where they conflict.

Facts marked [V] were verified by the reviewer against the Go 1.26.5 source ($(go env GOROOT)/src/crypto/tls) or by live handshakes.

## R1. Go version + self-test (§4.2) [V]
- go.mod must say `go 1.26`. `Config.curvePreferences()` (common.go ~1270) only *filters* `defaultCurvePreferences()`; with go.mod `go 1.24/1.25`, GODEBUG `tlssecpmlkem=0` silently drops SecP256r1MLKEM768/SecP384r1MLKEM1024, and `tlsmlkem=0` drops all PQ.
- Startup self-test: build a Probe A ClientHello against an in-process listener (or capture via a recording conn) and assert supported_groups contains 4588 (X25519MLKEM768), 4587 (SecP256r1MLKEM768), 4589 (SecP384r1MLKEM1024). Fail loudly otherwise.
- `ConnectionState.CurveID` gives the negotiated group; 0 for RSA kex.

## R2. Probe mechanics (§4.2)
- Go ignores CurvePreferences order. It sends a key share for its first preferred group only, plus an X25519 share alongside a PQ hybrid **only if X25519 is enabled** (handshake_client.go ~145-159). HRR for any offered group is handled (handshake_client_tls13.go ~311). So:
  - Probe A (PQ-only list) → one X25519MLKEM768 share; servers supporting only the P-curve hybrids reach them via HRR.
  - Probe B ([X25519MLKEM768, X25519, P-256]) → X25519MLKEM768 + X25519 shares (Chrome-like); the server must choose → tells "prefers classic" apart.
- Probe A: `MinVersion = MaxVersion = TLS 1.3`.
- Alerts over TCP surface as `net.OpError{Op:"remote error"}` with an unexported alert type; `tls.AlertError` is QUIC-only (conn.go ~733). Wrap the `net.Conn` in a **record-recording conn** that parses plaintext TLS records to extract: alert code, whether HRR happened (ServerHello.random == HRR magic), ClientHello byte size.
- Dial the resolved IP, `ServerName` = hostname. Pin A, B, C, hygiene to the **same IP** per (host, port).
- Set `NextProtos = ["h2","http/1.1"]`.
- Skip B/C/hygiene when TCP connect fails.

## R3. Verdicts (§1, §4.5) — replaces the earlier definitions
Precedence:
1. A OK and B negotiates a PQ group → **pq-ready**
2. A OK and B negotiates a classic group → **pq-accepted-not-preferred**
3. A fails (alert, or reset/EOF with B succeeding) and B or C OK → **classic-only** (sub-reason `tls12-only` when the version is 1.2)
4. A **and** B time out/reset, C OK, **padded C** (ClientHello padded to ~1500 B via long NextProtos list ending in `http/1.1`) also fails, confirmed on one repeat → **pq-intolerant** (size intolerance). If padded C succeeds → `classic-only` with sub-reason `pq-codepoint-intolerant`.
5. nothing answers → **unreachable**
Only pq-ready counts toward the score. Score shown as "X of Y endpoints"; SSH-only hosts counted separately.

## R4. Hygiene (§4.3) — no hand-built ClientHello [V]
- TLS 1.0 / 1.1: `MinVersion = MaxVersion = VersionTLS10` (separately TLS11) works client-side in crypto/tls.
- Static RSA kex: explicit `Config.CipherSuites` containing only `TLS_RSA_*` bypasses the `tlsrsakex` filter (common.go ~1183); success ⇒ static RSA accepted.
- No GODEBUG. Limitation: no DHE/Camellia coverage — acceptable.
- Hygiene moves into Phase 1.

## R5. SSH (§4.4)
- Read lines until one starts with `SSH-` (accept `SSH-1.99`); cap 16 lines / 8 KB / 5 s (handles tarpits).
- Send client banner immediately (OpenSSH waits for it; Dropbear doesn't).
- Validate `packet_length` ≤ 35000, `padding_length` < `packet_length`, msg type 20; parse 16-byte cookie + 10 name-lists.
- Record `server_host_key_algorithms` and `kex-strict-s-v00@openssh.com` (Terrapin mitigation).
- PQ names, exact match: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`. No "prefers classic" state for SSH (client chooses).

## R6. SSRF guard (§6.2.1) — allowlist at the socket
- Enforce with `net.Dialer.ControlContext` on **every** dialer (TLS, SSH, any HTTP, DNS-over-TCP). Checks the final sockaddr → defeats rebinding/CNAME tricks.
- `netip.Addr.Unmap()` first; require `IsGlobalUnicast()` and not in:
  - v4: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4
  - v6: ::/128, ::1, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 2001::/32, 2001:db8::/32, 2002::/16 (decode embedded v4 and re-check), fc00::/7, fe80::/10, fec0::/10, ff00::/8
  - plus own egress IP, own VPC ranges, opt-out list (configurable).
- CLI `--allow-private` disables the guard; web never does.
- **No HEAD request in the public tool.** CLI may do provider header sniffing only via the guarded dialer with `CheckRedirect: return http.ErrUseLastResponse`.

## R7. Destination-side abuse limits (§6.2)
- Process-global per-destination-IP budget across all jobs (default 20 handshakes/IP/hour, configurable); dedupe identical (IP, SNI).
- Input validation: IDNA-normalise; reject IP literals, single labels, public suffixes (`golang.org/x/net/publicsuffix`); only eTLD+1 or below.
- Opt-out list enforced at both discovery and dial.

## R8. Concurrency / time (§4.2)
- Per-IP limiter (max 2 concurrent) is process-global across jobs.
- Every job runs under one `context` deadline (web: 3 min). Web runs hygiene after core probes, or skips it when near deadline.

## R9. Discovery (§4.1)
- crt.sh `name_value` is newline-separated: split. Use `&exclude=expired&deduplicate=Y`.
- Phase 1–3: crt.sh JSON only, with 24h on-disk/DB cache + `--hosts`. Cert Spotter deferred.
- Wildcard DNS detection: resolve a random label; flag wildcard certs as "hosts hidden".
- Probe IPv4 first; record IPv6 addresses separately (v6 probing optional flag).

## R10. Schema (§4.7) — replaces the example
```json
{
  "schemaVersion": 1, "scannerVersion": "0.1.0",
  "domain": "example.com", "scannedAt": "...", "partial": false,
  "summary": { "endpoints": 10, "pqReady": 6, "pqAcceptedNotPreferred": 0, "classicOnly": 4,
               "pqIntolerant": 0, "unreachable": 0, "sshOnlyHosts": 0, "score": 60, "wildcardHidden": false },
  "hosts": [{
    "name": "api.example.com", "ips": ["203.0.113.10"], "provider": "generic",
    "endpoints": [{
      "port": 443, "proto": "tls", "ip": "203.0.113.10",
      "verdict": "classic-only", "reason": "", "pqGroup": null, "preferredGroup": "X25519", "version": "TLS1.3",
      "probes": [{ "probe": "A", "group": null, "version": null, "hrr": false, "alert": 40, "errClass": "alert", "clientHelloBytes": 1460 }],
      "hygiene": { "tls10": false, "tls11": false, "rsaKex": false },
      "cert": { "issuer": "...", "key": "RSA-2048", "sig": "SHA256-RSA", "notAfter": "...", "chainValid": true, "nameMatch": true }
    }, {
      "port": 22, "proto": "ssh", "banner": "SSH-2.0-OpenSSH_9.6", "kex": ["..."], "hostKeyAlgs": ["..."], "pq": false, "strictKex": true, "verdict": "classic-only"
    }],
    "fixes": ["nginx-openssl35"]
  }]
}
```

## R11. Remediation (§4.6)
- nginx with OpenSSL ≥ 3.5: default `ssl_ecdh_curve auto` already includes X25519MLKEM768 → fix is usually "upgrade OpenSSL and remove any explicit curve list".
- "Go 1.24+ default" depends on the go.mod `go` line.

## R12. Testlab (§7)
- PQ-ready: `nginx:mainline` / `nginx:alpine` (OpenSSL 3.5.x — confirm with `nginx -V`).
- Not-preferred: same image with tuple syntax `ssl_ecdh_curve X25519 / X25519MLKEM768`; verify it picks X25519 when both shares are present (if not achievable, document and skip that case).
- Classic: `nginx:stable-bookworm` (OpenSSL 3.0).
- Hygiene: `ssl_protocols TLSv1 TLSv1.1 TLSv1.2; ssl_ciphers AES128-SHA:@SECLEVEL=0;`
- Intolerant: ~60-line Go TCP proxy in `testlab/` — read the 5-byte record header; if length > 1200, stop reading and hold the connection (mode 2: RST); else splice through.
- OpenSSH PQ: `debian:trixie` or `alpine:3.22` (OpenSSH 10.x). OpenSSH classic: **≤ 8.4** — `debian:bullseye` (8.4p1) or `ubuntu:20.04` (8.2). (8.5+ has sntrup761; 9.0+ defaults to it.)

## R13. OpenSSL output quirk
OpenSSL prints `Negotiated TLS1.3 group:` only for KEM groups; for classic groups it prints `Peer Temp Key:`. Don't read a missing "Negotiated" line as "no group".