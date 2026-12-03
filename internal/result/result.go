// Package result defines the versioned scan result schema (plan R10) shared by
// the CLI and the web service.
package result

import (
	"encoding/json"
	"math"
	"time"
)

// SchemaVersion is bumped on incompatible changes to the JSON output.
const SchemaVersion = 1

// ScannerVersion is the kemscope release.
const ScannerVersion = "0.1.0"

// Verdicts.
const (
	PQReady                = "pq-ready"
	PQAcceptedNotPreferred = "pq-accepted-not-preferred"
	ClassicOnly            = "classic-only"
	PQIntolerant           = "pq-intolerant"
	Unreachable            = "unreachable"
	Skipped                = "skipped" // not probed: blocked address, budget, deadline, IPv6-only
)

// Reasons (sub-verdicts).
const (
	ReasonTLS12Only             = "tls12-only"
	ReasonPQCodepointIntolerant = "pq-codepoint-intolerant"
	ReasonSizeIntolerant        = "clienthello-size"
	ReasonLegacyOnly            = "legacy-only"
	ReasonBrowserProbeFailed    = "browser-like-probe-failed"
	ReasonConnectFailed         = "connect-failed"
	ReasonNoHandshake           = "no-handshake"
	ReasonNotSSH                = "not-ssh"
	ReasonBlocked               = "blocked-address"
	ReasonBudget                = "destination-budget"
	ReasonDeadline              = "deadline"
	ReasonIPv6Only              = "ipv6-only"
	ReasonOptOut                = "opt-out"
)

// Result is one scan.
type Result struct {
	SchemaVersion  int        `json:"schemaVersion"`
	ScannerVersion string     `json:"scannerVersion"`
	Domain         string     `json:"domain,omitempty"`
	ScannedAt      time.Time  `json:"scannedAt"`
	DurationMS     int64      `json:"durationMs"`
	Partial        bool       `json:"partial"`
	Summary        Summary    `json:"summary"`
	Discovery      *Discovery `json:"discovery,omitempty"`
	Hosts          []Host     `json:"hosts"`
	// Fixes maps the fix IDs referenced by hosts to their text.
	Fixes map[string]Fix `json:"fixes,omitempty"`
	Notes []string       `json:"notes,omitempty"`
}

// Summary counts endpoint verdicts. Only answering endpoints (TLS or SSH) are
// in Endpoints; Score = PQReady / Endpoints. Unreachable counts TLS endpoints
// that did not answer (closed SSH ports are expected and not counted).
type Summary struct {
	Endpoints              int  `json:"endpoints"`
	PQReady                int  `json:"pqReady"`
	PQAcceptedNotPreferred int  `json:"pqAcceptedNotPreferred"`
	ClassicOnly            int  `json:"classicOnly"`
	PQIntolerant           int  `json:"pqIntolerant"`
	Unreachable            int  `json:"unreachable"`
	Skipped                int  `json:"skipped"`
	SSHOnlyHosts           int  `json:"sshOnlyHosts"`
	Score                  int  `json:"score"`
	WildcardHidden         bool `json:"wildcardHidden"`
	Hosts                  int  `json:"hosts"`
}

// Discovery describes how hosts were found.
type Discovery struct {
	Source       string `json:"source"` // "crt.sh", "crt.sh (cache)", "hosts-file", "static"
	Names        int    `json:"names"`  // candidate names after normalisation
	Resolved     int    `json:"resolved"`
	Unresolved   int    `json:"unresolved"`
	Capped       bool   `json:"capped"`
	WildcardCert bool   `json:"wildcardCert"`
	WildcardDNS  bool   `json:"wildcardDns"`
	OptedOut     int    `json:"optedOut,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Host is one DNS name.
type Host struct {
	Name      string     `json:"name"`
	IPs       []string   `json:"ips"`
	IPv6      []string   `json:"ipv6,omitempty"`
	Provider  string     `json:"provider"`
	EdgeOnly  bool       `json:"edgeOnly,omitempty"` // CDN-fronted: only the edge hop was tested
	Endpoints []Endpoint `json:"endpoints"`
	Fixes     []string   `json:"fixes"`
}

// Probe is one TLS handshake attempt series.
type Probe struct {
	Probe            string  `json:"probe"` // A, B, C, Cpad, tls10, tls11, rsakex
	OK               bool    `json:"ok"`
	Group            *string `json:"group"`
	Version          *string `json:"version"`
	HRR              bool    `json:"hrr"`
	Alert            *int    `json:"alert"`
	ErrClass         string  `json:"errClass,omitempty"`
	Error            string  `json:"error,omitempty"`
	ClientHelloBytes int     `json:"clientHelloBytes"`
	Attempts         int     `json:"attempts"`
	DurationMS       int64   `json:"durationMs"`
}

// Hygiene records legacy protocol support. Nil fields were not tested.
type Hygiene struct {
	TLS10  *bool `json:"tls10"`
	TLS11  *bool `json:"tls11"`
	RSAKex *bool `json:"rsaKex"`
}

// Cert describes the leaf certificate (measured, not trusted).
type Cert struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Key         string    `json:"key"`
	Sig         string    `json:"sig"`
	NotAfter    time.Time `json:"notAfter"`
	ChainValid  bool      `json:"chainValid"`
	NameMatch   bool      `json:"nameMatch"`
	Expired     bool      `json:"expired"`
	ExpiresSoon bool      `json:"expiresSoon"`
	ChainError  string    `json:"chainError,omitempty"`
}

// Endpoint is one host:port. TLS and SSH endpoints serialise different field
// sets (see MarshalJSON); the struct is the union so JSON round-trips.
type Endpoint struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"` // "tls" | "ssh"
	IP      string `json:"ip"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`

	// TLS
	PQGroup        *string  `json:"pqGroup,omitempty"`
	PreferredGroup *string  `json:"preferredGroup,omitempty"`
	Version        *string  `json:"version,omitempty"`
	Probes         []Probe  `json:"probes,omitempty"`
	Hygiene        *Hygiene `json:"hygiene,omitempty"`
	Cert           *Cert    `json:"cert,omitempty"`

	// SSH
	Banner      string   `json:"banner,omitempty"`
	Kex         []string `json:"kex,omitempty"`
	HostKeyAlgs []string `json:"hostKeyAlgs,omitempty"`
	PQ          bool     `json:"pq,omitempty"`
	PQKex       []string `json:"pqKex,omitempty"`
	StrictKex   bool     `json:"strictKex,omitempty"`

	Error string `json:"error,omitempty"`
}

type tlsEndpointJSON struct {
	Port           int      `json:"port"`
	Proto          string   `json:"proto"`
	IP             string   `json:"ip"`
	Verdict        string   `json:"verdict"`
	Reason         string   `json:"reason"`
	PQGroup        *string  `json:"pqGroup"`
	PreferredGroup *string  `json:"preferredGroup"`
	Version        *string  `json:"version"`
	Probes         []Probe  `json:"probes"`
	Hygiene        *Hygiene `json:"hygiene"`
	Cert           *Cert    `json:"cert"`
	Error          string   `json:"error,omitempty"`
}

type sshEndpointJSON struct {
	Port        int      `json:"port"`
	Proto       string   `json:"proto"`
	IP          string   `json:"ip"`
	Verdict     string   `json:"verdict"`
	Reason      string   `json:"reason"`
	Banner      string   `json:"banner"`
	Kex         []string `json:"kex"`
	HostKeyAlgs []string `json:"hostKeyAlgs"`
	PQ          bool     `json:"pq"`
	PQKex       []string `json:"pqKex"`
	StrictKex   bool     `json:"strictKex"`
	Error       string   `json:"error,omitempty"`
}

// MarshalJSON emits the TLS or SSH field set with stable keys (nulls kept).
func (e Endpoint) MarshalJSON() ([]byte, error) {
	if e.Proto == "ssh" {
		return json.Marshal(sshEndpointJSON{
			Port: e.Port, Proto: e.Proto, IP: e.IP, Verdict: e.Verdict, Reason: e.Reason,
			Banner: e.Banner, Kex: nonNil(e.Kex), HostKeyAlgs: nonNil(e.HostKeyAlgs), PQ: e.PQ,
			PQKex: nonNil(e.PQKex), StrictKex: e.StrictKex, Error: e.Error,
		})
	}
	probes := e.Probes
	if probes == nil {
		probes = []Probe{}
	}
	return json.Marshal(tlsEndpointJSON{
		Port: e.Port, Proto: e.Proto, IP: e.IP, Verdict: e.Verdict, Reason: e.Reason,
		PQGroup: e.PQGroup, PreferredGroup: e.PreferredGroup, Version: e.Version,
		Probes: probes, Hygiene: e.Hygiene, Cert: e.Cert, Error: e.Error,
	})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Fix is one remediation entry.
type Fix struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Answered reports whether an endpoint produced a protocol verdict.
func Answered(verdict string) bool {
	switch verdict {
	case PQReady, PQAcceptedNotPreferred, ClassicOnly, PQIntolerant:
		return true
	}
	return false
}

// Summarize recomputes r.Summary from r.Hosts. Discovery flags are taken from
// r.Discovery.
func (r *Result) Summarize() {
	s := Summary{Hosts: len(r.Hosts)}
	if r.Discovery != nil {
		s.WildcardHidden = r.Discovery.WildcardCert || r.Discovery.WildcardDNS
	}
	for _, h := range r.Hosts {
		tlsAnswered, sshAnswered := false, false
		for _, e := range h.Endpoints {
			if Answered(e.Verdict) {
				s.Endpoints++
				if e.Proto == "ssh" {
					sshAnswered = true
				} else {
					tlsAnswered = true
				}
			}
			switch e.Verdict {
			case PQReady:
				s.PQReady++
			case PQAcceptedNotPreferred:
				s.PQAcceptedNotPreferred++
			case ClassicOnly:
				s.ClassicOnly++
			case PQIntolerant:
				s.PQIntolerant++
			case Unreachable:
				if e.Proto != "ssh" {
					s.Unreachable++
				}
			case Skipped:
				s.Skipped++
			}
		}
		if sshAnswered && !tlsAnswered {
			s.SSHOnlyHosts++
		}
	}
	if s.Endpoints > 0 {
		s.Score = int(math.Round(100 * float64(s.PQReady) / float64(s.Endpoints)))
	}
	r.Summary = s
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }
