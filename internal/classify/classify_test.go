package classify

import (
	"net/netip"
	"testing"

	"github.com/redteampartners/kemscope/internal/result"
)

func p(name string, ok bool, group, version, errClass string) *result.Probe {
	pr := &result.Probe{Probe: name, OK: ok, ErrClass: errClass}
	if group != "" {
		pr.Group = &group
	}
	if version != "" {
		pr.Version = &version
	}
	return pr
}

var (
	okPQ    = func(n string) *result.Probe { return p(n, true, "X25519MLKEM768", "TLS1.3", "") }
	okP256H = func(n string) *result.Probe { return p(n, true, "SecP256r1MLKEM768", "TLS1.3", "") }
	okX     = func(n string) *result.Probe { return p(n, true, "X25519", "TLS1.3", "") }
	ok12    = func(n string) *result.Probe { return p(n, true, "P-256", "TLS1.2", "") }
	fail    = func(n, c string) *result.Probe { return p(n, false, "", "", c) }
)

func TestVerdictPrecedence(t *testing.T) {
	tru := true
	cases := []struct {
		name          string
		in            TLSInput
		verdict, why  string
		pref, pqGroup string
	}{
		{"1 ready", TLSInput{A: okPQ("A"), B: okPQ("B")}, result.PQReady, "", "X25519MLKEM768", "X25519MLKEM768"},
		{"1 ready via P-curve hybrid", TLSInput{A: okP256H("A"), B: okP256H("B")}, result.PQReady, "", "SecP256r1MLKEM768", "SecP256r1MLKEM768"},
		{"2 not preferred", TLSInput{A: okPQ("A"), B: okX("B")}, result.PQAcceptedNotPreferred, "", "X25519", "X25519MLKEM768"},
		{"1 ready, B flaky", TLSInput{A: okPQ("A"), B: fail("B", ErrTimeout)}, result.PQReady, result.ReasonBrowserProbeFailed, "X25519MLKEM768", "X25519MLKEM768"},
		{"3 classic alert", TLSInput{A: fail("A", ErrAlert), B: okX("B")}, result.ClassicOnly, "", "X25519", ""},
		{"3 classic tls12", TLSInput{A: fail("A", ErrAlert), B: ok12("B")}, result.ClassicOnly, result.ReasonTLS12Only, "P-256", ""},
		{"3 classic reset A, B ok", TLSInput{A: fail("A", ErrReset), B: okX("B")}, result.ClassicOnly, "", "X25519", ""},
		{"3 classic via C", TLSInput{A: fail("A", ErrAlert), B: fail("B", ErrAlert), C: okX("C")}, result.ClassicOnly, "", "X25519", ""},
		{"3 classic via C tls12", TLSInput{A: fail("A", ErrAlert), B: fail("B", ErrTLS), C: ok12("C")}, result.ClassicOnly, result.ReasonTLS12Only, "P-256", ""},
		{"3 alert A + timeout B is not intolerant", TLSInput{A: fail("A", ErrAlert), B: fail("B", ErrTimeout), C: okX("C"), CPad: fail("Cpad", ErrTimeout)}, result.ClassicOnly, "", "X25519", ""},
		{"4 intolerant timeout", TLSInput{A: fail("A", ErrTimeout), B: fail("B", ErrTimeout), C: okX("C"), CPad: fail("Cpad", ErrTimeout)}, result.PQIntolerant, result.ReasonSizeIntolerant, "X25519", ""},
		{"4 intolerant reset", TLSInput{A: fail("A", ErrReset), B: fail("B", ErrEOF), C: okX("C"), CPad: fail("Cpad", ErrReset)}, result.PQIntolerant, result.ReasonSizeIntolerant, "X25519", ""},
		{"4 codepoint intolerant", TLSInput{A: fail("A", ErrTimeout), B: fail("B", ErrReset), C: okX("C"), CPad: okX("Cpad")}, result.ClassicOnly, result.ReasonPQCodepointIntolerant, "X25519", ""},
		{"4 padded inconclusive", TLSInput{A: fail("A", ErrTimeout), B: fail("B", ErrTimeout), C: okX("C"), CPad: fail("Cpad", ErrAlert)}, result.ClassicOnly, "", "X25519", ""},
		{"5 unreachable connect", TLSInput{A: fail("A", ErrConnect)}, result.Unreachable, result.ReasonConnectFailed, "", ""},
		{"5 unreachable all fail", TLSInput{A: fail("A", ErrTimeout), B: fail("B", ErrTimeout), C: fail("C", ErrTimeout)}, result.Unreachable, result.ReasonNoHandshake, "", ""},
		{"legacy only", TLSInput{A: fail("A", ErrAlert), B: fail("B", ErrAlert), C: fail("C", ErrAlert), Hygiene: &result.Hygiene{RSAKex: &tru}}, result.ClassicOnly, result.ReasonLegacyOnly, "", ""},
		{"blocked", TLSInput{A: fail("A", ErrBlocked)}, result.Skipped, result.ReasonBlocked, "", ""},
		{"budget", TLSInput{A: fail("A", ErrBudget)}, result.Skipped, result.ReasonBudget, "", ""},
		{"deadline", TLSInput{A: fail("A", ErrCanceled)}, result.Skipped, result.ReasonDeadline, "", ""},
		{"nil A", TLSInput{}, result.Unreachable, result.ReasonNoHandshake, "", ""},
	}
	for _, c := range cases {
		v := TLS(c.in)
		if v.Verdict != c.verdict || v.Reason != c.why {
			t.Errorf("%s: got %s/%s, want %s/%s", c.name, v.Verdict, v.Reason, c.verdict, c.why)
		}
		if got := deref(v.PreferredGroup); got != c.pref {
			t.Errorf("%s: preferred %q, want %q", c.name, got, c.pref)
		}
		if got := deref(v.PQGroup); got != c.pqGroup {
			t.Errorf("%s: pqGroup %q, want %q", c.name, got, c.pqGroup)
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestConnLevel(t *testing.T) {
	for c, want := range map[string]bool{ErrTimeout: true, ErrReset: true, ErrEOF: true, ErrAlert: false, ErrConnect: false, ErrTLS: false} {
		if got := ConnLevel(fail("A", c)); got != want {
			t.Errorf("ConnLevel(%s)=%v", c, got)
		}
	}
	if ConnLevel(nil) || ConnLevel(okX("A")) {
		t.Error("ConnLevel of nil/ok should be false")
	}
}

func TestProvider(t *testing.T) {
	cases := []struct {
		ip, issuer, want string
		edge             bool
	}{
		{"104.16.0.1", "Google Trust Services", ProviderCloudflare, true},
		{"104.16.1.1", "", ProviderCloudflare, true},
		{"2606:4700::6810:1", "", ProviderCloudflare, true},
		{"20.0.0.1", "Microsoft Azure RSA TLS Issuing CA 07", ProviderAzure, false},
		{"20.0.0.1", "DigiCert Inc", ProviderGeneric, false},
		{"3.5.6.7", "Amazon", ProviderAWS, false},
		{"8.8.8.8", "Cloudflare, Inc.", ProviderCloudflare, true},
	}
	for _, c := range cases {
		got, edge := Provider(netip.MustParseAddr(c.ip), c.issuer)
		if got != c.want || edge != c.edge {
			t.Errorf("Provider(%s,%q)=%s,%v want %s,%v", c.ip, c.issuer, got, edge, c.want, c.edge)
		}
	}
}
