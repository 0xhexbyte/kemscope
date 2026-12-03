// Package classify turns probe outcomes into verdicts (plan R3) and detects the
// hosting provider (R14: certificate issuer + Cloudflare IP ranges).
package classify

import (
	"github.com/redteampartners/kemscope/internal/result"
	"github.com/redteampartners/kemscope/internal/tlsrec"
)

// Error classes recorded on probes.
const (
	ErrConnect  = "connect"  // TCP connect failed
	ErrTimeout  = "timeout"  // handshake timed out
	ErrReset    = "reset"    // connection reset
	ErrEOF      = "eof"      // connection closed without an alert
	ErrAlert    = "alert"    // server sent a TLS alert
	ErrTLS      = "tls"      // local TLS failure (e.g. no common version/suite)
	ErrBlocked  = "blocked"  // refused by the SSRF guard
	ErrBudget   = "budget"   // destination budget exhausted
	ErrCanceled = "canceled" // job deadline/cancellation
	ErrOther    = "other"
)

// ConnLevel reports whether the probe failed at the connection level (the
// symptom of a middlebox dropping or resetting the ClientHello).
func ConnLevel(p *result.Probe) bool {
	if p == nil || p.OK {
		return false
	}
	switch p.ErrClass {
	case ErrTimeout, ErrReset, ErrEOF:
		return true
	}
	return false
}

// TLSInput holds the probes run against one TLS endpoint. Nil means not run.
type TLSInput struct {
	A, B, C, CPad *result.Probe
	Hygiene       *result.Hygiene
}

// TLSVerdict is the classification of one TLS endpoint.
type TLSVerdict struct {
	Verdict        string
	Reason         string
	PQGroup        *string
	PreferredGroup *string
	Version        *string
}

func ok(p *result.Probe) bool { return p != nil && p.OK }

func isPQ(p *result.Probe) bool {
	return p != nil && p.Group != nil && tlsrec.IsPQGroupName(*p.Group)
}

func tls12Reason(p *result.Probe) string {
	if p != nil && p.Version != nil && *p.Version != "TLS1.3" {
		return result.ReasonTLS12Only
	}
	return ""
}

// TLS applies the R3 precedence:
//
//  1. A OK and B negotiates a PQ group            -> pq-ready
//  2. A OK and B negotiates a classic group       -> pq-accepted-not-preferred
//  3. A fails and B or C OK                       -> classic-only (tls12-only)
//  4. A and B time out/reset, C OK, padded C also
//     fails (each confirmed by a retry)           -> pq-intolerant
//     ... padded C OK                             -> classic-only (pq-codepoint-intolerant)
//  5. nothing answers                             -> unreachable
func TLS(in TLSInput) TLSVerdict {
	a := in.A
	if a == nil {
		return TLSVerdict{Verdict: result.Unreachable, Reason: result.ReasonNoHandshake}
	}
	if !a.OK {
		switch a.ErrClass {
		case ErrConnect:
			return TLSVerdict{Verdict: result.Unreachable, Reason: result.ReasonConnectFailed}
		case ErrBlocked:
			return TLSVerdict{Verdict: result.Skipped, Reason: result.ReasonBlocked}
		case ErrBudget:
			return TLSVerdict{Verdict: result.Skipped, Reason: result.ReasonBudget}
		case ErrCanceled:
			return TLSVerdict{Verdict: result.Skipped, Reason: result.ReasonDeadline}
		}
	}

	if ok(a) {
		v := TLSVerdict{PQGroup: a.Group, Version: a.Version}
		switch {
		case ok(in.B) && isPQ(in.B):
			v.Verdict = result.PQReady
			v.PreferredGroup, v.Version = in.B.Group, in.B.Version
		case ok(in.B):
			v.Verdict = result.PQAcceptedNotPreferred
			v.PreferredGroup, v.Version = in.B.Group, in.B.Version
		default:
			// PQ works, but the browser-like probe failed (flaky or odd
			// server). PQ-only succeeded, so count it as ready and say why.
			v.Verdict = result.PQReady
			v.Reason = result.ReasonBrowserProbeFailed
			v.PreferredGroup = a.Group
		}
		return v
	}

	// A failed.
	if ok(in.B) {
		return TLSVerdict{Verdict: result.ClassicOnly, Reason: tls12Reason(in.B),
			PreferredGroup: in.B.Group, Version: in.B.Version}
	}
	if ok(in.C) {
		v := TLSVerdict{Verdict: result.ClassicOnly, Reason: tls12Reason(in.C),
			PreferredGroup: in.C.Group, Version: in.C.Version}
		if ConnLevel(a) && ConnLevel(in.B) {
			switch {
			case ok(in.CPad):
				v.Reason = result.ReasonPQCodepointIntolerant
			case ConnLevel(in.CPad):
				v.Verdict = result.PQIntolerant
				v.Reason = result.ReasonSizeIntolerant
			}
		}
		return v
	}
	if h := in.Hygiene; h != nil && (isTrue(h.TLS10) || isTrue(h.TLS11) || isTrue(h.RSAKex)) {
		return TLSVerdict{Verdict: result.ClassicOnly, Reason: result.ReasonLegacyOnly}
	}
	return TLSVerdict{Verdict: result.Unreachable, Reason: result.ReasonNoHandshake}
}

func isTrue(b *bool) bool { return b != nil && *b }
