// Package validate normalises and validates user-supplied domains (plan R7).
package validate

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Errors returned by Domain. They are safe to show to end users.
var (
	ErrEmpty        = errors.New("enter a domain name")
	ErrTooLong      = errors.New("domain name is too long")
	ErrIPLiteral    = errors.New("IP addresses are not accepted; enter a domain name")
	ErrPort         = errors.New("ports are not accepted; enter a bare domain name")
	ErrInvalid      = errors.New("not a valid domain name")
	ErrSingleLabel  = errors.New("enter a fully qualified domain name (e.g. example.com)")
	ErrPublicSuffix = errors.New("that is a public suffix; enter a registered domain (e.g. example.co.uk)")
)

var profile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.ValidateLabels(true),
	idna.StrictDomainName(true),
	idna.Transitional(false),
)

// Domain normalises input to a lowercase ASCII (A-label) domain that is an
// eTLD+1 or below. A leading http(s):// scheme and any path are tolerated and
// stripped, since people paste URLs.
func Domain(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", ErrEmpty
	}
	if len(s) > 1024 {
		return "", ErrTooLong
	}
	lower := strings.ToLower(s)
	for _, scheme := range []string{"https://", "http://"} {
		if strings.HasPrefix(lower, scheme) {
			s = s[len(scheme):]
			break
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if strings.Contains(s, "@") {
		return "", ErrInvalid
	}
	// IP literals, including bracketed IPv6 and IPv6 with a port.
	if strings.HasPrefix(s, "[") {
		return "", ErrIPLiteral
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", ErrIPLiteral
	}
	if strings.Count(s, ":") > 1 {
		return "", ErrIPLiteral
	}
	if strings.Contains(s, ":") {
		host := s[:strings.IndexByte(s, ':')]
		if _, err := netip.ParseAddr(host); err == nil {
			return "", ErrIPLiteral
		}
		return "", ErrPort
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", ErrEmpty
	}
	ascii, err := profile.ToASCII(s)
	if err != nil {
		return "", ErrInvalid
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return "", ErrTooLong
	}
	labels := strings.Split(ascii, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return "", ErrInvalid
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", ErrInvalid
			}
		}
	}
	if len(labels) < 2 {
		return "", ErrSingleLabel
	}
	tld := labels[len(labels)-1]
	if strings.Trim(tld, "0123456789") == "" {
		// all-numeric TLD: an IPv4-ish literal such as 1.2.3 or 0x7f.1
		return "", ErrIPLiteral
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(ascii); err != nil {
		return "", ErrPublicSuffix
	}
	return ascii, nil
}

// HostUnder reports whether name equals domain or is a subdomain of it.
func HostUnder(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}
