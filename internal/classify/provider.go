package classify

import (
	"net/netip"
	"strings"
)

// Providers.
const (
	ProviderCloudflare = "cloudflare"
	ProviderAWS        = "aws"
	ProviderAzure      = "azure"
	ProviderGeneric    = "generic"
)

// cloudflareRanges is https://www.cloudflare.com/ips-v4 and ips-v6 as of
// 2026-12. Embedded (no runtime refresh in v1, see README "Limitations").
var cloudflareRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsCloudflareIP reports whether ip is in Cloudflare's published ranges.
func IsCloudflareIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range cloudflareRanges {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Provider guesses the hosting provider from the probed IP and the leaf
// certificate issuer. It returns the provider and whether only a CDN edge was
// tested (origin not reached).
func Provider(ip netip.Addr, issuer string) (provider string, edgeOnly bool) {
	if ip.IsValid() && IsCloudflareIP(ip) {
		return ProviderCloudflare, true
	}
	is := strings.ToLower(issuer)
	switch {
	case strings.Contains(is, "cloudflare"):
		return ProviderCloudflare, true
	case strings.Contains(is, "amazon"):
		return ProviderAWS, false
	case strings.Contains(is, "microsoft"):
		return ProviderAzure, false
	}
	return ProviderGeneric, false
}
