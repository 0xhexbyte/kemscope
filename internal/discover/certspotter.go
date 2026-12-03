package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CertSpotter queries the Cert Spotter issuances API. It returns only
// unexpired certificates and indexes new issuances faster than crt.sh, so it
// is the primary source; crt.sh is the fallback.
type CertSpotter struct {
	BaseURL  string // default https://api.certspotter.com/v1/issuances
	HTTP     *http.Client
	APIKey   string // optional; the unauthenticated quota is small
	MaxPages int    // default 50 (100 issuances per page)
}

type csIssuance struct {
	ID        string   `json:"id"`
	DNSNames  []string `json:"dns_names"`
	NotBefore string   `json:"not_before"`
}

// Fetch pages through all unexpired issuances for domain and its subdomains,
// returned as CTEntry rows so Normalize handles both sources.
func (c *CertSpotter) Fetch(ctx context.Context, domain string) ([]CTEntry, error) {
	base := c.BaseURL
	if base == "" {
		base = "https://api.certspotter.com/v1/issuances"
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	maxPages := c.MaxPages
	if maxPages == 0 {
		maxPages = 50
	}
	var out []CTEntry
	after := ""
	for page := 0; page < maxPages; page++ {
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
		if after != "" {
			q.Set("after", after)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		req.Header.Set("User-Agent", "kemscope/0.1 (+post-quantum readiness scanner)")
		if c.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.APIKey)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("certspotter: %w", err)
		}
		var batch []csIssuance
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("certspotter: HTTP %d", resp.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&batch)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("certspotter: decode: %w", err)
		}
		if len(batch) == 0 {
			return out, nil
		}
		for _, is := range batch {
			out = append(out, CTEntry{NameValue: strings.Join(is.DNSNames, "\n"), NotBefore: is.NotBefore})
		}
		after = batch[len(batch)-1].ID
	}
	return out, fmt.Errorf("certspotter: stopped after %d pages", maxPages)
}
