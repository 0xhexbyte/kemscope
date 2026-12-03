package discover

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCertSpotterPaginates(t *testing.T) {
	pages := map[string][]csIssuance{
		"":  {{ID: "1", DNSNames: []string{"a.sample.io", "*.sample.io"}, NotBefore: "2026-10-09T11:41:01Z"}},
		"1": {{ID: "2", DNSNames: []string{"payservices.sample.io"}, NotBefore: "2026-11-01T00:00:00Z"}},
		"2": {},
	}
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Query().Get("domain") != "sample.io" || r.URL.Query().Get("include_subdomains") != "true" {
			t.Errorf("bad query %s", r.URL.RawQuery)
		}
		json.NewEncoder(w).Encode(pages[r.URL.Query().Get("after")])
	}))
	defer srv.Close()
	entries, err := (&CertSpotter{BaseURL: srv.URL, APIKey: "k"}).Fetch(context.Background(), "sample.io")
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer k" {
		t.Errorf("auth header %q", gotAuth)
	}
	n := Normalize(entries, "sample.io")
	got := map[string]bool{}
	for _, x := range n.Names {
		got[x.Name] = true
		if x.LastSeen.IsZero() {
			t.Errorf("%s: zero LastSeen, RFC3339 not parsed", x.Name)
		}
	}
	if !got["a.sample.io"] || !got["payservices.sample.io"] || !got["sample.io"] || !n.WildcardCert {
		t.Errorf("names %v wildcard %v", got, n.WildcardCert)
	}
}

func TestCertSpotterHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer srv.Close()
	if _, err := (&CertSpotter{BaseURL: srv.URL}).Fetch(context.Background(), "sample.io"); err == nil {
		t.Fatal("want error on 429")
	}
}
