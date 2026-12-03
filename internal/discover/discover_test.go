package discover

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const crtJSON = `[
 {"name_value":"sample.io\nwww.sample.io","not_before":"2026-01-01T00:00:00","entry_timestamp":"2026-01-01T00:10:00.123"},
 {"name_value":"API.sample.io\n*.sample.io\ndashboard.sample.io.","not_before":"2026-06-01T00:00:00","entry_timestamp":"2026-06-01T00:00:01"},
 {"name_value":"api.sample.io","not_before":"2025-01-01T00:00:00","entry_timestamp":"2025-01-01T00:00:00"},
 {"name_value":"evilsample.io\nsample.io.evil.com\nadmin@sample.io\nfoo.*.sample.io\nold.sample.io","not_before":"2024-01-01T00:00:00","entry_timestamp":""}
]`

func TestNormalize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("q") != "%.sample.io" || q.Get("output") != "json" || q.Get("exclude") != "expired" || q.Get("deduplicate") != "Y" {
			t.Errorf("query = %v", q)
		}
		w.Write([]byte(crtJSON))
	}))
	defer srv.Close()
	entries, err := (&Crtsh{BaseURL: srv.URL + "/"}).Fetch(context.Background(), "sample.io")
	if err != nil {
		t.Fatal(err)
	}
	ns := Normalize(entries, "sample.io")
	if !ns.WildcardCert {
		t.Error("wildcard cert not flagged")
	}
	var got []string
	for _, n := range ns.Names {
		got = append(got, n.Name)
	}
	slices.Sort(got)
	want := []string{"api.sample.io", "dashboard.sample.io", "old.sample.io", "sample.io", "www.sample.io"}
	if !slices.Equal(got, want) {
		t.Errorf("names = %v, want %v", got, want)
	}
	sel, capped := Select(ns, "sample.io", 0)
	if !slices.Equal(sel, []string{"sample.io", "www.sample.io", "api.sample.io", "dashboard.sample.io", "old.sample.io"}) || capped {
		t.Errorf("select = %v", sel)
	}
	sel, capped = Select(ns, "sample.io", 3)
	if len(sel) != 3 || !capped || sel[2] != "api.sample.io" {
		t.Errorf("capped select = %v", sel)
	}
}

func TestSelectAddsApexAndWWW(t *testing.T) {
	sel, _ := Select(Names{}, "example.com", 0)
	if !slices.Equal(sel, []string{"example.com", "www.example.com"}) {
		t.Errorf("select = %v", sel)
	}
}

func TestFetchRetries(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(502)
			return
		}
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	if _, err := (&Crtsh{BaseURL: srv.URL + "/", Backoff: time.Millisecond}).Fetch(context.Background(), "x.com"); err != nil || calls != 2 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestFileCache(t *testing.T) {
	c := &FileCache{Dir: t.TempDir(), TTL: time.Hour}
	if _, ok := c.Get("a.com"); ok {
		t.Fatal("empty cache hit")
	}
	c.Put("a.com", Names{Names: []Name{{Name: "a.com"}}, WildcardCert: true})
	n, ok := c.Get("a.com")
	if !ok || !n.WildcardCert || n.Names[0].Name != "a.com" {
		t.Fatalf("got %+v %v", n, ok)
	}
	c.TTL = -time.Second
	if _, ok := c.Get("a.com"); ok {
		t.Fatal("stale entry returned")
	}
}

func TestParsePorts(t *testing.T) {
	ps, err := ParsePorts("443, 8443,22,2222/ssh,993/tls")
	if err != nil {
		t.Fatal(err)
	}
	want := []PortSpec{{443, "tls"}, {8443, "tls"}, {22, "ssh"}, {2222, "ssh"}, {993, "tls"}}
	if !slices.Equal(ps, want) {
		t.Errorf("got %v", ps)
	}
	for _, bad := range []string{"", "0", "70000", "x", "443/http"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseHostsFile(t *testing.T) {
	in := `# comment
app.internal
Lab.Test:18443,12222/ssh 127.0.0.1
10.0.0.5
[::1]:443
`
	hs, err := ParseHostsFile(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 4 {
		t.Fatalf("got %d entries", len(hs))
	}
	if hs[0].Name != "app.internal" || hs[0].IP.IsValid() || hs[0].Ports != nil {
		t.Errorf("0: %+v", hs[0])
	}
	if hs[1].Name != "lab.test" || hs[1].IP.String() != "127.0.0.1" || !slices.Equal(hs[1].Ports, []PortSpec{{18443, "tls"}, {12222, "ssh"}}) {
		t.Errorf("1: %+v", hs[1])
	}
	if hs[2].IP.String() != "10.0.0.5" {
		t.Errorf("2: %+v", hs[2])
	}
	if hs[3].IP.String() != "::1" || hs[3].Ports[0].Port != 443 {
		t.Errorf("3: %+v", hs[3])
	}
	for _, bad := range []string{"a b c", "host 1.2.3", "host:99999", "[::1"} {
		if _, err := ParseHostsFile(strings.NewReader(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestResolveLocalhost(t *testing.T) {
	r := Resolve(context.Background(), NewResolver("", nil), "localhost")
	if r.Err != nil || len(r.V4)+len(r.V6) == 0 {
		t.Skipf("localhost does not resolve here: %v", r.Err)
	}
}
