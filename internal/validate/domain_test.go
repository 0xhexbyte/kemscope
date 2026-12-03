package validate

import "testing"

func TestDomainAccepts(t *testing.T) {
	cases := map[string]string{
		"sample.io":                      "sample.io",
		"  SAMPLE.IO.  ":                 "sample.io",
		"https://www.sample.io/path?x=1": "www.sample.io",
		"http://Example.COM":             "example.com",
		"bücher.de":                      "xn--bcher-kva.de",
		"example.co.uk":                  "example.co.uk",
		"a.b.example.co.uk":              "a.b.example.co.uk",
		"foo.github.io":                  "foo.github.io",
		"testlab.test":                   "testlab.test",
		"xn--bcher-kva.de":               "xn--bcher-kva.de",
		"a-b.example.com":                "a-b.example.com",
		"例え.jp":                          "xn--r8jz45g.jp",
	}
	for in, want := range cases {
		got, err := Domain(in)
		if err != nil || got != want {
			t.Errorf("Domain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestDomainRejects(t *testing.T) {
	cases := map[string]error{
		"":                     ErrEmpty,
		"   ":                  ErrEmpty,
		"1.2.3.4":              ErrIPLiteral,
		"[::1]":                ErrIPLiteral,
		"[::1]:443":            ErrIPLiteral,
		"::1":                  ErrIPLiteral,
		"2001:db8::1":          ErrIPLiteral,
		"https://10.0.0.1/":    ErrIPLiteral,
		"1.2.3.4:443":          ErrIPLiteral,
		"1.2.3":                ErrIPLiteral,
		"127.1":                ErrIPLiteral,
		"example.com:8443":     ErrPort,
		"localhost":            ErrSingleLabel,
		"com":                  ErrSingleLabel,
		"co.uk":                ErrPublicSuffix,
		"github.io":            ErrPublicSuffix,
		"com.":                 ErrSingleLabel,
		"exa mple.com":         ErrInvalid,
		"exa_mple.com":         ErrInvalid,
		"-bad.com":             ErrInvalid,
		"bad-.com":             ErrInvalid,
		"a..com":               ErrInvalid,
		"user@example.com":     ErrInvalid,
		"*.example.com":        ErrInvalid,
		"example.com\x00.evil": ErrInvalid,
	}
	for in, want := range cases {
		got, err := Domain(in)
		if err != want {
			t.Errorf("Domain(%q) = %q, %v; want %v", in, got, err, want)
		}
	}
	long := ""
	for i := 0; i < 30; i++ {
		long += "abcdefghi."
	}
	if _, err := Domain(long + "com"); err != ErrTooLong {
		t.Errorf("long name: %v", err)
	}
}

func TestHostUnder(t *testing.T) {
	if !HostUnder("a.sample.io", "sample.io") || !HostUnder("sample.io", "sample.io") || HostUnder("evilsample.io", "sample.io") {
		t.Error("HostUnder wrong")
	}
}
