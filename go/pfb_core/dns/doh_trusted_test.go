package dns

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// DoHTrusted takes a prefix (host bits masked) or a bare address (/32, /128); the PHP side emits addr/len with
// no leading zeros. A value that is neither is logged and ignored, never fatal: a stored value must not
// crash-loop the only :53 listener under `daemon -r`.
func TestTrustedPrefixes(t *testing.T) {
	cases := []struct {
		in   string
		want string // "" = ignored
	}{
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"198.51.100.7/24", "198.51.100.0/24"},
		{"192.0.2.7", "192.0.2.7/32"},
		{"192.0.2.7/32", "192.0.2.7/32"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"2001:db8::/32", "2001:db8::/32"},
		{"2001:db8::1/32", "2001:db8::/32"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"::1/128", "::1/128"},
		{"junk", ""},
		{"", ""},
		{"192.0.2.0/33", ""},
		{"192.0.2.0/", ""},
		{"192.0.2.300", ""},
		{"010.0.0.1", ""},
		{"010.0.0.0/8", ""},
		{"2001:db8::/129", ""},
		{"192.0.2.0/24 extra", ""},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			logs := &capturedLog{}
			got := parseTrusted([]string{c.in}, logs.logf)
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("%q must be ignored, got %v", c.in, got)
				}
				if n := logs.count(); n != 1 || !strings.Contains(logs.joined(), "--doh-trusted") || !strings.Contains(logs.joined(), c.in) {
					t.Fatalf("an ignored value is logged once and named, got %d lines: %s", n, logs.joined())
				}
				return
			}
			if len(got) != 1 || got[0] != netip.MustParsePrefix(c.want) {
				t.Fatalf("%q: got %v, want %s", c.in, got, c.want)
			}
			if logs.count() != 0 {
				t.Fatalf("a good value logs nothing, got: %s", logs.joined())
			}
		})
	}
}

func TestTrustedPrefixesKeepTheGoodOnesBesideABadOne(t *testing.T) {
	logs := &capturedLog{}
	got := parseTrusted([]string{"192.0.2.0/24", "junk", "2001:db8::1"}, logs.logf)
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::1/128")}
	if !reflect.DeepEqual(got, want) || logs.count() != 1 {
		t.Fatalf("got %v (%d log lines), want %v and one line for `junk`", got, logs.count(), want)
	}
}
