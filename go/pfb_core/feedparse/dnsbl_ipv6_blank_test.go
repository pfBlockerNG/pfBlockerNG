package feedparse

import (
	"io"
	"slices"
	"strings"
	"testing"
)

// TestDNSBLIPv6BlankIsNoPartOfTheAddress pins issue #5160: a bare IPv6 address with a form feed or a vertical tab behind it goes
// to the feed's IPv6 list as the address alone, on every kind of line that names one in a feed that is not an Adblock list (which
// takes no bare address).
func TestDNSBLIPv6BlankIsNoPartOfTheAddress(t *testing.T) {
	const addr = "2606:4700::1"
	for _, tc := range []struct {
		name, line string
		ip4, ip6   []string
	}{
		{"no blank", addr, nil, []string{addr}},
		{"as the feed wrote it", "2606:4700:0::0001\f", nil, []string{"2606:4700:0::0001"}},
		{"last group with a letter", "2606:4700::a\f", nil, []string{"2606:4700::a"}},
		{"form feed", addr + "\f", nil, []string{addr}},
		{"vertical tab", addr + "\v", nil, []string{addr}},
		{"vertical tab and form feed", addr + "\v\f", nil, []string{addr}},
		{"before a comment", addr + "\f # note", nil, []string{addr}},
		{"hosts line", "0.0.0.0 " + addr + "\f", nil, []string{addr}},
		{"in brackets", "[" + addr + "\f]", nil, []string{addr}},
		{"behind the brackets", "[" + addr + "]\f", nil, []string{addr}},
		{"in a URL", "http://[" + addr + "\f]/", nil, []string{addr}},
		{"Adblock anchor", "||" + addr + "\f^", nil, []string{addr}},
		{"Adblock anchor, space and form feed", "||" + addr + " \f^", nil, []string{addr}},
		{"Adblock anchor in brackets", "||[" + addr + "\v]^", nil, []string{addr}},
		{"IPv4-mapped", "::ffff:102:304\f", []string{"1.2.3.4"}, nil},
		{"unspecified", "0:0:0:0:0:0:0:0\f", nil, nil},
		{"network", "2606:4700::/32", nil, []string{"2606:4700::/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := NewDNSBLParser(DNSBLConfig{DNSBLIP: true, ParseMode: ParseStrict}).Line(tc.line + "\n")
			if !slices.Equal(got.IP4, tc.ip4) || !slices.Equal(got.IP6, tc.ip6) || len(got.Fail) != 0 || len(got.Rows) != 0 {
				t.Errorf("%q: got ip4 %q, ip6 %q, fail %q, rows %v; want ip4 %q, ip6 %q and nothing else", tc.line, got.IP4, got.IP6, got.Fail, got.Rows, tc.ip4, tc.ip6)
			}
		})
	}
}

// The feed's de-duplication sees one address, with the blank or without.
func TestDNSBLIPv6BlankAddressIsCollectedOnce(t *testing.T) {
	feed, err := ParseDNSBLFeed(strings.NewReader("2606:4700::1\f\n2606:4700::1\n"), DNSBLConfig{DNSBLIP: true, ParseMode: ParseStrict}, io.Discard, Sink{})
	if want := []string{"2606:4700::1"}; err != nil || !slices.Equal(feed.IP6, want) {
		t.Fatalf("got %q, %v; want %q", feed.IP6, err, want)
	}
}
