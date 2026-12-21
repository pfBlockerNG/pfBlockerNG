package feedparse

import (
	"io"
	"slices"
	"strings"
	"testing"
)

// The blanks behind an IPv6 address are removed only from an address the set takes (issue #5160): a spelling that PHP's loose
// group check passes but no address has (a blank or a sign inside a group, a zone) stays the parse failure it was.
func TestDNSBLIPv6BlankDoesNotUncoverARefusedSpelling(t *testing.T) {
	for _, line := range []string{
		"[2606:4700:\f1::5]\f",
		"2606:4700::+123\f",
		"[fe80::1%em0]\f",
	} {
		got := NewDNSBLParser(DNSBLConfig{DNSBLIP: true, ParseMode: ParseStrict}).Line(line + "\n")
		if len(got.IP4) != 0 || len(got.IP6) != 0 || !slices.Equal(got.Fail, []string{line}) {
			t.Errorf("%q: got ip4 %q, ip6 %q, fail %q; want the line as a parse failure alone", line, got.IP4, got.IP6, got.Fail)
		}
	}
}

// A Ponomocup row's IP column goes to the IPv6 list as the address alone too.
func TestDNSBLIPv6BlankInAPonomocupRow(t *testing.T) {
	feed, err := ParseDNSBLFeed(strings.NewReader("timestamp,x,y\n2606:4700::2,pon,2606:4700::1\f,d,e,f,g,h,i\n"),
		DNSBLConfig{DNSBLIP: true, ParseMode: ParseStrict}, io.Discard, Sink{})
	if want := []string{"2606:4700::1"}; err != nil || !slices.Equal(feed.IP6, want) {
		t.Fatalf("got %q, %v; want %q", feed.IP6, err, want)
	}
}
