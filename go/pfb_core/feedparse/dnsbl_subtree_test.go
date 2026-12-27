package feedparse

import (
	"reflect"
	"testing"
)

// GIVEN a line that begins with a dot WHEN a Custom Source has it THEN the dot stays in its row: the domain with all its subdomains, a top-level
// domain too. A downloaded feed loses the dot as before, and a line that is more than a domain is read as before, as is
// one under an Adblock header (issue #6119).
func TestALeadingDotOfACustomSourceStays(t *testing.T) {
	for _, c := range []struct{ line, typed, downloaded string }{
		{".example.com", ".example.com", "example.com"},
		{" .Example.COM # why\r\n", ".example.com", "example.com"},
		{".example.com\t# why", ".example.com", "example.com"},
		{".example.com.", ".example.com", "example.com"},
		{".xyz", ".xyz", ""},
		{".co.uk", ".co.uk", "co.uk"},
		{".bücher.example", ".xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"._x.xn--4dbrk0ce", "._x.xn--4dbrk0ce", "_x.xn--4dbrk0ce"}, // an ASCII name is taken as it is, not checked as an internationalized one
		{".-q.xn--4dbrk0ce", ".-q.xn--4dbrk0ce", "-q.xn--4dbrk0ce"},
		{"example.com", "example.com", "example.com"},
		{"xyz", "", ""},
		{"..example.com", "example.com", "example.com"},
		{".123", "", ""},
		{".192.0.2.1", "", ""},
		{".example.com/ads", "", ""},
		{"0.0.0.0 .example.com", "example.com", "example.com"},
		{".", "", ""},
	} {
		for _, custom := range []bool{true, false} {
			want := c.downloaded
			if custom {
				want = c.typed
			}
			var rows []DNSBLRow
			if want != "" {
				rows = []DNSBLRow{{Text: want}}
			}
			if got := NewDNSBLParser(DNSBLConfig{Custom: custom, ParseMode: ParseStrict}).Line(c.line); !reflect.DeepEqual(got.Rows, rows) {
				t.Errorf("%q, typed %t: rows %+v, want %+v", c.line, custom, got.Rows, rows)
			}
		}
	}
	adblock := NewDNSBLParser(DNSBLConfig{Custom: true, ABPFeed: true, ParseMode: ParseStrict})
	for _, line := range []string{".example.com", ".imgur.com/lumbar.gif"} { // a part of an address there, which the DNSBL cannot match
		if got := adblock.Line(line); len(got.Rows) != 0 || !got.Unread {
			t.Errorf("%q under an Adblock header: %+v, want it unread", line, got)
		}
	}
}
