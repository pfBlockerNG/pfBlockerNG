package feedfetch_test

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// PR #4481 review L2 (issue #4473), controls: a quoted name that runs past a line end ends where its closing quote does,
// and the records after it are read as before.

// Given asn.csv whose AS64500 record has a quoted name spanning lines (with a doubled quote, or a lone quote that does not
// end the field), followed by a record of AS64501 with an IPv4 range only, when an IPv6 list of AS64501 runs, then
// AS64501 is an AS asn.csv lists with no IPv6 prefix, and an IPv4 list of AS64501 collects its range.
func TestWhoisReadsTheRecordAfterAQuotedNameAcrossLines(t *testing.T) {
	for _, tc := range []struct{ name, csv string }{
		{"a name across two lines", "198.51.100.0,198.51.100.255,AS64500,\"Example\nNet\",example.net\n"},
		{"a doubled quote at a line end", "198.51.100.0,198.51.100.255,AS64500,\"Example \"\"\nNet\"\"\",example.net\n"},
		{"a lone quote inside the name", "198.51.100.0,198.51.100.255,AS64500,\"Example \"A\" \nNet\",example.net\n"},
		{"CRLF line ends", "198.51.100.0,198.51.100.255,AS64500,\"Example\r\nNet\",example.net\r\n"},
		{"three lines", "198.51.100.0,198.51.100.255,AS64500,\"Example\n\nNet\",example.net\n"},
		{"a quoted last field before CRLF", "198.51.100.0,198.51.100.255,AS64500,\"Example\",\"example.net\"\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csv := "start_ip,end_ip,asn,name,domain\n" + tc.csv + "192.0.2.0,192.0.2.255,AS64501,V4Net,v4.example\n"
			f, feed, orig := whoisFixture(t)
			if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64501", IPv6: true})
			if !res.NoPrefixesOnly || res.Failed || !slices.Equal(res.NoPrefixes, []string{"AS64501"}) {
				t.Errorf("IPv6: NoPrefixesOnly=%v Failed=%v NoPrefixes=%v, want AS64501 with no IPv6 prefix; log:\n%s",
					res.NoPrefixesOnly, res.Failed, res.NoPrefixes, res.Log)
			}
			res = f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64501"})
			if got, _ := os.ReadFile(orig); !res.Found || res.Failed || string(got) != "192.0.2.0-192.0.2.255\n" {
				t.Errorf("IPv4: Found=%v Failed=%v copy=%q, want the AS's range; log:\n%s", res.Found, res.Failed, got, res.Log)
			}
		})
	}
}

// Given asn.csv whose AS64500 record, an IPv4 range, has a quoted name spanning two lines, when an IPv6 list of AS64500
// runs, then the record's first line names the AS: it is an AS with no IPv6 prefix.
func TestWhoisReadsTheASOfARecordWhoseNameSpansLines(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	csv := "start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64500,\"Example\nNet\",example.net\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true})
	if !res.NoPrefixesOnly || !slices.Equal(res.NoPrefixes, []string{"AS64500"}) {
		t.Errorf("NoPrefixesOnly=%v NoPrefixes=%v, want AS64500 with no IPv6 prefix; log:\n%s", res.NoPrefixesOnly,
			res.NoPrefixes, res.Log)
	}
}

// Given asn.csv whose AS64500 record has a quoted name ending a line with a doubled quote, so the name runs on, and whose
// next line, still inside the name, reads like a row of AS64599, when an IPv6 list of AS64599 runs, then that line is no
// record: AS64599 is no AS asn.csv lists and the entry fails.
func TestWhoisReadsNoASAfterADoubledQuoteAtALineEnd(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	csv := "start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64500,\"Example \"\"\n" +
		"192.0.2.0,192.0.2.255,AS64599,Net\"\"\",example.net\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64599", IPv6: true})
	if res.Found || !res.Failed || len(res.NoPrefixes) != 0 {
		t.Errorf("Found=%v Failed=%v NoPrefixes=%v, want the entry failed; log:\n%s", res.Found, res.Failed, res.NoPrefixes,
			res.Log)
	}
}

// Given asn.csv whose AS64500 record has an unquoted name holding a bare quote, followed by a record of AS64501 with an
// IPv4 range only, when an IPv6 list of AS64501 runs, then the bare quote opened no field: AS64501 is an AS asn.csv lists
// with no IPv6 prefix.
func TestWhoisReadsTheRecordAfterABareQuoteInAnUnquotedName(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	csv := "start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64500,Foo \"Bar Inc,foo.example\n" +
		"192.0.2.0,192.0.2.255,AS64501,V4Net,v4.example\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64501", IPv6: true})
	if !res.NoPrefixesOnly || !slices.Equal(res.NoPrefixes, []string{"AS64501"}) {
		t.Errorf("NoPrefixesOnly=%v NoPrefixes=%v, want AS64501 with no IPv6 prefix; log:\n%s", res.NoPrefixesOnly,
			res.NoPrefixes, res.Log)
	}
}
