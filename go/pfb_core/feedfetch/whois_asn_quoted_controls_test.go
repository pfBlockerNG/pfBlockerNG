package feedfetch_test

import (
	"context"
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4473 (PR #4481 review D1/N1), controls of the quoted asn field: a quoted "AS64500" counts only as the whole asn
// column. Given asn.csv whose one row names AS64500 only in its name column, or quotes a longer AS in its asn column,
// and a published copy for an IPv4 list of AS64500, when the batch runs, then the entry fails, nothing is collected or
// named as having no prefix, and the published copy stays.
func TestWhoisCountsAQuotedASOnlyInTheASNColumn(t *testing.T) {
	const previous = "203.0.113.0-203.0.113.255\n"
	for _, tc := range []struct{ name, csv string }{
		{"the name column is the quoted AS, a range of the list's family",
			"start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64501,\"AS64500\",peer.example\n"},
		{"the name column is the quoted AS, a range of the other family",
			"start_ip,end_ip,asn,name,domain\n2001:db8:1::,2001:db8:1::ffff,AS64501,\"AS64500\",peer.example\n"},
		{"the name column holds the AS in escaped quotes",
			"start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64501,\"see \"\"AS64500\"\" here\",peer.example\n"},
		{"the asn column quotes a longer AS",
			"start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,\"AS645001\",Example,example.net\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			if err := os.WriteFile(f.ASNCSV, []byte(tc.csv), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(orig, []byte(previous), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
			if !res.Failed || res.Found || res.NoPrefixesOnly || len(res.NoPrefixes) != 0 {
				t.Errorf("Failed=%v Found=%v NoPrefixesOnly=%v NoPrefixes=%q, want the entry failed and no AS named",
					res.Failed, res.Found, res.NoPrefixesOnly, res.NoPrefixes)
			}
			if got, _ := os.ReadFile(orig); string(got) != previous {
				t.Errorf("published copy = %q, want the previous one kept", got)
			}
		})
	}
}
