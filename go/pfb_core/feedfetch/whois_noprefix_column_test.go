package feedfetch_test

import (
	"context"
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Scenario (issue #4473, PR #4481 review): asn.csv names the requested AS only inside another AS's quoted name.
// Given asn.csv (start_ip,end_ip,asn,name,domain) whose one row is an IPv6 range of AS64501, its quoted name holding
// ",AS64500,", and a published copy for an IPv4 list of AS64500, when the batch runs, then asn.csv does not list AS64500
// in its ASN column: the entry fails, nothing is named as having no prefix, and the published copy stays.
func TestWhoisKnowsAnASOnlyFromTheASNColumn(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	csv := "start_ip,end_ip,asn,name,domain\n2001:db8:1::,2001:db8:1::ffff,AS64501,\"Peer,AS64500,Holdings\",peer.example\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orig, []byte("198.51.100.0-198.51.100.255\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
	if !res.Failed || res.Found || len(res.NoPrefixes) != 0 {
		t.Errorf("Failed=%v Found=%v NoPrefixes=%q, want the entry failed and no AS named", res.Failed, res.Found, res.NoPrefixes)
	}
	if got, _ := os.ReadFile(orig); string(got) != "198.51.100.0-198.51.100.255\n" {
		t.Errorf("published copy = %q, want the previous one kept", got)
	}
}
