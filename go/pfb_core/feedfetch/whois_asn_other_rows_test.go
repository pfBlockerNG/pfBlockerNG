package feedfetch_test

import (
	"context"
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4605: an AS entry takes the ranges of the rows whose asn column is that AS, and no others. The free-text name
// column follows the asn column, so another AS's row whose name is "AS<n>", whose quoted name holds ",AS<n>,", or whose
// quoted name continues on a line that reads like a row of AS<n>, is no row of AS<n>.

const otherRowsCSV = "start_ip,end_ip,asn,name,domain\n" +
	"10.0.0.0,10.0.0.255,AS64500,Example Net,example.net\n" +
	"192.0.2.0,192.0.2.255,AS64501,AS64500,other.example\n" +
	"198.51.100.0,198.51.100.255,AS64502,\"Foo,AS64500,Bar\",foo.example\n" +
	"203.0.113.0,203.0.113.255,AS64503,\"two\n9.9.9.0,9.9.9.255,AS64500,lines\",two.example\n" +
	"172.16.0.0,172.16.0.255,AS164500,Prefix Net,prefix.example\n" +
	"172.16.1.0,172.16.1.255,AS6450012,Long Net,long.example\n" +
	"172.16.2.0,172.16.2.255,AS64505,AS64504,named.example\n"

// Given asn.csv holds one AS64500 row and rows of other ASes that carry AS64500 in their names, or whose AS numbers
// start or end with 64500, when an IPv4 list of AS64500 runs, then the copy is the one AS64500 row's range.
func TestWhoisCollectsOnlyTheRowsWhoseASNColumnIsTheQueriedAS(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(otherRowsCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
	if !res.Found || res.Failed {
		t.Errorf("Found=%v Failed=%v, want Found; log:\n%s", res.Found, res.Failed, res.Log)
	}
	if got, _ := os.ReadFile(orig); string(got) != "10.0.0.0-10.0.0.255\n" {
		t.Errorf("published copy = %q, want only AS64500's own range %q", got, "10.0.0.0-10.0.0.255\n")
	}
}

// Given asn.csv names AS64504 only as another AS's name, and a copy a previous run published, when an IPv4 list of
// AS64504 runs, then asn.csv lists no AS64504 row: the entry fails and the previous copy stays.
func TestWhoisFailsAnASThatOnlyAnotherRowsNameHolds(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(otherRowsCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orig, []byte("198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64504", IPv6: false})
	if res.Found || !res.Failed {
		t.Errorf("Found=%v Failed=%v, want the entry failed; log:\n%s", res.Found, res.Failed, res.Log)
	}
	if got, _ := os.ReadFile(orig); string(got) != "198.51.100.7\n" {
		t.Errorf("published copy = %q, want the previous one kept", got)
	}
}
