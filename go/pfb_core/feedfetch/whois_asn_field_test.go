package feedfetch_test

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Scenario (issue #4473, PR #4481 delta review N2): asn.csv lists an AS whose every row is of the other family and whose
// unquoted name holds a bare quote, as in `...,AS64502,Foo "Bar" Inc,d`.
// Given such rows only and a published copy for an IPv4 list of AS64502, when the batch runs, then the asn column still
// names the AS: it is the exclusive no-prefix outcome, and the list is published empty.
func TestWhoisReadsTheASNColumnPastABareQuoteInTheName(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	csv := "start_ip,end_ip,asn,name,domain\n" +
		"2001:db8:2::,2001:db8:2::ffff,AS64502,Foo \"Bar\" Inc,foobar.example\n" +
		"2001:db8:3::,2001:db8:3::ffff,AS64502,Foo \"Bar\" Inc,foobar.example\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orig, []byte("198.51.100.0-198.51.100.255\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64502", IPv6: false})
	if res.Failed || !res.Found || !res.NoPrefixesOnly || !reflect.DeepEqual(res.NoPrefixes, []string{"AS64502"}) {
		t.Errorf("Failed=%v Found=%v NoPrefixesOnly=%v NoPrefixes=%q, want the exclusive no-prefix outcome for AS64502",
			res.Failed, res.Found, res.NoPrefixesOnly, res.NoPrefixes)
	}
	if got, _ := os.ReadFile(orig); string(got) != "\n" {
		t.Errorf("published copy = %q, want the list published empty", got)
	}
}
