package feedfetch_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4473: only an AS that asn.csv lists counts as having no prefix of the family; everything else an AS entry can
// meet stays a failure.

const noPrefixCSV = "start_ip,end_ip,asn,name,domain\n203.0.113.0,203.0.113.255,AS64500,V4OnlyNet,v4only.net\n" +
	"2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net,v6.net\n"

// The batch names each AS with no prefix of the family, and none that has one.
func TestWhoisNamesTheASesWithNoPrefixOfTheFamily(t *testing.T) {
	for _, tc := range []struct {
		ipv6 bool
		want []string
	}{
		{true, []string{"AS64500"}},
		{false, []string{"AS64501"}},
	} {
		f, feed, _ := whoisFixture(t)
		if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
			t.Fatal(err)
		}
		res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64501", IPv6: tc.ipv6})
		if !reflect.DeepEqual(res.NoPrefixes, tc.want) || res.Failed {
			t.Errorf("ipv6=%v: NoPrefixes=%q Failed=%v, want %q and no failure", tc.ipv6, res.NoPrefixes, res.Failed, tc.want)
		}
	}
}

// Scenario: an AS asn.csv does not list sits beside an AS with no prefix of the family.
// Then the unknown AS still fails the batch: the marker is left, and only the known AS is named as having no prefix.
func TestWhoisStillFailsAnUnknownASBesideOneWithNoPrefix(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64599", IPv6: true})
	if !res.Failed || !strings.Contains(res.Log, "Collecting ASN: AS64599... Failed to collect ASN") {
		t.Errorf("Failed=%v, log:\n%s\nwant the unknown AS failed", res.Failed, res.Log)
	}
	if !reflect.DeepEqual(res.NoPrefixes, []string{"AS64500"}) {
		t.Errorf("NoPrefixes = %q, want only the AS asn.csv lists", res.NoPrefixes)
	}
	if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err != nil {
		t.Errorf("the failure marker is missing (%v), want it left for the unknown AS", err)
	}
}

// Scenario: asn.csv cannot be read whole (a row past the scanner's limit) after the AS's row.
// Then the AS is a failure, never an AS with no prefix: a file read in part says nothing of what it lists.
func TestWhoisFailsAnASOfAnASNCSVThatCannotBeReadWhole(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	csv := "203.0.113.0,203.0.113.255,AS64500,V4OnlyNet,v4only.net\n" + strings.Repeat("x", 17<<20) + "\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true})
	if !res.Failed || res.Found || len(res.NoPrefixes) != 0 {
		t.Errorf("Failed=%v Found=%v NoPrefixes=%q, want the entry failed", res.Failed, res.Found, res.NoPrefixes)
	}
	if got, _ := os.ReadFile(orig); string(got) != "2001:db8::-2001:db8::ffff\n" {
		t.Errorf("published copy = %q, want the previous one kept", got)
	}
}
