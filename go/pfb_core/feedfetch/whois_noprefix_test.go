package feedfetch_test

import (
	"bytes"
	"cmp"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Issue #4473: only an AS that asn.mmdb lists counts as having no prefix of the family; everything else an AS entry can
// meet stays a failure.

const noPrefixRows = "203.0.113.0,203.0.113.255,AS64500,V4OnlyNet\n" +
	"2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net\n"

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
		geoiptest.WriteASN(t, f.ASNDB, noPrefixRows)
		res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64501", IPv6: tc.ipv6})
		if !reflect.DeepEqual(res.NoPrefixes, tc.want) || res.Failed {
			t.Errorf("ipv6=%v: NoPrefixes=%q Failed=%v, want %q and no failure", tc.ipv6, res.NoPrefixes, res.Failed, tc.want)
		}
	}
}

// Scenario: an AS asn.mmdb does not list sits beside an AS with no prefix of the family.
// Then the unknown AS still fails the batch: the marker is left, and only the known AS is named as having no prefix.
func TestWhoisStillFailsAnUnknownASBesideOneWithNoPrefix(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	geoiptest.WriteASN(t, f.ASNDB, noPrefixRows)
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64599", IPv6: true})
	if !res.Failed || !strings.Contains(res.Log, "Collecting ASN: AS64599... Failed to collect ASN") {
		t.Errorf("Failed=%v, log:\n%s\nwant the unknown AS failed", res.Failed, res.Log)
	}
	if !reflect.DeepEqual(res.NoPrefixes, []string{"AS64500"}) {
		t.Errorf("NoPrefixes = %q, want only the AS asn.mmdb lists", res.NoPrefixes)
	}
	if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err != nil {
		t.Errorf("the failure marker is missing (%v), want it left for the unknown AS", err)
	}
}

// Scenario: asn.mmdb is damaged, or an AS of it is read before the damage.
// Then the AS is a failure, never an AS with no prefix: a file read in part says nothing of what it lists.
func TestWhoisFailsAnASOfAnASNDatabaseThatCannotBeReadWhole(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, db string) error{
		"no database": func(_ *testing.T, db string) error {
			return os.WriteFile(db, []byte("<html>maintenance</html>"), 0o600)
		},
		"a record whose map is damaged": func(_ *testing.T, db string) error {
			b, err := os.ReadFile(db)
			return cmp.Or(err, os.WriteFile(db, bytes.Replace(b, []byte("\xe3Casn"), []byte("\xffCasn"), 1), 0o600))
		},
		"a tree damaged after the AS": func(t *testing.T, db string) error { geoiptest.DamageTree(t, db); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			geoiptest.WriteASN(t, f.ASNDB, noPrefixRows+"2001:db8:2::,2001:db8:2::ffff,AS64502,Other\n")
			whole, err := os.ReadFile(f.ASNDB)
			if err != nil {
				t.Fatal(err)
			}
			if err := damage(t, f.ASNDB); err != nil {
				t.Fatal(err)
			}
			if damaged, err := os.ReadFile(f.ASNDB); err != nil || bytes.Equal(damaged, whole) {
				t.Fatalf("the database was not damaged (%v)", err)
			}
			if err := os.WriteFile(orig, []byte("2001:db8::/112\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true})
			if !res.Failed || res.Found || len(res.NoPrefixes) != 0 {
				t.Errorf("Failed=%v Found=%v NoPrefixes=%q, want the entry failed", res.Failed, res.Found, res.NoPrefixes)
			}
			if got, _ := os.ReadFile(orig); string(got) != "2001:db8::/112\n" {
				t.Errorf("published copy = %q, want the previous one kept", got)
			}
		})
	}
}
