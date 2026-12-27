package feedfetch_test

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review F3 (issue #4473): only an AS with no prefix of the family that is itself read past the whole-batch
// budget times the batch out. A populated entry that ends late after one read in time is published as before, with no
// timeout and nothing reported skipped.

// Scenario: an AS with no prefix read within the budget, then a domain whose lookup ends past it.
// Given an IPv6 list of AS64500 (IPv4 rows only) and host.example, a one-minute budget, and a clock that reads the start
// until the host's lookup ran and an hour on after it, when the batch runs, then every entry was processed: the host's
// address is published, AS64500 is named as an AS with no IPv6 prefix, and no timeout is logged.
func TestWhoisPublishesALatePopulatedEntryAfterANoPrefixASReadInTime(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	geoiptest.WriteASN(t, f.ASNDB, noPrefixRows)
	base, late := time.Unix(1_000_000, 0), false
	f.Now = func() time.Time {
		if late {
			return base.Add(time.Hour)
		}
		return base
	}
	f.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		late = true // the lookup ends past the budget
		return []netip.Addr{netip.MustParseAddr("2001:db8::5")}, nil
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,host.example", IPv6: true,
		Budget: time.Minute})
	if !res.Found || len(res.ErrorLog) != 0 || strings.Contains(res.Log, "TIMED OUT") {
		t.Errorf("Found=%v ErrorLog=%q, want the host published and no timeout; log:\n%s", res.Found, res.ErrorLog, res.Log)
	}
	if len(res.NoPrefixes) != 1 || res.NoPrefixes[0] != "AS64500" {
		t.Errorf("NoPrefixes = %v, want [AS64500]", res.NoPrefixes)
	}
	if got, _ := os.ReadFile(orig); string(got) != "### Domain: host.example ###\n2001:db8::5\n" {
		t.Errorf("published copy = %q, want the host's address", got)
	}
}
