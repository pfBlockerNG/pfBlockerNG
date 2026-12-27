package feedfetch_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Scenario (issue #4473): an AS with no prefix of the family is the only entry left once every other entry failed.
// Given an IPv6 list of an AS that asn.mmdb lists with IPv4 rows only, beside a domain that does not resolve, an AS that
// asn.mmdb does not list, or a batch that runs out of time after the AS, and the copy a previous run published, when the
// batch runs, then nothing resolved: the previous copy stays, the entry failure leaves the marker, and the AS with no
// prefix never stands for a resolved list.
func TestWhoisWithOnlyANoPrefixASLeftBesideFailuresResolvesNothing(t *testing.T) {
	for _, tc := range []struct {
		name, list string
		timeout    bool
	}{
		{"a domain that does not resolve", "AS64500,bad.invalid", false},
		{"an AS asn.mmdb does not list", "AS64500,AS64599", false},
		{"a batch that runs out of time after the AS", "AS64500,AS64501", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			geoiptest.WriteASN(t, f.ASNDB, noPrefixRows)
			f.Lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("lookup failed") }
			req := feedfetch.WhoisRequest{List: tc.list, IPv6: true}
			if tc.timeout {
				// the batch clock: the start and the first entry's budget check read the start, the second entry's an hour on
				base, calls := time.Unix(1_000_000, 0), 0
				f.Now = func() time.Time {
					calls++
					if calls <= 2 {
						return base
					}
					return base.Add(time.Hour)
				}
				req.Budget = time.Minute
			}
			if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, req)
			if res.Found || !res.Failed {
				t.Errorf("Found=%v Failed=%v, want nothing resolved and the batch failed; log:\n%s", res.Found, res.Failed, res.Log)
			}
			if got, _ := os.ReadFile(orig); string(got) != "2001:db8::-2001:db8::ffff\n" {
				t.Errorf("published copy = %q, want the previous one kept", got)
			}
			if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err != nil {
				t.Errorf("the failure marker is missing (%v), want it left", err)
			}
		})
	}
}
