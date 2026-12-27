package feedfetch_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Issue #4473 (PR #4481 review): NoPrefixesOnly is the batch's exclusive outcome, true only when every entry resolved and
// each was an AS with no prefix of the family; an AS whose quoted name holds commas is still read from its asn column.
func TestWhoisReportsWhetherOnlyASesWithNoPrefixResolved(t *testing.T) {
	rows := "203.0.113.0,203.0.113.255,AS64500,\"V4 Only, Inc.\",v4only.net\n" +
		"2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net,v6.net\n"
	for _, tc := range []struct {
		name, list          string
		found, only, failed bool
		noPrefixes          []string
	}{
		{"an AS with no prefix alone", "AS64500", true, true, false, []string{"AS64500"}},
		{"beside a populated AS", "AS64500,AS64501", true, false, false, []string{"AS64500"}},
		{"beside an AS asn.mmdb does not list", "AS64500,AS64599", false, false, true, []string{"AS64500"}},
		{"a populated AS alone", "AS64501", true, false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, _ := whoisFixture(t)
			geoiptest.WriteASN(t, f.ASNDB, rows)
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: tc.list, IPv6: true})
			if res.Found != tc.found || res.NoPrefixesOnly != tc.only || res.Failed != tc.failed ||
				!reflect.DeepEqual(res.NoPrefixes, tc.noPrefixes) {
				t.Errorf("Found=%v NoPrefixesOnly=%v Failed=%v NoPrefixes=%q, want %v %v %v %q", res.Found, res.NoPrefixesOnly,
					res.Failed, res.NoPrefixes, tc.found, tc.only, tc.failed, tc.noPrefixes)
			}
		})
	}
}
