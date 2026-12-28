package decider

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario: a feed lists a subdomain of a domain that the user blocks with its subdomains (issue #6264)
// GIVEN a Custom Source of a group with NXDOMAIN, and a feed of a group with Null Block, with no rule beside theirs
// WHEN a client asks for the subdomain
// THEN the user's group answers and is logged; with the domain alone in the source, the subdomain is the feed's.
func TestASourceThatCoversSubdomainsComesBeforeAFeed(t *testing.T) {
	for _, c := range []struct{ source, feed, want, group string }{
		{".shop.example^", "ads.shop.example", "nxdomain", "DNSBL_Own"},
		{".shop.example^", "ads.shop.example\n||shop.example^", "nxdomain", "DNSBL_Own"},
		{".shop.example", "ads.shop.example", "nxdomain", "DNSBL_Own"},
		{"||shop.example^", "ads.shop.example", "nxdomain", "DNSBL_Own"},
		{".shop.example", "||ads.shop.example^", "nxdomain", "DNSBL_Own"},
		{"shop.example", "ads.shop.example", "block", "DNSBL_Base"},
	} {
		b := baseline(strings.Split(c.feed, "\n")...)
		b.set.Feeds = append(b.set.Feeds, dnsbl.Feed{Name: "Mine", Group: "DNSBL_Own", LogFlag: "3", Provenance: "user", Rows: []string{c.source}})
		if got := asks(t, b.open(t), other, "ads.shop.example", RR_TYPE_A); got != c.want {
			t.Errorf("%s over %s: %s, want %s", c.source, c.feed, got, c.want)
		}
		b.rowsMu.Lock()
		if rows := strings.Join(b.rows, "\n"); !strings.Contains(rows, c.group) {
			t.Errorf("%s over %s: rows %q, want %s", c.source, c.feed, rows, c.group)
		}
		b.rowsMu.Unlock()
	}
}
