package decider

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6189): an allow or a temporary unlock lets a name through that DNSBL would block. The reply's row says what allowed it and
// which block that outranked, on the first query and on a repeated one, whose verdict comes from the cache.
func TestTheRowOfAnAllowedNameSaysWhichBlockTheAllowOutranked(t *testing.T) {
	plain := baseline("ads.example", "games.example", "tracker.example", "||wide.example^", "strict.example")
	plain.set.Whitelist = []string{"ads.example", ".wide.example", "nothing.example", "tracker.example", "search.example"}
	plain.set.SafeSearch = search
	plain.set.Feeds = append(plain.set.Feeds, feedOf("Again", "search.example"))
	plain.dns["cnameValidation"] = true

	covers := baseline("tracker.example")
	covers.set.Whitelist = []string{"news.example"}
	covers.dns["cnameValidation"] = true

	ranked := baseline("||fine.example^", "@@||fine.example^", "ads.example") // a feed's allow makes the verdict one of bands
	ranked.set.Whitelist = []string{"ads.example"}

	policies := baseline("ads.example", "games.example", "tracker.example", "chat.example")
	policies.set.Whitelist = []string{"games.example"}
	policies.dns["cnameValidation"] = true
	policies.with(kid, layer("p.kid", []string{"toys.example", "puzzle.example", "||club.example^", "@@||club.example^", "@@||chat.example^"}, func(l *Layer) {
		l.Set.Whitelist = []string{"toys.example", "ads.example"}
	}))
	policies.with(parent, layer("p.alias", nil, func(l *Layer) {
		l.DNS["cnameValidation"] = true
		l.Set.Feeds = append(l.Set.Feeds, feedOf("Own", "tracker.example"))
		l.Set.Whitelist = []string{"tracker.example"}
	}))
	const last = "192.0.2.30"
	policies.with(last, layer("p.toys", []string{"toys.example"}, func(l *Layer) { l.Set.Whitelist = []string{"toys.example"} }))
	policies.with(last, Layer{ID: "p.bypass", Bypass: true})

	for _, b := range []*layered{plain, covers, ranked, policies} {
		b.path = filepath.Join(t.TempDir(), "dnsbl.snapshot") // not a subtest's folder, which goes with it
	}
	for _, c := range []struct {
		what         string
		b            *layered
		client, name string
		unlock       string
		row          string // what follows the listener's interface
	}{
		{"a permit", plain, other, "ads.example", "", ",,permit,ads.example,Base,DNSBL_Base,ads.example"},
		{"a permit of a subtree", plain, other, "a.wide.example", "", ",,permit,.wide.example,Base,DNSBL_Base,wide.example"},
		{"an unlock", plain, other, "games.example", "games.example", ",,unlock,games.example,Base,DNSBL_Base,games.example"},
		{"a permit of a CNAME target", plain, other, "shop.example", "", ",,permit,tracker.example,Base,DNSBL_Base,tracker.example"},
		{"a permit of the name asked, for its CNAME target", covers, other, "news.example", "", ",,permit,news.example,Base,DNSBL_Base,tracker.example"},
		{"a permit that outranks nothing", plain, other, "nothing.example", "", ""},
		{"a name that nothing lists", plain, other, "free.example", "", ""},
		{"a feed's allow", ranked, other, "a.fine.example", "", ",,permit,.fine.example,Base,DNSBL_Base,fine.example"},
		{"a permit beside a feed's allow", ranked, other, "ads.example", "", ",,permit,ads.example,Base,DNSBL_Base,ads.example"},
		{"a permit of a policy over its own list", policies, kid, "toys.example", "", ",p.kid,permit,toys.example,Kids,DNSBL_Kids,toys.example"},
		{"a policy's allow of a feed", policies, kid, "a.club.example", "", ",p.kid,permit,.club.example,Kids,DNSBL_Kids,club.example"},
		{"a permit of a policy, before Baseline is asked", policies, kid, "ads.example", "", ",p.kid,permit,ads.example"},
		{"a policy's allow of a feed over Baseline's list", policies, kid, "chat.example", "", ",p.kid,permit,.chat.example,Base,DNSBL_Base,chat.example"},
		{"an unlock in a policy", policies, kid, "puzzle.example", "puzzle.example", ",p.kid,unlock,puzzle.example,Kids,DNSBL_Kids,puzzle.example"},
		{"a permit of Baseline after a policy", policies, kid, "games.example", "", ",,permit,games.example,Base,DNSBL_Base,games.example"},
		{"a permit of a policy for a CNAME target", policies, parent, "shop.example", "", ",p.alias,permit,tracker.example,Own,DNSBL_Own,tracker.example"},
		{"a bypass after an allow", policies, last, "toys.example", "", ",p.toys,permit,toys.example,Kids,DNSBL_Kids,toys.example"},
		{"a bypass", policies, last, "ads.example", "", ",p.bypass,bypass,"},
	} {
		t.Run(c.what, func(t *testing.T) {
			f := c.b.open(t)
			if c.unlock != "" {
				f.SetUnlocks([]dnsbl.Unlock{{Domain: c.unlock}})
			}
			for _, round := range []string{"first", "again"} {
				rows := rowsOf(t, c.b, f, c.client, c.name, RR_TYPE_A)
				if len(rows) != 1 || !strings.HasPrefix(rows[0], "DNS-reply,") || !strings.HasSuffix(rows[0], ",em0"+c.row) {
					t.Errorf("%s: %q, want one reply row ending in %q", round, rows, ",em0"+c.row)
				}
			}
		})
	}

	// SafeSearch beats the permit and answers itself, and while DNSBL does not block, no allow is why a name resolves.
	f := plain.open(t)
	for _, row := range rowsOf(t, plain, f, other, "search.example", RR_TYPE_A) {
		if strings.Contains(row, "Again") {
			t.Errorf("a SafeSearch answer: %q, want no outranked block", row)
		}
	}
	plain.dns["control"] = true
	f = plain.open(t)
	if ok, text, err := f.Control("disable"); !ok || err != nil {
		t.Fatalf("disable: %s %v", text, err)
	}
	if rows := rowsOf(t, plain, f, other, "ads.example", RR_TYPE_A); len(rows) != 1 || !strings.HasSuffix(rows[0], ",em0") {
		t.Errorf("while DNSBL is disabled: %q, want one row that ends with the listener", rows)
	}
}
