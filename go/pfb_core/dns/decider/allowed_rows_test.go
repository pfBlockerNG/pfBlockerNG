package decider

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6189): an allow or a temporary unlock lets a name through that DNSBL would block. The reply's row says what allowed it and
// which block that outranked, on the first query and on a repeated one, for which the verdict of the name asked comes from the cache.
func TestTheRowOfAnAllowedNameSaysWhichBlockTheAllowOutranked(t *testing.T) {
	plain := baseline("ads.example", "games.example", "tracker.example", "||wide.example^")
	plain.set.Whitelist = []string{"ads.example", ".wide.example", "nothing.example", "tracker.example"}
	plain.dns["cnameValidation"] = true

	tie := baseline("||chat.example^", "@@||chat.example^").with(kid, layer("p.kid", []string{"@@||chat.example^"}, nil))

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

	for _, b := range []*layered{plain, tie, covers, ranked, policies} {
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
		{"a policy's allow, before Baseline's allow of the same strength", tie, kid, "chat.example", "", ",p.kid,permit,.chat.example,Base,DNSBL_Base,chat.example"},
		{"a policy's allow, before an unlock in Baseline", policies, kid, "chat.example", "chat.example", ",p.kid,permit,.chat.example,Base,DNSBL_Base,chat.example"},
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
}

// Scenario (#6189): several policies, or several names of a CNAME chain, each say something. The row pairs a block with the allow that beat
// that very block, and with no allow at all the client would not get the answer.
func TestTheRowPairsABlockWithTheAllowThatBeatIt(t *testing.T) {
	custom := func(b *layered, names ...string) *layered { // blocks of the user, which no feed's allow beats
		b.set.Feeds = append(b.set.Feeds, dnsbl.Feed{Name: "Custom", Group: "DNSBL_Custom", LogFlag: "1", Provenance: "user", Rows: names})
		b.dns["cnameValidation"] = true
		return b
	}
	validates := func(permits ...string) func(l *Layer) {
		return func(l *Layer) { l.DNS["cnameValidation"], l.Set.Whitelist = true, permits }
	}
	for _, c := range []struct {
		what   string
		b      *layered
		permit string // of Baseline
		unlock string
		name   string
		row    string
	}{
		{"an unlock beside a policy's weaker allow", custom(baseline(), "chat.example").with(kid, layer("p.kid", []string{"@@||chat.example^"}, nil)),
			"", "chat.example", "chat.example", ",,unlock,chat.example,Custom,DNSBL_Custom,chat.example"},
		{"an unlock before a later policy's allow", baseline().with(kid, layer("p.kid", []string{"puzzle.example"}, nil)).with(kid, layer("p.two", []string{"@@||puzzle.example^"}, nil)),
			"", "puzzle.example", "puzzle.example", ",p.kid,unlock,puzzle.example,Kids,DNSBL_Kids,puzzle.example"},
		{"an unlock of a CNAME target beside an allow of the name asked", custom(baseline(), "tracker.example").with(kid, layer("p.kid", []string{"@@||shop.example^"}, nil)),
			"", "tracker.example", "shop.example", ",,unlock,tracker.example,Custom,DNSBL_Custom,tracker.example"},
		{"an unlock before a bypass", baseline().with(kid, layer("p.toys", []string{"toys.example"}, nil)).with(kid, Layer{ID: "p.bypass", Bypass: true}),
			"", "toys.example", "toys.example", ",p.toys,unlock,toys.example,Kids,DNSBL_Kids,toys.example"},
		{"a permit of a CNAME target before a bypass", baseline().with(kid, layer("p.toys", []string{"tracker.example"}, validates("tracker.example"))).with(kid, Layer{ID: "p.bypass", Bypass: true}),
			"", "", "shop.example", ",p.toys,permit,tracker.example,Kids,DNSBL_Kids,tracker.example"},
		{"a permit of the name asked beside one of its CNAME target", baseline().with(kid, layer("p.kid", []string{"shop.example"}, validates("tracker.example"))),
			"shop.example", "", "shop.example", ",,permit,shop.example,Kids,DNSBL_Kids,shop.example"},
		{"a permit of one CNAME target beside one of another", baseline().with(kid, layer("p.kid", []string{"second.example"}, validates("first.example"))),
			"second.example", "", "chain.example", ",,permit,second.example,Kids,DNSBL_Kids,second.example"},
		{"a permit of a CNAME target beside a weaker allow of the name asked", custom(baseline(), "tracker.example").with(kid, layer("p.kid", []string{"@@||shop.example^"}, nil)),
			"tracker.example", "", "shop.example", ",,permit,tracker.example,Custom,DNSBL_Custom,tracker.example"},
		{"a permit of the name asked over a block of a CNAME target in another layer", baseline().with(kid, layer("p.kid", []string{"tracker.example"}, validates())),
			"shop.example", "", "shop.example", ",,permit,shop.example,Kids,DNSBL_Kids,tracker.example"},
		{"an unlock of a CNAME target beside an allow of the name asked in the same layer", baseline().with(kid, layer("p.kid", []string{"||tracker.example^$important", "@@||shop.example^"}, validates())),
			"", "tracker.example", "shop.example", ",p.kid,unlock,tracker.example,Kids,DNSBL_Kids,tracker.example"},
		{"the strongest of two blocks", custom(baseline(), "chat.example").with(kid, layer("p.kid", []string{"||chat.example^", "@@||chat.example^"}, nil)),
			"chat.example", "", "chat.example", ",,permit,chat.example,Custom,DNSBL_Custom,chat.example"},
		{"the first of two equal blocks", baseline("puzzle.example").with(kid, layer("p.kid", []string{"puzzle.example"}, nil)),
			"", "puzzle.example", "puzzle.example", ",p.kid,unlock,puzzle.example,Kids,DNSBL_Kids,puzzle.example"},
		{"a permit that holds without the unlock beside it", baseline().with(kid, layer("p.kid", []string{"puzzle.example"}, nil)),
			"puzzle.example", "puzzle.example", "puzzle.example", ",,permit,puzzle.example,Kids,DNSBL_Kids,puzzle.example"},
		{"a Deny of a policy for a whole domain", baseline().with(kid, layer("p.kid", nil, func(l *Layer) {
			l.Deny, l.Set.Whitelist = []string{".wide.example"}, []string{"a.wide.example"}
		})), "", "", "a.wide.example", ",p.kid,permit,a.wide.example,DNSBL_Policy,DNSBL_Policy,.wide.example"},
	} {
		t.Run(c.what, func(t *testing.T) {
			// GIVEN the lists without the allows of the case, THEN the name is blocked: an allow is why it resolves
			f := c.b.open(t)
			if c.permit != "" || c.unlock != "" {
				if rows := rowsOf(t, c.b, f, kid, c.name, RR_TYPE_A); len(rows) != 1 || !strings.HasPrefix(rows[0], "DNSBL-python,") {
					t.Fatalf("without the allow: %q, want one block", rows)
				}
			}
			if c.permit != "" {
				c.b.set.Whitelist = []string{c.permit}
				f = c.b.open(t)
			}
			if c.unlock != "" {
				f.SetUnlocks([]dnsbl.Unlock{{Domain: c.unlock}})
			}
			for _, round := range []string{"first", "again"} {
				if rows := rowsOf(t, c.b, f, kid, c.name, RR_TYPE_A); len(rows) != 1 || !strings.HasPrefix(rows[0], "DNS-reply,") || !strings.HasSuffix(rows[0], ",em0"+c.row) {
					t.Errorf("%s: %q, want one reply row ending in %q", round, rows, ",em0"+c.row)
				}
			}
		})
	}
}

// Scenario (#6189): something else than an allow answers for a name that is both listed and permitted, so its row names no outranked block:
// No AAAA, SafeSearch, or DNSBL that does not block while it is disabled.
func TestTheRowNamesNoOutrankedBlockWhereNoAllowIsWhyTheNameResolves(t *testing.T) {
	b := baseline("ads.example")
	b.dns["control"] = true
	b.with(kid, layer("p.kid", []string{"v4.example", "own.example", "toys.example", "tracker.example"}, func(l *Layer) {
		l.DNS["cnameValidation"] = true
		l.Set.Whitelist = []string{"v4.example", "own.example", "toys.example", "tracker.example"}
		l.Set.SafeSearch = []dnsbl.SafeSearch{{Host: "own.example", A: "192.0.2.90", List: "safesearch"}}
		l.DNS["noAaaa"], l.DNS["noAaaaList"] = true, listOf("domain", "v4.example")
	}))
	f := b.open(t)
	check := func(name string, qtype uint16, end string) {
		t.Helper()
		if rows := rowsOf(t, b, f, kid, name, qtype); len(rows) != 1 || !strings.HasSuffix(rows[0], ",em0"+end) {
			t.Errorf("%s: %q, want one row ending in %q", name, rows, ",em0"+end)
		}
	}
	check("v4.example", RR_TYPE_AAAA, ",p.kid,noaaaa,v4.example")
	check("own.example", RR_TYPE_A, ",p.kid,safesearch,own.example")
	check("toys.example", RR_TYPE_A, ",p.kid,permit,toys.example,Kids,DNSBL_Kids,toys.example")
	if ok, text, err := f.Control("disable"); !ok || err != nil {
		t.Fatalf("disable: %s %v", text, err)
	}
	check("toys.example", RR_TYPE_A, ",p.kid,permit,toys.example")
	check("shop.example", RR_TYPE_A, ",p.kid,permit,tracker.example")
	check("ads.example", RR_TYPE_A, "")
}

// Scenario (#6189): a name with characters that a page or a log could take for its own is escaped as in every row; a feed's and a group's
// names are written as dnsbl.log writes them.
func TestTheNamesOfAnOutrankedBlockAreWrittenAsInTheDNSBLLog(t *testing.T) {
	b := baseline("ads.example")
	b.set.Feeds[0].Name, b.set.Feeds[0].Group = "Easy<1>", "DNSBL_A&B"
	f := b.open(t)
	if rows := rowsOf(t, b, f, kid, "ads.example", RR_TYPE_A); len(rows) != 1 || !strings.Contains(rows[0], ",DNSBL_A&B,ads.example,Easy<1>,") {
		t.Fatalf("the block's row: %q", rows)
	}
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "ads.example"}})
	if rows := rowsOf(t, b, f, kid, "ads.example", RR_TYPE_A); len(rows) != 1 || !strings.HasSuffix(rows[0], ",em0,,unlock,ads.example,Easy<1>,DNSBL_A&B,ads.example") {
		t.Errorf("the reply's row: %q", rows)
	}

	odd := baseline(`/^a.*odd/`) // a pattern's entry is the name that the client asked for
	odd.set.Whitelist = []string{".odd.example"}
	if rows := rowsOf(t, odd, odd.open(t), kid, "a<b.odd.example", RR_TYPE_A); len(rows) != 1 || !strings.HasSuffix(rows[0], `,,permit,.odd.example,Base#0,DNSBL_Regex,a\060b.odd.example`) {
		t.Errorf("the reply's row of a pattern's match: %q", rows)
	}
}

// Scenario (#6189): a policy permits the name asked, which covers its CNAME target. A lock of the target beats that permit all the same.
func TestALockOfACNAMETargetBeatsAPermitOfTheNameAsked(t *testing.T) {
	b := baseline("tracker.example").with(kid, layer("p.kid", nil, func(l *Layer) { l.Set.Whitelist = []string{"shop.example"} }))
	b.dns["cnameValidation"] = true
	f := b.open(t)
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "tracker.example "+real {
		t.Fatalf("before the lock: %s", got)
	}
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "tracker.example", Lock: true}})
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "block" {
		t.Errorf("with the target locked: %s, want block", got)
	}
}

// Scenario (#6189): the name asked is listed and permitted, and then its CNAME target is blocked. A name of this prefix gets a reply row beside
// that of its block; it does not say that the name was allowed.
func TestTheReplyRowOfABlockedNameNamesNoOutrankedBlock(t *testing.T) {
	const name = "python_control.example"
	b := baseline(name, "tracker.example")
	b.set.Whitelist = []string{name}
	b.dns["cnameValidation"] = true
	f := b.open(t)
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "tracker.example", Lock: true}})
	rows := rowsOf(t, b, f, kid, name, RR_TYPE_A)
	if len(rows) != 2 || !strings.HasPrefix(rows[0], "DNSBL-python,") || !strings.HasPrefix(rows[1], "DNS-reply,") || !strings.HasSuffix(rows[1], ",em0") {
		t.Errorf("%q, want a block and a reply row without more columns", rows)
	}
}
