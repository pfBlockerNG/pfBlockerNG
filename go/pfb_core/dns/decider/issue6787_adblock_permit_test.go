package decider

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario: an Adblock regular expression in a Custom List on Permit (issue #6787)
// GIVEN feeds that block some names WHEN a Custom List of domains on Permit has an expression between slashes THEN what it matches resolves, over
// $important too, as with a list of the type Regular expressions, also in a Group Policy for its clients alone; a $badfilter rule allows nothing.
func TestAnAdblockExpressionOfACustomListPermits(t *testing.T) {
	blocks := []string{"||ads1.example^", "||ads2.example^$important", "ads3.example", "||exact.example^", "||wide.example^", "||other.example^"}
	for _, c := range []struct {
		row              string
		allowed, blocked []string
	}{
		{`/^ads[0-9]+\./`, []string{"ads1.example", "ads2.example", "ads3.example"}, []string{"a.ads1.example", "exact.example"}},
		{`@@/^ads[0-9]+\./`, []string{"ads1.example", "ads2.example"}, []string{"exact.example"}},
		{`/^ads[0-9]+\./$important`, []string{"ads1.example", "ads2.example"}, []string{"exact.example"}},
		{`/^exact\.example$/`, []string{"exact.example", "www.exact.example"}, []string{"a.exact.example", "ads1.example"}}, // a name can stand for it: as @@/re/ on Deny, with its www.
		{`/(^|\.)wide\.example$/`, []string{"wide.example", "a.wide.example"}, []string{"ads1.example"}},
		{`/^ads[0-9]+\./$badfilter`, nil, []string{"ads1.example"}},
		{`/^exact\.example$/$badfilter`, nil, []string{"exact.example"}},
	} {
		b := baseline(blocks...)
		b.set.Feeds = append(b.set.Feeds, contentOf("", "permit", "1", c.row))
		f := b.open(t)
		for _, name := range c.allowed {
			if got := asks(t, f, other, name, RR_TYPE_A); got != real {
				t.Errorf("%s: %s = %s, want %s", c.row, name, got, real)
			}
		}
		for _, name := range c.blocked {
			if got := asks(t, f, other, name, RR_TYPE_A); got != "block" {
				t.Errorf("%s: %s = %s, want block", c.row, name, got)
			}
		}
	}

	b := baseline("ads1.example") // a feed's plain block alone
	b.set.Feeds = append(b.set.Feeds, contentOf("", "permit", "1", `/^ads[0-9]+\./`))
	if got := asks(t, b.open(t), other, "ads1.example", RR_TYPE_A); got != real {
		t.Errorf("over a plain block: ads1.example = %s, want %s", got, real)
	}

	b = baseline(blocks...)
	b.with(kid, layer("p.kid", nil, func(l *Layer) {
		l.Set.Feeds = append(l.Set.Feeds, contentOf("", "permit", "1", `/^other\./`))
	}))
	f := b.open(t)
	for client, want := range map[string]string{kid: real, other: "block"} {
		if got := asks(t, f, client, "other.example", RR_TYPE_A); got != want {
			t.Errorf("in a policy: %s asks other.example = %s, want %s", client, got, want)
		}
	}
}

// GIVEN a downloaded feed on Permit WHEN it has Adblock expressions THEN none of them allows anything, as before.
func TestAnAdblockExpressionOfADownloadedFeedPermitsNothing(t *testing.T) {
	b := baseline("||ads1.example^", "||exact.example^")
	feed := contentOf("", "permit", "1", `/^ads[0-9]+\./`, `/^exact\.example$/`)
	feed.Provenance = ""
	b.set.Feeds = append(b.set.Feeds, feed)
	f := b.open(t)
	for _, name := range []string{"ads1.example", "exact.example"} {
		if got := asks(t, f, other, name, RR_TYPE_A); got != "block" {
			t.Errorf("%s = %s, want block", name, got)
		}
	}
}

// GIVEN a Custom List on Permit WHEN its expressions are over the limit of a list THEN none is served and the list is named, as on Deny; a downloaded
// feed on Permit, of which none is ever served, is not.
func TestACustomListOnPermitIsHeldToTheRegexCaps(t *testing.T) {
	over := manyRegexRows(regexrules.REGEX_FEED_MAX_RULES + 1)
	for _, c := range []struct {
		provenance string
		rows       []string
		served     int
		refused    int
	}{{"user", over, 0, 1}, {"user", over[:2], 2, 0}, {"", over, 0, 0}} {
		feed := contentOf("", "permit", "1", c.rows...)
		feed.Provenance = c.provenance
		set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{feed}}
		if n := builtSnapshot(t, set).userAllowRegexDB.len(); n != c.served {
			t.Errorf("%q, %d rules: %d served, want %d", c.provenance, len(c.rows), n, c.served)
		}
		if refused := RegexCapRefusals(set); len(refused) != c.refused {
			t.Errorf("%q, %d rules: refused %+v, want %d", c.provenance, len(c.rows), refused, c.refused)
		}
	}
}

// GIVEN a Custom List on Permit WHEN the RAM gate charges the set THEN it charges each expression that the build compiles, and no other.
func TestTheRAMGateChargesTheAdblockExpressionsOfAPermitList(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		contentOf("", "permit", "1", `/^ads[0-9]+\./`, `@@/^track[0-9]+\./`, `/^exact\.example$/`, `/^bad[0-9]\./$badfilter`, "||a.example^")}}
	if gate, build := gateAndBuildCharges(t, set); gate != build || build == 0 {
		t.Errorf("the gate charges %d bytes of expressions, the build holds %d", gate, build)
	}
}
