// issue #6586: a "|" at the end of an Adblock rule stands for the end of the name, so in a DNS list it changes nothing about
// "||name^", and "@@|name^|" is the name alone. Most rules here are those of AdGuard's DNS filter and of EasyList's lists.

package decider

import "testing"

func TestEndAnchorOfARuleIsTheEndOfTheName(t *testing.T) {
	for line, want := range map[string]rule{
		"@@||www.googleadservices.com^|": wantDomainRule(DNSBL_KIND_ALLOW, "www.googleadservices.com", false, false),
		"||clarity.ms^|":                 wantDomainRule(DNSBL_KIND_BLOCK, "clarity.ms", false, false),
		"||clarity.ms|":                  wantDomainRule(DNSBL_KIND_BLOCK, "clarity.ms", false, false),
		"||clarity.ms^|$important":       wantDomainRule(DNSBL_KIND_BLOCK, "clarity.ms", true, false),
		"@@||clarity.ms^|$badfilter":     wantDomainRule(DNSBL_KIND_ALLOW, "clarity.ms", false, true),
	} {
		expectRule(t, line, want)
	}
}

func TestEndAnchorLeavesOtherRulesSkipped(t *testing.T) {
	for _, line := range []string{
		"||cdn77.org^*.mp4|", "||anysex.com/*/js|", "||dsp.lenovo.com.cn^*&clientType=api|", // a path of a URL
		"@@||video.520cc.cc/ad.php|", "@@||cdn.us*.exponea.com^|", "@@-ds.metric.gstatic.com^|",
		"@@||ads.viralize.tv^|$script,domain=automoto.it|ilquaderno.it|moto.it", // for some pages only
		"@@|example.com^", "@@|example.com", "@@|data:text^$popup,domain=atspace.cc", "@@|blob:$popup,domain=mos.ru", // a start, no end
		"||example.com^||",
	} {
		expectSkipped(t, line)
	}
}

func TestExceptionWithAnEndAnchorOpensTheName(t *testing.T) {
	b := baseline("||googleadservices.com^", "@@||www.googleadservices.com^|", "||taboola.com^", "@@|api.taboola.com^|", "||clarity.ms^|",
		// an exact exception and its $badfilter are of another rule than "@@||name^"
		"||adsterra.com^", "@@|ads.adsterra.com^|$badfilter", "@@||ads.adsterra.com^",
		"@@|partners.adsterra.com^|", "@@|partners.adsterra.com^|$badfilter",
		"||notion.so^", "@@|affiliate.notion.so^|", "@@||affiliate.notion.so^$badfilter")
	b.set.Feeds = append(b.set.Feeds, feedOf("Other", "||api.taboola.com^"))
	f := b.open(t)
	for name, want := range map[string]string{
		"googleadservices.com":       "block",
		"www.googleadservices.com":   real,
		"x.www.googleadservices.com": real,
		"api.taboola.com":            real, // against the other feed too
		"x.api.taboola.com":          "block",
		"cdn.taboola.com":            "block",
		"clarity.ms":                 "block",
		"www.clarity.ms":             "block",
		"ads.adsterra.com":           real,
		"x.ads.adsterra.com":         real,
		"partners.adsterra.com":      "block",
		"affiliate.notion.so":        real,
		"x.affiliate.notion.so":      "block",
	} {
		if got := asks(t, f, other, name, RR_TYPE_A); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}
