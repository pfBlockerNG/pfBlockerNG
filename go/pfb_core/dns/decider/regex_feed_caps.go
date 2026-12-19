package decider

import (
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// RegexFeedRefusal is a deny feed whose regex rules the build serves none of: its staged list holds more than
// regexrules.REGEX_FEED_MAX_RULES of them, or more than regexrules.REGEX_FEED_MAX_INSTS instructions in all. Rules
// counts every regex row; Insts the served rules among the first REGEX_FEED_MAX_RULES, as the parse stage counts a
// download.
type RegexFeedRefusal struct {
	Feed         string
	Rules, Insts int
}

// regexFeedLoad counts the regex rows of one feed's rows as the parse stage counts a download.
func regexFeedLoad(rows []string) (rules, insts int) {
	for _, row := range rows {
		pattern, ok := RegexRulePattern(row)
		if !ok {
			continue
		}
		if rules++; rules > regexrules.REGEX_FEED_MAX_RULES {
			continue
		}
		if p, err := regexrules.Measure(pattern, false); err == nil {
			insts += p.Insts
		}
	}
	return rules, insts
}

// RegexCapRefusals is each deny feed of set over a per-feed regex cap, in the set's order. The parse stage refuses such
// a download, but a staged list can still hold one: a list staged before the caps, or while the feed permitted, kept
// since because its download is unchanged or was refused. A permit feed is exempt, as at parse.
func RegexCapRefusals(set dnsbl.Set) []RegexFeedRefusal {
	var refused []RegexFeedRefusal
	for _, f := range set.Feeds {
		if f.Mode == "permit" {
			continue
		}
		rules, insts := regexFeedLoad(f.Rows)
		if rules > regexrules.REGEX_FEED_MAX_RULES || insts > regexrules.REGEX_FEED_MAX_INSTS {
			refused = append(refused, RegexFeedRefusal{Feed: f.Name, Rules: rules, Insts: insts})
		}
	}
	return refused
}

// capRegexFeeds is set with the regex rows of each feed RegexCapRefusals names left out, its other rows kept: what the
// build serves and the RAM gate charges. set's own rows are not changed.
func capRegexFeeds(set dnsbl.Set) dnsbl.Set {
	refused := RegexCapRefusals(set)
	if len(refused) == 0 {
		return set
	}
	feeds := slices.Clone(set.Feeds)
	for i, f := range feeds {
		if f.Mode == "permit" || !slices.ContainsFunc(refused, func(r RegexFeedRefusal) bool { return r.Feed == f.Name }) {
			continue
		}
		feeds[i].Rows = slices.DeleteFunc(slices.Clone(f.Rows), IsRegexRule)
	}
	set.Feeds = feeds
	return set
}
