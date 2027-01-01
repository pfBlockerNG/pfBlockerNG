package decider

import (
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// RegexFeedRefusal is a deny feed whose regex rules the build serves none of: its staged list holds more than
// regexrules.REGEX_FEED_MAX_RULES of them, or more than regexrules.REGEX_FEED_MAX_INSTS instructions in all. Rules
// counts every regex row; Insts the served rules among the first REGEX_FEED_MAX_RULES, as the parse stage counts a
// download. Custom is set for a Custom_List.
type RegexFeedRefusal struct {
	Feed         string
	Rules, Insts int
	Custom       bool
}

// measureFeedRegex is regexrules.Measure; a test counts its calls.
var measureFeedRegex = regexrules.Measure

// regexFeedLoad counts the regex rows of one feed's rows as the parse stage counts a download, with the opt-in length cap
// regexCap: a rule over it adds no instructions.
func regexFeedLoad(rows []string, regexCap bool) (rules, insts int) {
	for _, row := range rows {
		pattern, ok := RegexRulePattern(row)
		if !ok {
			continue
		}
		if rules++; rules > regexrules.REGEX_FEED_MAX_RULES {
			continue
		}
		if p, err := measureFeedRegex(pattern, regexCap); err == nil {
			insts += p.Insts
		}
	}
	return rules, insts
}

// capRegexFeeds is set with the regex rows of each deny feed over a per-feed regex cap left out, its other rows kept,
// and those feeds, in the set's order. The build reads one body per feed name, the last feed's rows: a name with a deny
// feed is judged on that body once, and every feed of the name loses the body's regex rows. The parse stage refuses
// such a download, but a staged list can still hold one: staged before the caps, or while the feed permitted, kept since
// because its download is unchanged or was refused. A downloaded permit feed alone is exempt, as at parse. set's own rows are not
// changed.
func capRegexFeeds(set dnsbl.Set, regexCap bool) (dnsbl.Set, []RegexFeedRefusal) {
	last := map[string]int{}
	for i, f := range set.Feeds {
		last[f.Name] = i
	}
	var refused []RegexFeedRefusal
	over := map[string]bool{}
	judged := map[string]bool{}
	for _, f := range set.Feeds {
		if !compilesRegex(f) || judged[f.Name] {
			continue
		}
		judged[f.Name] = true
		body := set.Feeds[last[f.Name]]
		rules, insts := regexFeedLoad(body.Rows, regexCap)
		if rules > regexrules.REGEX_FEED_MAX_RULES || insts > regexrules.REGEX_FEED_MAX_INSTS {
			over[f.Name] = true
			refused = append(refused, RegexFeedRefusal{Feed: f.Name, Rules: rules, Insts: insts,
				Custom: body.Provenance == "user"})
		}
	}
	if len(refused) == 0 {
		return set, nil
	}
	feeds := slices.Clone(set.Feeds)
	for i, f := range feeds {
		if over[f.Name] {
			feeds[i].Rows = slices.DeleteFunc(slices.Clone(f.Rows), IsRegexRule)
		}
	}
	set.Feeds = feeds
	return set, refused
}

// RegexCapRefusals is each deny feed of set over a per-feed regex cap, named once, in the set's order (capRegexFeeds),
// with the length cap off.
func RegexCapRefusals(set dnsbl.Set) []RegexFeedRefusal {
	_, refused := capRegexFeeds(set, false)
	return refused
}

// RegexFeedReport is RegexCapRefusals and HeavyRegexFeeds of set in one pass of the feed caps: the heavy feeds are
// judged on what the build serves.
func RegexFeedReport(set dnsbl.Set, regexCap bool) ([]RegexFeedRefusal, []RegexFeedLoad) {
	capped, refused := capRegexFeeds(set, regexCap)
	return refused, heavyRegexFeeds(capped, regexCap)
}
