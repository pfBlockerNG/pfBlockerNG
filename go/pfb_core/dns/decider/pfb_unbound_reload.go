// The RAM gate of ADR-10's live DNSBL update, which the Update worker's snapshot build keeps (snapshot_file.go), and the
// composition of a build's tables into a snapshot.
package decider

import (
	"cmp"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// RELOAD_BYTES_PER_ENTRY is the steady-state retained bytes per matcher entry (ADR-05 3a / ADR-10 spike: 274-276), which
// projects the both-resident transient of a build; RELOAD_RAM_HEADROOM_BYTES is what the projection must leave free.
const (
	RELOAD_BYTES_PER_ENTRY    = 276
	RELOAD_RAM_HEADROOM_BYTES = 64 * 1024 * 1024
)

// reloadRAMBudget is the most a build's rows may retain on a box of total bytes: the both-resident transient of a build
// (two copies) plus the headroom must fit.
func reloadRAMBudget(total uint64) uint64 {
	if total < RELOAD_RAM_HEADROOM_BYTES {
		return 0
	}
	return (total - RELOAD_RAM_HEADROOM_BYTES) / 2
}

// reloadRAMGateBytesOK is _reload_ram_gate_ok for a set whose rows retain retained bytes in all: whether they fit the box's
// budget. Unknown RAM, or less than the headroom, declines, fail closed.
func reloadRAMGateBytesOK(retained uint64, totalRAM func() (uint64, bool)) bool {
	total, ok := totalRAM()
	return ok && total >= RELOAD_RAM_HEADROOM_BYTES && retained <= reloadRAMBudget(total)
}

// reloadRowRegex is the ABP regex rule build() parses from a deny feed's row of provenance in feed, if any: one parse_abp
// keeps (not cosmetic, its options supported), its $badfilter rows included, for pruneBadfilter. Whether build() compiles
// it is reloadRuleCompiled.
func reloadRowRegex(row, provenance, feed string) *rule {
	stripped := pyStrip(row)
	if !dnsblIsAbpRuleLine(stripped) {
		return nil
	}
	if _, _, _, ok := dnsblParseAbpRegex(stripped); !ok {
		return nil
	}
	r := parseAbp(stripped, provenance, feed, "", "", rejectTally{})
	if r == nil || r.target != RULE_TARGET_REGEX {
		return nil
	}
	return r
}

// reloadRuleCompiled is whether build() compiles a regex rule pruneBadfilter kept: dnsblReduceRegex cannot fold it to a
// domain.
func reloadRuleCompiled(r rule) bool {
	_, _, reduced := dnsblReduceRegex(r.keyOrPattern)
	return !reduced
}

// IsRegexRule reports whether a feed's staged row is a regex rule build() compiles when a deny feed lists it: an ABP regex
// rule, block or allow, that is no $badfilter and that no domain can stand for. The per-feed stage counts a download's
// regex rules with it against regexrules.REGEX_FEED_MAX_RULES.
func IsRegexRule(row string) bool {
	_, ok := RegexRulePattern(row)
	return ok
}

// RegexRulePattern is the pattern of a feed's staged row when IsRegexRule holds for it: the pattern the decider compiles.
// The per-feed stage measures it against regexrules.REGEX_FEED_MAX_INSTS.
func RegexRulePattern(row string) (string, bool) {
	r := reloadRowRegex(row, RULE_PROV_FEED, "")
	if r == nil || r.badfilter || !reloadRuleCompiled(*r) {
		return "", false
	}
	return r.keyOrPattern, true
}

// feedRegexRules is every feed regex rule build() compiles from set, a set capRegexFeeds has capped, in its order: the
// regex rows of each deny feed's body (the last rows of its name), pruned by the feeds' $badfilter rules, that no domain
// can stand for.
func feedRegexRules(set dnsbl.Set) []rule {
	bodies := map[string][]string{}
	for _, f := range set.Feeds {
		bodies[f.Name] = f.Rows
	}
	var rules []rule
	for _, f := range set.Feeds {
		if f.Mode == "permit" { // its rows are allows; build() compiles none of them
			continue
		}
		provenance := RULE_PROV_FEED
		if f.Provenance == "user" {
			provenance = RULE_PROV_USER
		}
		for _, row := range bodies[f.Name] {
			if r := reloadRowRegex(row, provenance, f.Name); r != nil {
				rules = append(rules, *r)
			}
		}
	}
	survivors, _, _ := pruneBadfilter(rules)
	return slices.DeleteFunc(survivors, func(r rule) bool { return !reloadRuleCompiled(r) })
}

// RegexFeedLoad is what one feed's served regex rules cost every query that reaches them: their count and their compiled
// instructions in all.
type RegexFeedLoad struct {
	Feed         string
	Rules, Insts int
}

// HeavyRegexFeeds is each feed of set whose served regex rules are more than regexrules.REGEX_FEED_WARN_RULES, or hold more
// than regexrules.REGEX_FEED_WARN_INSTS instructions, in the order the build first compiles a rule of it (an unnamed feed
// is "DNSBL"). Every one of those rules is still served; the caller warns of the cost.
func HeavyRegexFeeds(set dnsbl.Set, regexCap bool) []RegexFeedLoad {
	capped, _ := capRegexFeeds(set, regexCap)
	return heavyRegexFeeds(capped, regexCap)
}

// heavyRegexFeeds is HeavyRegexFeeds of a set capRegexFeeds has capped.
func heavyRegexFeeds(set dnsbl.Set, regexCap bool) []RegexFeedLoad {
	var loads []RegexFeedLoad
	at := map[string]int{}
	for _, r := range feedRegexRules(set) {
		p, err := regexrules.Measure(r.keyOrPattern, regexCap)
		if err != nil {
			continue // not served
		}
		feed := cmp.Or(r.feed, "DNSBL")
		i, ok := at[feed]
		if !ok {
			i, at[feed] = len(loads), len(loads)
			loads = append(loads, RegexFeedLoad{Feed: feed})
		}
		loads[i].Rules++
		loads[i].Insts += p.Insts
	}
	return slices.DeleteFunc(loads, func(l RegexFeedLoad) bool {
		return l.Rules <= regexrules.REGEX_FEED_WARN_RULES && l.Insts <= regexrules.REGEX_FEED_WARN_INSTS
	})
}

// composeSnapshot is a new snapshot of build's tables, with the user regex of the settings (the Regex List) put
// before the build's Custom_List rows.
func composeSnapshot(build *buildResult, userRegex *regexDB) *snapshot {
	next := newSnapshot()
	next.dataDB, next.zoneDB, next.feedGroupIndexDB, next.whiteDB = build.dataDB, build.zoneDB, build.feedGroupIndexDB, build.whiteDB
	next.pslRules, next.builtinLogFlag, next.rejects = build.pslRules, build.builtinLogFlag, build.rejects
	next.top1m, next.top1mSpared = build.top1m, build.top1mSpared
	regexDBUpdate(next.regexDB, build.regexDB)
	regexDBUpdate(next.allowRegexDB, build.allowRegexDB)
	// The user regex of the settings come first; the Custom_List rows of the manifest follow them.
	regexDBUpdate(next.userRegexDB, userRegex)
	regexDBUpdate(next.userRegexDB, build.userRegexDB)
	regexDBUpdate(next.userAllowRegexDB, build.userAllowRegexDB)
	next.importantRules = build.importantRules || next.userRegexDB.len() > 0
	return next
}
